"""
orchestrator.py -- CYB 331 Track A: the ORCHESTRATOR
====================================================
Runs the three agents in order and records everything in one master log:

    1. Scanning Agent    -> Scanning_Agent/output/findings.json
    2. Triage Agent      -> runs/<timestamp>/triage/triaged_findings.json
    3. Remediation Agent -> runs/<timestamp>/remediation/remediation_report.json

Each agent is run as a subprocess (they are all command-line programs), so the
orchestrator never needs to know their internals.

Usage:
    python orchestrator.py

NOTE: folder and file names below are assumptions based on the GitHub layout.
Adjust them if yours differ. Steps marked TODO are not finished yet.
"""
import json
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).parent
RUN = ROOT / "runs" / datetime.now().strftime("%Y%m%d-%H%M%S")
TARGET = "http://localhost:3000"
ALLOWED_TARGETS = {"http://localhost:3000", "http://127.0.0.1:3000"}


def log(event, **fields):
    """Append one JSON line to the master log (runs/<timestamp>/orchestrator_log.jsonl)."""
    RUN.mkdir(parents=True, exist_ok=True)
    record = {
        "time": datetime.now(timezone.utc).isoformat(),
        "agent": "orchestrator",
        "event": event,
        **fields,
    }
    with (RUN / "orchestrator_log.jsonl").open("a", encoding="utf-8") as f:
        f.write(json.dumps(record) + "\n")


def step(name, argv, cwd):
    """Run one agent as a subprocess, save its output, and return its exit code."""
    log("step_start", step=name, argv=argv)
    result = subprocess.run(argv, cwd=cwd, capture_output=True, text=True, timeout=1800)
    (RUN / f"{name}.log").write_text(result.stdout + result.stderr, encoding="utf-8")
    log("step_end", step=name, exit_code=result.returncode)
    return result.returncode


def main():
    # Scope guard: only ever work against a local Juice Shop.
    if TARGET not in ALLOWED_TARGETS:
        sys.exit("Refusing to run: target is not a local Juice Shop.")

    # 1. Scan
    if step("scan", [sys.executable, "agent.py", "--target", TARGET],
            ROOT / "Scanning_Agent") != 0:
        sys.exit("Scanner failed. See the scan.log file in the run folder.")
    findings = ROOT / "Scanning_Agent" / "output" / "findings.json"

    # 2. Triage
    triage_dir = RUN / "triage"
    if step("triage", [sys.executable, "TriageAgent.py", "--normalized",
                       str(findings), "--out", str(triage_dir)],
            ROOT / "TriageAgent") != 0:
        sys.exit("Triage failed. See the triage.log file in the run folder.")

    # 3. Decision point: did triage ask for re-verification?
    requests = json.loads((triage_dir / "verification_requests.json").read_text())
    log("decision", needs_reverification=len(requests))
    # TODO: re-run the scanner for these findings, write verification_results.json,
    #       then call triage again with --verification-results

    # 4. Build the plan file for the remediation agent
    # TODO: plan = build_plan(triaged_findings.json); write it to RUN / "plan.json"

    # 5. Remediate (--out must NOT exist yet)
    step("remediate", [sys.executable, "RemediationAgent.py",
                       "--source", str(ROOT / "juice-shop-copy"),
                       "--triage", str(triage_dir / "triaged_findings.json"),
                       "--plan", str(RUN / "plan.json"),
                       "--out", str(RUN / "remediation")],
         ROOT / "Remediation_Agent")

    log("pipeline_complete")


if __name__ == "__main__":
    main()
