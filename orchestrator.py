#!/usr/bin/env python3
"""
orchestrate.py  --  CYB 331 Track A: the ORCHESTRATOR
=====================================================
Runs the multi-agent pipeline against a LOCAL OWASP Juice Shop instance:

    1. Scanning Agent  (agent.py)         -> output/findings.json
    2. Triage Agent    (triage_agent.py)  -> triaged_findings.json + verification_requests.json
    3. Verification loop: the triage agent asks for re-checks, the orchestrator runs the
       requested scanner via tools.py, and feeds the verdicts back into triage.
       Repeats until nothing new is requested or --max-rounds is reached.

Everything the orchestrator decides (run a re-check, skip it, stop) is written to the same
agent_log.jsonl the triage agent uses, so the demo shows one continuous decision trail.

Usage:
  python3 orchestrate.py                                  # scan + triage + verify
  python3 orchestrate.py --target http://localhost:3000 --max-steps 14 --max-rounds 2
  python3 orchestrate.py --skip-scan                      # reuse output/findings.json
  python3 orchestrate.py --no-llm                         # rule-based triage only
  python3 orchestrate.py --no-verify                      # stop after the first triage
"""
import argparse
import json
import os
import sys
from datetime import datetime, timezone
from urllib.parse import urlparse

try:
    from dotenv import load_dotenv
    load_dotenv()
except ImportError:
    pass

import agent                      # Scanning Agent
import tools                      # scanner wrappers (also used for re-verification)
import triage_agent as TA         # Triage Agent
from llm import LLMError
from models import AgentLog
from parsers import load_scan
from review import DEFAULT_MODELS

HERE = os.path.dirname(os.path.abspath(__file__))
DEFAULT_OUT = os.path.join(HERE, "output", "triage")

LOGIN_BODY = '{"email":"test","password":"test"}'
# Fixed, vetted flags for re-checks. The triage LLM's free-text "instructions" are logged
# but NEVER passed to a scanner as arguments (that would let model output inject flags).
SQLMAP_RECHECK_ARGS = "--level=2 --risk=2"
# Only these tools can *disprove* a finding. dalfox (HTTP-only) and fuxploider (needs a
# scrapeable form) routinely find nothing on Juice Shop, so a negative from them is not a verdict.
NEGATIVE_IS_CONCLUSIVE = {"sqlmap", "xss_probe", "upload_probe"}


def _now():
    return datetime.now(timezone.utc).isoformat()


def _read_json(path, default=None):
    try:
        with open(path, encoding="utf-8") as fh:
            return json.load(fh)
    except (OSError, json.JSONDecodeError):
        return default


def _base(url: str) -> str:
    p = urlparse(url)
    return f"{p.scheme}://{p.netloc}"


def _post_body(req: dict):
    """Body for re-testing a POST/PUT finding; None for GET."""
    if (req.get("method") or "GET").upper() not in ("POST", "PUT"):
        return None
    if urlparse(req["url"]).path.rstrip("/").endswith("/rest/user/login"):
        return LOGIN_BODY
    return json.dumps({req.get("parameter") or "q": "test"})


# --------------------------------------------------------------------------- #
# Stage 1: scanning
# --------------------------------------------------------------------------- #
def run_scan(target: str, max_steps: int, log: AgentLog) -> str:
    for p in (agent.JSONL_LOG, agent.TEXT_LOG):       # fresh scanner logs, same as agent.main()
        if os.path.exists(p):
            os.remove(p)
    log.write("stage_start", stage="scan", target=target, max_steps=max_steps)
    out = agent.run_agent(target, max_steps)
    log.write("stage_end", stage="scan", n_findings=len(out["findings"]),
              summary=out["scan_metadata"].get("summary"))
    return agent.FINDINGS


def load_raw(findings_path: str) -> list:
    """Parse the scan handoff into fresh Finding objects.
    Must be called once per triage run: dedupe/scoring mutate the objects they are given."""
    found, _, skipped = load_scan(findings_path)
    if skipped:
        print(f"[!] skipped unknown findings: {skipped}", file=sys.stderr)
    return found


# --------------------------------------------------------------------------- #
# Stage 3: execute a verification request from the triage agent
# --------------------------------------------------------------------------- #
def run_verification(req: dict, log: AgentLog) -> dict:
    """Run the requested scanner once. Returns {id, reproduced: True|False|None, evidence, code_exec}.
    reproduced=None means inconclusive (tool missing, timeout, error, or a weak negative)."""
    tool, url, fid = req["tool"], req["url"], req["id"]
    verdict = {"id": fid, "reproduced": None, "evidence": "", "code_exec": False}
    log.write("verify_start", id=fid, tool=tool, url=url, triage_instructions=req.get("instructions", ""))
    try:
        if tool == "sqlmap":
            res = tools.run_sqlmap(url, data=_post_body(req), extra_args=SQLMAP_RECHECK_ARGS)
        elif tool == "dalfox":
            res = tools.run_dalfox(url)
        elif tool == "fuxploider":
            res = tools.run_fuxploider(url)
        elif tool == "xss_probe":
            res = tools.run_xss_probe(_base(url))
        elif tool == "upload_probe":
            res = tools.run_upload_probe(url)
        else:
            res = None
            verdict["evidence"] = f"unsupported verification tool {tool!r}"
    except PermissionError as e:               # non-local target: refuse, never retry
        res = None
        verdict["evidence"] = f"refused: {e}"
    except Exception as e:                     # a scanner crash must not kill the pipeline
        res = None
        verdict["evidence"] = f"{type(e).__name__}: {e}"[:300]

    if res is not None:
        note = str(res.get("run_note", ""))
        evidence = str(res.get("evidence") or "")[:400]
        broken = ("TOOL_NOT_INSTALLED" in note or "dependency_missing" in note
                  or "TIMEOUT" in note or "NOT_INSTALLED" in evidence)
        verdict["evidence"] = evidence or note
        if res.get("vulnerable"):
            verdict["reproduced"] = True
            verdict["code_exec"] = (tool == "xss_probe")   # a dialog firing = script execution
        elif not broken and tool in NEGATIVE_IS_CONCLUSIVE:
            verdict["reproduced"] = False
    log.write("verify_end", id=fid, tool=tool, reproduced=verdict["reproduced"], evidence=verdict["evidence"][:200])
    return verdict


# --------------------------------------------------------------------------- #
# Stage 4 (optional): remediation hook
# --------------------------------------------------------------------------- #
def run_remediation(triaged_path: str, out_dir: str, log: AgentLog):
    """Calls remediation_agent.run(triaged_findings_path, out_dir, log) if that module exists."""
    try:
        import remediation_agent
    except ImportError:
        log.write("stage_skipped", stage="remediation", reason="remediation_agent.py not found")
        print("[!] --remediation requested but remediation_agent.py was not found; skipping.")
        return None
    log.write("stage_start", stage="remediation")
    res = remediation_agent.run(triaged_path, out_dir, log)
    log.write("stage_end", stage="remediation")
    return res


# --------------------------------------------------------------------------- #
# Pipeline
# --------------------------------------------------------------------------- #
def orchestrate(a) -> int:
    tools._assert_local(a.target)                       # refuse non-local targets up front
    os.makedirs(a.out, exist_ok=True)
    log = AgentLog(os.path.join(a.out, "agent_log.jsonl"))
    log.write("pipeline_start", target=a.target, skip_scan=a.skip_scan, llm=not a.no_llm,
              verify=not a.no_verify, max_rounds=a.max_rounds)

    # ---- 1. scan ----
    if a.skip_scan:
        findings_path = a.scan_file
        if not os.path.exists(findings_path):
            print(f"[!] --skip-scan: {findings_path} does not exist")
            return 1
        log.write("stage_skipped", stage="scan", reason="--skip-scan", findings=findings_path)
    else:
        try:
            findings_path = run_scan(a.target, a.max_steps, log)
        except LLMError as e:
            log.write("stage_error", stage="scan", error=str(e)[:300])
            print(f"[!] Scanning agent failed to start: {e}")
            return 1

    # ---- 2 + 3. triage, then verify until stable ----
    verdicts = {}          # finding id -> latest useful verdict (cumulative across rounds)
    tried = set()          # (finding id, tool) pairs already executed: never repeat a re-check
    rounds = []
    result = None
    for rnd in range(a.max_rounds + 1):
        log.write("stage_start", stage="triage", round=rnd)
        result = TA.triage(load_raw(findings_path), a.out, use_llm=not a.no_llm,
                           verification_results=list(verdicts.values()) or None,
                           provider=a.provider, log=log)
        s = result["summary"]
        rounds.append({"round": rnd, **s})
        print(f"[triage round {rnd}] {s['unique_findings']} unique | FP {s['false_positives']} | "
              f"needs verification {s['needs_verification']} | mode {s['review_mode']}")

        if a.no_verify or rnd == a.max_rounds:
            break
        requests_ = _read_json(os.path.join(a.out, "verification_requests.json"), [])
        pending = [r for r in requests_
                   if (r["id"], r["tool"]) not in tried
                   and verdicts.get(r["id"], {}).get("reproduced") is not True]
        if not pending:
            log.write("verification_loop_done", round=rnd, reason="no new verification requests")
            break

        for req in pending:
            tried.add((req["id"], req["tool"]))
            print(f"          -> re-checking {req['id']} with {req['tool']}")
            v = run_verification(req, log)
            # an inconclusive run never overwrites an earlier conclusive verdict
            if v["reproduced"] is not None or req["id"] not in verdicts:
                verdicts[req["id"]] = v

    # ---- 4. optional remediation ----
    if a.remediation:
        run_remediation(os.path.join(a.out, "triaged_findings.json"), a.out, log)

    # ---- wrap up ----
    summary = {
        "target": a.target,
        "finished_at": _now(),
        "scan_findings_file": findings_path,
        "triage_rounds": rounds,
        "verification_verdicts": list(verdicts.values()),
        "final": result["summary"],
        "outputs": {n: os.path.join(a.out, n) for n in
                    ("triaged_findings.json", "verification_requests.json", "triage_report.md", "agent_log.jsonl")},
    }
    with open(os.path.join(a.out, "pipeline_summary.json"), "w", encoding="utf-8") as fh:
        json.dump(summary, fh, indent=2)
    log.write("pipeline_end", **result["summary"])

    print("\n=== Final ranking ===")
    for f in result["findings"]:
        tag = "FP" if f["status"] == "false_positive" else f["severity"]
        print(f"  [{tag:8}] {f['score']:>4}  {f['cwe'].split(':')[0]:8} {f['method']:4} {f['url']} "
              f"({f['parameter']}) status={f['status']}")
    print(f"\n[*] Report  -> {os.path.join(a.out, 'triage_report.md')}")
    print(f"[*] Summary -> {os.path.join(a.out, 'pipeline_summary.json')}")
    return 0


def main():
    ap = argparse.ArgumentParser(description="CYB331 Track A Orchestrator (Juice Shop, local only)")
    ap.add_argument("--target", default=os.getenv("TARGET_URL", "http://localhost:3000"))
    ap.add_argument("--max-steps", type=int, default=int(os.getenv("MAX_STEPS", "14")),
                    help="tool-call budget for the Scanning Agent")
    ap.add_argument("--max-rounds", type=int, default=2, help="max verification rounds (default 2)")
    ap.add_argument("--out", default=DEFAULT_OUT, help="directory for triage outputs and the shared log")
    ap.add_argument("--skip-scan", action="store_true", help="reuse an existing findings.json")
    ap.add_argument("--scan-file", default=agent.FINDINGS, help="findings.json to use with --skip-scan")
    ap.add_argument("--no-llm", action="store_true", help="rule-based triage review (no API key needed)")
    ap.add_argument("--no-verify", action="store_true", help="skip the verification loop")
    ap.add_argument("--remediation", action="store_true", help="call remediation_agent.run() if present")
    ap.add_argument("--provider", choices=list(DEFAULT_MODELS), help="triage LLM provider")
    ap.add_argument("--model", help="triage model name (sets TRIAGE_MODEL)")
    a = ap.parse_args()
    if a.model:
        os.environ["TRIAGE_MODEL"] = a.model
    sys.exit(orchestrate(a))


if __name__ == "__main__":
    main()
