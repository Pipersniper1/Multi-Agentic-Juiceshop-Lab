#!/usr/bin/env python3
"""
Runs the full multi-agent pipeline against a LOCAL OWASP Juice Shop instance.
Place this file at the repo root, next to Scanning_Agent/, TriageAgent/,
Remediation_Agent/ and remediation_tests/.

    1. Scanning Agent  (Scanning_Agent/agent.py)    -> Scanning_Agent/output/findings.json
    2. Triage Agent    (TriageAgent/triage_agent.py) -> triaged_findings.json + verification_requests.json
    3. Verification loop: the triage agent asks for re-checks, the orchestrator runs the
       requested scanner via tools.py and feeds the verdicts back into triage.
       Repeats until nothing new is requested or --max-rounds is reached.
    4. Remediation Agent (Remediation_Agent/RemediationAgent.py): runs automatically.
       The orchestrator writes the test plan itself (plan.json) for every finding it has a
       security test for, prepares the Juice Shop source checkout if needed, and runs it.
    5. Final report: output/final_report.md + final_report.json, covering every stage.

Everything the orchestrator decides (run a re-check, skip it, stop) is written to the same
agent_log.jsonl the triage agent uses, so the demo shows one continuous decision trail.

Usage (from the repo root):
  python3 orchestrator.py                                  # scan + triage + verify + remediate + report
  python3 orchestrator.py --skip-scan                      # reuse the last scan
  python3 orchestrator.py --no-remediation                 # stop after triage
  python3 orchestrator.py --no-llm                         # rule-based triage only
  python3 orchestrator.py --source ~/juice-shop --plan plan.json   # use your own source / plan
"""
import argparse
import importlib.util
import json
import os
import shutil
import subprocess
import sys
from datetime import datetime, timezone
from urllib.parse import urlparse

# --------------------------------------------------------------------------- #
# Repo layout: the agents live in sibling folders, so put them on the import path
# --------------------------------------------------------------------------- #
ROOT = os.path.dirname(os.path.abspath(__file__))
SCAN_DIR = os.path.join(ROOT, "Scanning_Agent")
TRIAGE_DIR = os.path.join(ROOT, "TriageAgent")
REMEDIATION_SCRIPT = os.path.join(ROOT, "Remediation_Agent", "RemediationAgent.py")
CHECKS_SCRIPT = os.path.join(ROOT, "remediation_tests", "checks.py")
for _d in (SCAN_DIR, TRIAGE_DIR):
    if _d not in sys.path:
        sys.path.insert(0, _d)

try:  # a root-level .env wins over Scanning_Agent/.env (load_dotenv never overrides set vars)
    from dotenv import load_dotenv
    for _p in (os.path.join(ROOT, ".env"), os.path.join(SCAN_DIR, ".env")):
        if os.path.exists(_p):
            load_dotenv(_p)
except ImportError:
    pass


def _load_triage_modules():
    """TriageAgent/ ships Models.py, Scoring.py, Parsers.py and Review.py, but the triage code
    imports them in lowercase (`from models import ...`). That works on Windows/macOS and breaks
    on Linux. Register them under their lowercase names (in dependency order) so the repo runs
    as-is on every OS, whatever the capitalization."""
    for name in ("models", "scoring", "parsers", "review"):
        if name in sys.modules:
            continue
        match = next((f for f in os.listdir(TRIAGE_DIR) if f.lower() == name + ".py"), None)
        if match is None:
            sys.exit(f"[!] TriageAgent/{name}.py not found; is this file at the repo root?")
        spec = importlib.util.spec_from_file_location(name, os.path.join(TRIAGE_DIR, match))
        module = importlib.util.module_from_spec(spec)
        sys.modules[name] = module
        spec.loader.exec_module(module)


_load_triage_modules()

import agent                      # noqa: E402  Scanning Agent
import tools                      # noqa: E402  scanner wrappers (also used for re-verification)
import triage_agent as TA         # noqa: E402  Triage Agent
from llm import LLMError          # noqa: E402
from models import AgentLog       # noqa: E402
from parsers import load_scan     # noqa: E402
from review import DEFAULT_MODELS  # noqa: E402

DEFAULT_OUT = os.path.join(ROOT, "output", "triage")
DEFAULT_SOURCE = os.path.expanduser("~/juice-shop")
JUICE_SHOP_REPO = "https://github.com/juice-shop/juice-shop"

LOGIN_BODY = '{"email":"test","password":"test"}'
# Fixed, vetted flags for re-checks. The triage LLM's free-text "instructions" are logged
# but NEVER passed to a scanner as arguments (that would let model output inject flags).
SQLMAP_RECHECK_ARGS = "--level=2 --risk=2"
# Only these tools can *disprove* a finding. dalfox (HTTP-only) and fuxploider (needs a
# scrapeable form) routinely find nothing on Juice Shop, so a negative from them is not a verdict.
NEGATIVE_IS_CONCLUSIVE = {"sqlmap", "xss_probe", "upload_probe"}

# Findings the orchestrator knows how to test after a patch:
# (vuln_class, URL path) -> (check name in remediation_tests/checks.py, source file to edit)
REMEDIATION_TARGETS = {
    ("sqli", "/rest/products/search"): ("search_sqli", "routes/search.ts"),
    ("sqli", "/rest/user/login"): ("login_sqli", "routes/login.ts"),
    ("upload", "/file-upload"): ("upload_type", "routes/fileUpload.ts"),
    # DOM XSS lives in the Angular frontend; keyed by its hash route. Source-level check
    # (see remediation_tests/checks.py search_xss) because rebuilding Angular is too slow.
    ("xss", "#/search"): ("search_xss", "frontend/src/app/search-result/search-result.component.ts"),
}


def _route(url: str) -> str:
    """URL path for API findings, or the Angular hash route (#/search) for SPA findings."""
    p = urlparse(url or "")
    if p.fragment.startswith("/"):
        return "#" + p.fragment.split("?")[0].rstrip("/")
    return p.path.rstrip("/")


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
    verdict = {"id": fid, "tool": tool, "reproduced": None, "evidence": "", "code_exec": False}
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
# Stage 4: Remediation Agent
# --------------------------------------------------------------------------- #
def _run_setup_cmd(cmd, cwd, log, label):
    print(f"          $ {' '.join(cmd)}")
    log.write("tool_call", tool=label, argv=cmd, cwd=cwd)
    # Cypress (Juice Shop's browser e2e suite) isn't needed here; skipping its binary
    # download saves time and avoids a common install failure.
    env = dict(os.environ, CYPRESS_INSTALL_BINARY="0")
    code = subprocess.run(cmd, cwd=cwd, env=env).returncode
    log.write("tool_result", tool=label, exit_code=code)
    return code


def prepare_source(source: str, log: AgentLog):
    """Make sure a buildable Juice Shop source checkout exists. Returns None if ready,
    otherwise a reason string explaining why remediation must be skipped."""
    for exe in ("git", "node", "npm"):
        if shutil.which(exe) is None:
            return (f"'{exe}' is not installed. Remediation runs Juice Shop from source and needs "
                    "Node.js 20+ (see README: install with nvm).")
    if not os.path.isdir(source):
        print(f"[remediation] no source checkout at {source}; cloning Juice Shop (one-time)...")
        if _run_setup_cmd(["git", "clone", "--depth", "1", JUICE_SHOP_REPO, source], ROOT, log, "git_clone") != 0:
            return f"could not clone {JUICE_SHOP_REPO}"
    if not os.path.isdir(os.path.join(source, ".git")):
        return f"{source} is not a git checkout (needed so patches can be diffed)"
    if not os.path.isdir(os.path.join(source, "node_modules")):
        print("[remediation] installing Juice Shop dependencies (one-time, can take 10+ minutes)...")
        if _run_setup_cmd(["npm", "install"], source, log, "npm_install") != 0:
            return f"'npm install' failed in {source}; run it there by hand to see why"
    return None


def build_plan(triaged_path: str, source: str, plan_path: str, log: AgentLog) -> dict:
    """Write plan.json for every live finding that has a known security test.
    Each patched copy gets the dependencies copied from the prepared checkout (fast)
    instead of a full npm install per attempt."""
    triaged = _read_json(triaged_path, {"findings": []})
    copy_deps = (f'cp -a "{source}/node_modules" . && '
                 f'if [ -d "{source}/frontend/dist" ]; then mkdir -p frontend && '
                 f'cp -a "{source}/frontend/dist" frontend/; fi')
    plan, used = {}, set()
    for f in triaged["findings"]:
        if f.get("status") == "false_positive":
            continue
        target = REMEDIATION_TARGETS.get((f.get("vuln_class"), _route(f.get("url", ""))))
        if not target or target[0] in used:      # one patch per vulnerable code path
            continue
        check, src_file = target
        used.add(check)
        plan[f["id"]] = {
            # source-only checks need no node_modules copy (saves ~1 GB and a minute per attempt)
            "setup": ["true"] if check == "search_xss" else ["bash", "-c", copy_deps],
            "smoke": [sys.executable, CHECKS_SCRIPT, check, "smoke"],
            "security": [sys.executable, CHECKS_SCRIPT, check, "security"],
            "files": [src_file],
        }
    with open(plan_path, "w", encoding="utf-8") as fh:
        json.dump(plan, fh, indent=2)
    log.write("decision", action="build_remediation_plan", plan=plan_path,
              findings={fid: p["files"][0] for fid, p in plan.items()})
    return plan


def run_remediation(source: str, plan: str, triaged_path: str, out_dir: str, timeout: int, log: AgentLog):
    """Run RemediationAgent.py through its own command line. It refuses an --out directory
    that already exists, so each run gets a fresh timestamped one."""
    out = os.path.join(out_dir, "remediation_" + datetime.now().strftime("%Y%m%d_%H%M%S"))
    cmd = [sys.executable, REMEDIATION_SCRIPT, "--source", source, "--triage", triaged_path,
           "--plan", plan, "--out", out, "--timeout", str(timeout)]
    log.write("stage_start", stage="remediation", out=out)
    print(f"\n[remediation] {' '.join(cmd[1:])}")
    code = subprocess.run(cmd).returncode
    log.write("stage_end", stage="remediation", exit_code=code, out=out)
    return {"exit_code": code, "out_dir": out, "report": os.path.join(out, "remediation_report.json")}


# --------------------------------------------------------------------------- #
# Stage 5: one final report covering every stage
# --------------------------------------------------------------------------- #
def write_final_report(summary: dict, findings_path: str, result: dict, out_root: str):
    scan = _read_json(findings_path, {}) or {}
    meta = scan.get("scan_metadata", {})
    remediation = summary.get("remediation") or {}
    rem_report = _read_json(remediation.get("report", ""), {}) if remediation.get("report") else {}
    rem_by_id = {r["id"]: r for r in (rem_report or {}).get("findings", [])}

    # ---- JSON: everything in one file ----
    final = {
        "target": summary["target"],
        "finished_at": summary["finished_at"],
        "scan": {"metadata": meta, "findings": scan.get("findings", [])},
        "triage": {"rounds": summary["triage_rounds"], "final": result["summary"],
                   "findings": result["findings"]},
        "verification": summary["verification_verdicts"],
        "remediation": {"run": remediation, "report": rem_report},
    }
    json_path = os.path.join(out_root, "final_report.json")
    with open(json_path, "w", encoding="utf-8") as fh:
        json.dump(final, fh, indent=2)

    # ---- Markdown: the human-readable version ----
    L = ["# Final Pipeline Report — Agentic Secure-Code Review (Track A)", "",
         f"- **Target:** {summary['target']}",
         f"- **Finished:** {summary['finished_at']}", ""]

    s = result["summary"]
    resolved = sum(r.get("status") == "resolved" for r in rem_by_id.values())
    L += ["## Summary", "",
          f"- Scanner recorded **{len(scan.get('findings', []))}** finding(s)",
          f"- Triage: **{s['unique_findings']}** unique · {s['false_positives']} false positive(s) · "
          f"{s['needs_verification']} still need verification · review mode `{s['review_mode']}`",
          "- By severity: " + ", ".join(f"{k} {v}" for k, v in s["by_severity"].items()),
          f"- Verification re-checks run: **{len(summary['verification_verdicts'])}**"]
    if remediation.get("skipped"):
        L.append(f"- Remediation: **skipped** — {remediation['skipped']}")
    elif rem_by_id:
        L.append(f"- Remediation: **{resolved}** of {sum(bool(r.get('attempts')) for r in rem_by_id.values())} "
                 f"attempted finding(s) resolved and re-tested")
    L.append("")

    # Stage 1
    L += ["## 1. Scanning Agent", "",
          f"Model: `{meta.get('model', '?')}` · steps used: {meta.get('steps_used', '?')}", ""]
    if meta.get("summary"):
        L += [f"> {meta['summary']}", ""]
    L += ["| ID | Class | Tool | Endpoint | Confidence |", "|---|---|---|---|---|"]
    for f in scan.get("findings", []):
        L.append(f"| {f.get('id')} | {f.get('vuln_class')} | {f.get('tool')} | {f.get('endpoint')} | {f.get('confidence')} |")
    L.append("")

    # Stage 2
    L += ["## 2. Triage Agent", "", "| Round | Unique | False pos. | Needs verification | Mode |",
          "|---|---|---|---|---|"]
    for r in summary["triage_rounds"]:
        L.append(f"| {r['round']} | {r['unique_findings']} | {r['false_positives']} | "
                 f"{r['needs_verification']} | {r['review_mode']} |")
    L += ["", "**Final ranking**", "",
          "| # | Severity | Score | CWE | Endpoint | Param | Status | Remediation |",
          "|---|---|---|---|---|---|---|---|"]
    for i, f in enumerate(result["findings"], 1):
        sev = "FP" if f["status"] == "false_positive" else f["severity"]
        rem = rem_by_id.get(f["id"], {}).get("status", "—")
        rem = {"needs_verification_plan": "no fix test", "skipped_false_positive": "skipped (FP)",
               "skipped_out_of_scope": "out of scope"}.get(rem, rem)
        L.append(f"| {i} | {sev} | {f['score']} | {f['cwe'].split(':')[0]} | {f['method']} {f['url']} | "
                 f"{f['parameter']} | {f['status']} | {rem} |")
    L.append("")

    # Stage 3
    L += ["## 3. Verification loop", ""]
    if summary["verification_verdicts"]:
        L += ["| Finding | Tool | Reproduced | Evidence |", "|---|---|---|---|"]
        for v in summary["verification_verdicts"]:
            rep = {True: "yes", False: "no"}.get(v["reproduced"], "inconclusive")
            ev = (v.get("evidence") or "").replace("\n", " ").replace("|", "/")[:120]
            L.append(f"| {v['id']} | {v.get('tool', '?')} | {rep} | {ev} |")
    else:
        L.append("No re-checks were requested.")
    L.append("")

    # Stage 4
    L += ["## 4. Remediation Agent", ""]
    if remediation.get("skipped"):
        L += [f"Skipped: {remediation['skipped']}", ""]
    elif not rem_by_id:
        L += ["No remediation report was produced"
              + (f" (agent exit code {remediation.get('exit_code')})." if remediation else "."), ""]
    else:
        for fid, r in rem_by_id.items():
            if not r.get("attempts"):
                continue
            L += [f"### {fid} ({r.get('class')}) — **{r.get('status')}**", ""]
            for a in r["attempts"]:
                L.append(f"- Attempt `{a.get('checkout')}`: {a.get('status')}")
            if r.get("before"):
                L += ["", f"**Before:** {r['before']}", "", f"**After:** {r['after']}"]
            patch = r.get("patch")
            patch_path = os.path.join(remediation["out_dir"], patch) if patch else ""
            if patch_path and os.path.exists(patch_path):
                with open(patch_path, encoding="utf-8", errors="replace") as fh:
                    L += ["", "```diff", fh.read().rstrip(), "```"]
            L.append("")
        skipped = [f"{fid} ({r.get('class')}, {r.get('status')})" for fid, r in rem_by_id.items() if not r.get("attempts")]
        if skipped:
            L += ["Not attempted: " + ", ".join(skipped) + ". Automated fix tests exist for search SQLi, "
                  "login SQLi, file upload and the search-page DOM XSS (one patch per vulnerable code path, "
                  "so duplicate findings of the same bug are not patched twice).", ""]
        if any(r.get("class") == "xss" and r.get("attempts") for r in rem_by_id.values()):
            L += ["_XSS fix verification is source-level: it confirms the URL search term no longer goes "
                  "through `bypassSecurityTrustHtml` (so Angular's sanitizer applies) and that the component "
                  "still parses. The Angular frontend is not rebuilt, so the fix is not exercised in a browser._", ""]

    # Files
    L += ["## Output files", "",
          f"- Triage report: `{os.path.relpath(summary['outputs']['triage_report.md'], ROOT)}`",
          f"- Decision log: `{os.path.relpath(summary['outputs']['agent_log.jsonl'], ROOT)}`",
          f"- Scanner log: `{os.path.relpath(agent.TEXT_LOG, ROOT)}`"]
    if remediation.get("out_dir"):
        L.append(f"- Remediation run: `{os.path.relpath(remediation['out_dir'], ROOT)}`")
    L.append(f"- Everything as JSON: `{os.path.relpath(json_path, ROOT)}`")

    md_path = os.path.join(out_root, "final_report.md")
    with open(md_path, "w", encoding="utf-8") as fh:
        fh.write("\n".join(L) + "\n")
    return md_path, json_path


# --------------------------------------------------------------------------- #
# Pipeline
# --------------------------------------------------------------------------- #
def orchestrate(a) -> int:
    tools._assert_local(a.target)                       # refuse non-local targets up front
    a.source = os.path.abspath(os.path.expanduser(a.source))
    if a.plan:
        a.plan = os.path.abspath(os.path.expanduser(a.plan))
        if not os.path.exists(a.plan):
            print(f"[!] --plan path does not exist: {a.plan}")
            return 1
    os.makedirs(a.out, exist_ok=True)
    log = AgentLog(os.path.join(a.out, "agent_log.jsonl"), agent="orchestrator")  # triage logs via log.child("triage")
    log.write("pipeline_start", target=a.target, skip_scan=a.skip_scan, llm=not a.no_llm,
              verify=not a.no_verify, max_rounds=a.max_rounds, remediation=not a.no_remediation)

    # ---- 1. scan ----
    if a.skip_scan:
        findings_path = os.path.abspath(a.scan_file)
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

    # ---- 4. remediation ----
    triaged_path = os.path.join(a.out, "triaged_findings.json")
    remediation = None
    if a.no_remediation:
        log.write("stage_skipped", stage="remediation", reason="--no-remediation")
        remediation = {"skipped": "--no-remediation was given"}
    else:
        print("\n[remediation] preparing...")
        reason = prepare_source(a.source, log)
        plan_path = a.plan
        if reason is None and not plan_path:
            plan_path = os.path.join(a.out, "plan.json")
            plan = build_plan(triaged_path, a.source, plan_path, log)
            if not plan:
                reason = "no live finding matches a remediation test (search SQLi, login SQLi, file upload, search XSS)"
            else:
                print(f"[remediation] plan written for {len(plan)} finding(s) -> {plan_path}")
        if reason:
            print(f"[remediation] skipped: {reason}")
            log.write("stage_skipped", stage="remediation", reason=reason)
            remediation = {"skipped": reason}
        else:
            remediation = run_remediation(a.source, plan_path, triaged_path, a.out, a.remediation_timeout, log)

    # ---- 5. wrap up ----
    summary = {
        "target": a.target,
        "finished_at": _now(),
        "scan_findings_file": findings_path,
        "triage_rounds": rounds,
        "verification_verdicts": list(verdicts.values()),
        "final": result["summary"],
        "remediation": remediation,
        "outputs": {n: os.path.join(a.out, n) for n in
                    ("triaged_findings.json", "verification_requests.json", "triage_report.md", "agent_log.jsonl")},
    }
    with open(os.path.join(a.out, "pipeline_summary.json"), "w", encoding="utf-8") as fh:
        json.dump(summary, fh, indent=2)
    out_root = os.path.dirname(os.path.abspath(a.out))     # output/ (one level above output/triage)
    md_path, json_path = write_final_report(summary, findings_path, result, out_root)
    log.write("pipeline_end", final_report=md_path, **result["summary"])

    print("\n=== Final ranking ===")
    for f in result["findings"]:
        tag = "FP" if f["status"] == "false_positive" else f["severity"]
        print(f"  [{tag:8}] {f['score']:>4}  {f['cwe'].split(':')[0]:8} {f['method']:4} {f['url']} "
              f"({f['parameter']}) status={f['status']}")
    rem_report = _read_json((remediation or {}).get("report", ""), {}) if (remediation or {}).get("report") else {}
    if rem_report:
        print("\n=== Remediation ===")
        for r in rem_report.get("findings", []):
            if r.get("attempts"):
                print(f"  {r['id']}  {r['class']:7} {r['status']}")
    print(f"\n[*] FINAL REPORT -> {md_path}")
    print(f"[*] Full JSON    -> {json_path}")
    if remediation and remediation.get("exit_code") not in (None, 0):
        print(f"[!] Remediation Agent exited with code {remediation['exit_code']}; see {remediation['out_dir']}")
        return 1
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
    ap.add_argument("--no-remediation", action="store_true", help="stop after triage")
    ap.add_argument("--source", metavar="DIR", default=DEFAULT_SOURCE,
                    help="Juice Shop source checkout (default ~/juice-shop; cloned automatically if missing)")
    ap.add_argument("--plan", metavar="JSON",
                    help="your own remediation plan (default: generated from the triaged findings)")
    ap.add_argument("--remediation-timeout", type=int, default=1200,
                    help="seconds per remediation build/test step (default 1200)")
    ap.add_argument("--provider", choices=list(DEFAULT_MODELS), help="triage LLM provider")
    ap.add_argument("--model", help="triage model name (sets TRIAGE_MODEL)")
    a = ap.parse_args()
    if a.model:
        os.environ["TRIAGE_MODEL"] = a.model
    sys.exit(orchestrate(a))


if __name__ == "__main__":
    main()
