#!/usr/bin/env python3
"""
Triage Agent for the Track A pipeline (OWASP Juice Shop, local instance only).

Input : the Scanning Agent's findings.json (--scan), or raw output from sqlmap, Dalfox,
        fuxploider, or a normalized JSON list
Output: triaged_findings.json  -> de-duplicated, CWE/OWASP-mapped, ranked findings
        verification_requests.json -> findings the triage agent wants the Scanning Agent to re-check
        agent_log.jsonl        -> every decision and tool call (for demo + report)

Two layers:
  1. Deterministic baseline: parse -> normalize -> dedupe -> map -> score.
  2. Agentic review: an LLM (Claude API, tool-calling) inspects the baseline ranking and
     decides, per finding, whether to adjust the score, mark a false positive, or request
     re-verification by the Scanning Agent. Decisions depend on prior tool output, not a script.
     If no API key is set, a rule-based fallback makes the same kinds of decisions so the
     pipeline still runs (the log records which mode produced each decision).

Usage:
  python triage_agent.py --scan ../scanning_agent/output/findings.json --out out/
  python triage_agent.py --sqlmap sqlmap.log http://localhost:3000/rest/products/search \
                         --dalfox dalfox.json \
                         --fuxploider fux.log http://localhost:3000/file-upload \
                         --out out/
  python triage_agent.py --normalized findings.json --out out/ --no-llm

Files: models.py (data, logging), parsers.py (input), scoring.py (dedupe, scores),
review.py (LLM and rule review), triage_agent.py (pipeline and command line).
"""
import argparse
import json
import os
import sys
from dataclasses import asdict

try:  # share the Scanning Agent's .env convention (GROQ_API_KEY, GROQ_MODEL, LLM_PROVIDER)
    from dotenv import load_dotenv
    load_dotenv()
except ImportError:
    pass

from models import AgentLog
from parsers import load_normalized, load_scan, parse_dalfox, parse_fuxploider, parse_sqlmap
from review import (DEFAULT_MODELS, Reviewer, apply_verification, llm_model, llm_review,
                    pick_provider, rule_review)
from scoring import bucket, dedupe, endpoint_key, map_and_score, rank


# --------------------------------------------------------------------------- #
# Pipeline entry point (importable by the other agents)
# --------------------------------------------------------------------------- #
def write_markdown(result: dict, path: str):
    s = result["summary"]
    lines = ["# Triage Report", "",
             f"- Raw findings: {s['raw_findings']} -> unique: {s['unique_findings']}",
             f"- False positives: {s['false_positives']} | needs verification: {s['needs_verification']}",
             f"- By severity: " + ", ".join(f"{k} {v}" for k, v in s["by_severity"].items()),
             f"- Review mode: {s['review_mode']}", "",
             "| # | Severity | Score | CWE | OWASP | Endpoint | Param | Status | Tools |",
             "|---|---|---|---|---|---|---|---|---|"]
    for i, f in enumerate(result["findings"], 1):
        sev = "FP" if f["status"] == "false_positive" else f["severity"]
        lines.append(f"| {i} | {sev} | {f['score']} | {f['cwe'].split(':')[0]} | {f['owasp']} | "
                     f"{f['method']} {f['url']} | {f['parameter']} | {f['status']} | {', '.join(f['sources'])} |")
    lines += ["", "## Agent notes", ""]
    for f in result["findings"]:
        if f["notes"]:
            lines.append(f"**{f['id']}** ({f['url']}, `{f['parameter']}`)")
            lines += [f"- {n}" for n in f["notes"]]
            lines.append("")
    with open(path, "w") as fh:
        fh.write("\n".join(lines))


def triage(raw_findings: list, out_dir: str = "out", use_llm: bool = True,
           verification_results: list = None, client=None, log: AgentLog = None, provider: str = None) -> dict:
    log = log.child("triage") if log else AgentLog(os.path.join(out_dir, "agent_log.jsonl"))
    provider = provider or ("anthropic" if client else pick_provider())
    log.write("start", raw_count=len(raw_findings), provider=provider if use_llm else None,
              model=llm_model(provider) if use_llm and provider else None)

    findings = dedupe(raw_findings, log)
    if verification_results:
        apply_verification(findings, verification_results, log)
    findings = [map_and_score(f) for f in findings]
    findings = rank(findings)
    log.write("baseline_ranked", raw=len(raw_findings), unique=len(findings),
              ranking=[{"id": f.id, "score": f.score, "severity": f.severity, "status": f.status} for f in findings])

    live = [f for f in findings if f.status != "false_positive"]  # don't re-review settled false positives
    reviewer = Reviewer(live, log)
    ran_llm = use_llm and llm_review(reviewer, live, log, client=client, provider=provider)
    if not ran_llm:
        rule_review(reviewer, live)

    findings = rank(findings)
    result = {
        "summary": {
            "raw_findings": len(raw_findings),
            "unique_findings": len(findings),
            "false_positives": sum(f.status == "false_positive" for f in findings),
            "needs_verification": sum(f.status == "needs_verification" for f in findings),
            "by_severity": {s: sum(f.severity == s and f.status != "false_positive" for f in findings)
                            for s in ("Critical", "High", "Medium", "Low")},
            "review_mode": "llm" if ran_llm else "rules",
        },
        "findings": [asdict(f) for f in findings],
    }
    os.makedirs(out_dir, exist_ok=True)
    with open(os.path.join(out_dir, "triaged_findings.json"), "w") as fh:
        json.dump(result, fh, indent=2)
    with open(os.path.join(out_dir, "verification_requests.json"), "w") as fh:
        json.dump(reviewer.verification_requests, fh, indent=2)
    write_markdown(result, os.path.join(out_dir, "triage_report.md"))
    log.write("end", **result["summary"])
    return result


def main():
    ap = argparse.ArgumentParser(description="Triage Agent (Juice Shop, local only)")
    ap.add_argument("--scan", metavar="JSON", action="append", default=[],
                    help="the Scanning Agent's findings.json")
    ap.add_argument("--sqlmap", nargs=2, metavar=("LOG", "URL"), action="append", default=[])
    ap.add_argument("--dalfox", metavar="JSON", action="append", default=[])
    ap.add_argument("--fuxploider", nargs=2, metavar=("LOG", "URL"), action="append", default=[])
    ap.add_argument("--normalized", metavar="JSON", action="append", default=[])
    ap.add_argument("--verification-results", metavar="JSON",
                    help="re-scan results from the Scanning Agent: [{id, reproduced, evidence}]")
    ap.add_argument("--out", default="out")
    ap.add_argument("--no-llm", action="store_true", help="skip the LLM and use the rule-based reviewer")
    ap.add_argument("--provider", choices=list(DEFAULT_MODELS), help="LLM provider (default: whichever API key is set)")
    ap.add_argument("--model", help="model name (overrides TRIAGE_MODEL and the provider default)")
    a = ap.parse_args()
    if a.model:
        os.environ["TRIAGE_MODEL"] = a.model

    raw = []
    for path, url in a.sqlmap:
        raw += parse_sqlmap(open(path).read(), url)
    for path in a.dalfox:
        raw += parse_dalfox(open(path).read())
    for path, url in a.fuxploider:
        raw += parse_fuxploider(open(path).read(), url)
    for path in a.scan:
        found, _, skipped = load_scan(path)
        raw += found
        if skipped:
            print(f"warning: skipped unknown findings: {skipped}", file=sys.stderr)
    for path in a.normalized:
        raw += load_normalized(path)
    if not raw and not a.scan:        # a clean scan is a valid (empty) result
        sys.exit("No findings parsed. Check your input files.")

    vres = json.load(open(a.verification_results)) if a.verification_results else None
    res = triage(raw, a.out, use_llm=not a.no_llm, verification_results=vres, provider=a.provider)
    s = res["summary"]
    print(f"{s['raw_findings']} raw -> {s['unique_findings']} unique | FP: {s['false_positives']} | "
          f"needs verification: {s['needs_verification']} | mode: {s['review_mode']}")
    for f in res["findings"]:
        tag = "FP" if f["status"] == "false_positive" else f["severity"]
        print(f"  [{tag:8}] {f['score']:>4}  {f['cwe'].split(':')[0]:8} {f['method']:4} {f['url']} ({f['parameter']}) status={f['status']}")


if __name__ == "__main__":
    main()
