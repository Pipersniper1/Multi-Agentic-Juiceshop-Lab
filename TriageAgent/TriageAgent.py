#!/usr/bin/env python3
"""
Triage Agent for the Track A pipeline (OWASP Juice Shop, local instance only).

Input : raw output from sqlmap, Dalfox, fuxploider (or a normalized JSON file)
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
  python triage_agent.py --sqlmap sqlmap.log http://localhost:3000/rest/products/search \
                         --dalfox dalfox.json \
                         --fuxploider fux.log http://localhost:3000/file-upload \
                         --out out/
  python triage_agent.py --normalized findings.json --out out/ --no-llm
"""
import argparse
import hashlib
import json
import os
import re
import sys
import time
from dataclasses import dataclass, field, asdict
from urllib.parse import urlparse

MODEL = os.environ.get("TRIAGE_MODEL", "claude-sonnet-5-5")
MAX_AGENT_TURNS = 12
MAX_LLM_ADJUST = 2.0  # LLM may move a score at most +/- this much

# --------------------------------------------------------------------------- #
# Logging
# --------------------------------------------------------------------------- #
class AgentLog:
    def __init__(self, path: str, agent: str = "triage", truncate: bool = True):
        self.path, self.agent = path, agent
        os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
        if truncate:
            open(path, "w").close()

    def child(self, agent: str) -> "AgentLog":
        """Same file, different agent name; used by the orchestrator so all agents share one log."""
        return AgentLog(self.path, agent, truncate=False)

    def write(self, kind: str, **data):
        rec = {"ts": time.strftime("%Y-%m-%dT%H:%M:%S"), "agent": self.agent, "kind": kind, **data}
        with open(self.path, "a") as f:
            f.write(json.dumps(rec) + "\n")
        return rec


# --------------------------------------------------------------------------- #
# Data model
# --------------------------------------------------------------------------- #
CLASS_META = {
    "sqli":   {"name": "SQL Injection",        "cwe": "CWE-89",  "cwe_name": "Improper Neutralization of Special Elements used in an SQL Command",
               "owasp": "A03:2021 - Injection", "base": 8.0},
    "xss":    {"name": "Cross-Site Scripting", "cwe": "CWE-79",  "cwe_name": "Improper Neutralization of Input During Web Page Generation",
               "owasp": "A03:2021 - Injection", "base": 6.0},
    "upload": {"name": "Unrestricted File Upload", "cwe": "CWE-434", "cwe_name": "Unrestricted Upload of File with Dangerous Type",
               "owasp": "A04:2021 - Insecure Design", "base": 7.0},
}


@dataclass
class Finding:
    id: str
    tool: str
    vuln_class: str                 # sqli | xss | upload
    url: str
    method: str = "GET"
    parameter: str = ""
    payload: str = ""
    technique: str = ""             # e.g. "union", "boolean-blind", "stored", "reflected"
    evidence: str = ""
    confidence: float = 0.7         # 0..1, how sure the tool is
    verified: bool = False          # tool confirmed exploitation, not just a heuristic hit
    requires_auth: bool = False
    code_exec: bool = False         # upload only: uploaded file executed
    dbms: str = ""
    # filled during triage
    sources: list = field(default_factory=list)
    duplicate_count: int = 1
    cwe: str = ""
    owasp: str = ""
    base_score: float = 0.0
    score: float = 0.0
    severity: str = ""
    exploitability: str = ""
    status: str = "open"            # open | false_positive | needs_verification
    notes: list = field(default_factory=list)


# --------------------------------------------------------------------------- #
# Parsers (raw tool output -> Finding)
# --------------------------------------------------------------------------- #
def _fid(*parts) -> str:
    return hashlib.sha1("|".join(map(str, parts)).encode()).hexdigest()[:8]


def parse_sqlmap(text: str, url: str) -> list:
    """Parse sqlmap's console/log output. Blocks look like:
         Parameter: q (GET)
             Type: boolean-based blind
             Title: AND boolean-based blind - WHERE or HAVING clause
             Payload: q=test' AND 1=1-- abc
    """
    findings = []
    dbms = ""
    m = re.search(r"back-end DBMS:\s*(.+)", text)
    if m:
        dbms = m.group(1).strip()
    blocks = re.split(r"(?m)^Parameter:\s*", text)[1:]
    for blk in blocks:
        head = blk.splitlines()[0]
        # "q (GET)"  |  "JSON email ((custom) POST)"  |  "email (POST)"
        pm = re.match(r"(.+?)\s*\(\(?(?:custom\)\s*)?(\w+)\)?\)", head)
        if not pm:
            continue
        param, method = pm.group(1).split()[-1], pm.group(2).upper()
        # a parameter block can hold several Type/Title/Payload triples
        for t in re.finditer(r"Type:\s*(.+?)\n\s*Title:\s*(.+?)\n\s*Payload:\s*(.+?)(?:\n\s*\n|\n\s*Type:|\Z)", blk, re.S):
            ttype, title, payload = (g.strip() for g in t.groups())
            findings.append(Finding(
                id=_fid("sqlmap", url, param, ttype),
                tool="sqlmap", vuln_class="sqli", url=url, method=method if method in ("GET", "POST") else "GET",
                parameter=param, payload=payload, technique=ttype.lower(),
                evidence=title, confidence=0.9, verified=True, dbms=dbms,
            ))
    return findings


def parse_dalfox(text: str) -> list:
    """Dalfox --format json output: a JSON list (or JSON lines) of result objects."""
    try:
        items = json.loads(text)
        if isinstance(items, dict):
            # Dalfox v3: {"findings": [...], "meta": {...}}; v2/JSONL: one finding object per record
            items = items["findings"] if isinstance(items.get("findings"), list) else [items]
    except json.JSONDecodeError:
        items = [json.loads(l) for l in text.splitlines() if l.strip().startswith("{")]
    findings = []
    for it in items:
        ftype = it.get("type", "")                      # V = verified, R = reflected, G = grep
        inject = it.get("inject_type", "")
        url = it.get("data", "")
        stored = "stored" in inject.lower() or "stored" in it.get("poc_type", "").lower()
        findings.append(Finding(
            id=_fid("dalfox", url, it.get("param", ""), it.get("payload", "")),
            tool="dalfox", vuln_class="xss", url=url, method=it.get("method", "GET"),
            parameter=it.get("param", ""), payload=it.get("payload", ""),
            technique="stored" if stored else "reflected",
            evidence=(it.get("evidence") or inject)[:300],
            confidence={"V": 0.95, "R": 0.5, "G": 0.3}.get(ftype, 0.5),
            verified=(ftype == "V"),
        ))
    return findings


def parse_fuxploider(text: str, url: str) -> list:
    """fuxploider logs lines like:
         Upload of 'tmpab12.php' with mime type application/x-httpd-php successful
         Code execution obtained ...        (only when it can fetch the file and see the payload run)
    We emit ONE finding per run if any dangerous file type was accepted (the server accepted a
    script/executable instead of rejecting it). `code_exec` is only set when fuxploider says so."""
    clean = re.sub(r"\x1b\[[0-9;]*m", "", text)
    accepted = re.findall(r"Upload of '([^']+)' with mime type (\S+) successful", clean)
    dangerous = re.compile(r"\.(php\d?|phtml|pht|phar|jsp\w?|asp|aspx|cgi|pl|py|sh|exe|html?|svg)$", re.I)
    bad = [(fn, mt) for fn, mt in accepted if dangerous.search(fn)]
    if not bad:
        return []
    exts = sorted({"." + fn.rsplit(".", 1)[-1].lower() for fn, _ in bad})
    exec_hit = bool(re.search(r"code execution (obtained|detected|found)|entry point.*code execution", clean, re.I))
    fn, mt = bad[0]
    return [Finding(
        id=_fid("fuxploider", url, "upload"),
        tool="fuxploider", vuln_class="upload", url=url, method="POST", parameter="file",
        payload=f"{fn} ({mt})", technique="dangerous-extension-accepted",
        evidence=f"{len(bad)} dangerous uploads accepted ({', '.join(exts[:8])}); "
                 f"{'code execution confirmed' if exec_hit else 'execution not confirmed'}",
        confidence=0.9 if exec_hit else 0.75, verified=True, code_exec=exec_hit,
    )]


def load_normalized(path: str) -> list:
    with open(path) as f:
        raw = json.load(f)
    allowed = Finding.__dataclass_fields__.keys()
    out = []
    for r in raw:
        r = {k: v for k, v in r.items() if k in allowed}
        r.setdefault("id", _fid(r.get("tool"), r.get("url"), r.get("parameter"), r.get("technique")))
        out.append(Finding(**r))
    return out


# --------------------------------------------------------------------------- #
# Deterministic triage: dedupe -> map -> score
# --------------------------------------------------------------------------- #
def endpoint_key(url: str) -> str:
    p = urlparse(url)
    path = p.path.lower()
    # Juice Shop is an Angular SPA with hash routes (/#/search?q=..): the route lives in the fragment
    if p.fragment.startswith("/"):
        path = path.rstrip("/") + "#" + p.fragment.split("?")[0].lower()
    path = re.sub(r"/\d+(?=/|$)", "/{id}", path).rstrip("/")
    return f"{p.netloc}{path}"


def dedupe(findings: list, log: AgentLog) -> list:
    merged = {}
    for f in findings:
        key = (f.vuln_class, endpoint_key(f.url), f.method.upper(), f.parameter.lower())
        if key not in merged:
            f.sources = [f.tool]
            merged[key] = f
            continue
        keep = merged[key]
        keep.duplicate_count += 1
        if f.tool not in keep.sources:
            keep.sources.append(f.tool)
        # keep the strongest evidence, but remember every technique that worked
        if (f.verified, f.confidence) > (keep.verified, keep.confidence):
            keep.payload, keep.evidence = f.payload, f.evidence
        if f.technique and f.technique not in keep.technique:
            keep.technique = f"{keep.technique} + {f.technique}" if keep.technique else f.technique
        keep.verified = keep.verified or f.verified
        keep.confidence = max(keep.confidence, f.confidence)
        keep.code_exec = keep.code_exec or f.code_exec
        keep.dbms = keep.dbms or f.dbms
        log.write("dedupe_merge", kept=keep.id, merged=f.id, key=list(key))
    return list(merged.values())


def map_and_score(f: Finding) -> Finding:
    meta = CLASS_META[f.vuln_class]
    f.cwe, f.owasp, f.base_score = f"{meta['cwe']}: {meta['cwe_name']}", meta["owasp"], meta["base"]
    s = meta["base"]
    t = f.technique
    if f.vuln_class == "sqli":
        if any(k in t for k in ("union", "error", "stacked")):
            s += 1.0
        if f.dbms:
            s += 0.5
    elif f.vuln_class == "xss":
        if t == "stored":
            s += 1.5
        if f.verified:
            s += 0.5
        else:
            s -= 1.0
    elif f.vuln_class == "upload":
        if f.code_exec:
            s += 2.0
    if f.requires_auth:
        s -= 1.0
    if f.duplicate_count > 1 and len(f.sources) > 1:
        s += 0.5  # independent tools agree
    f.score = max(0.0, min(10.0, round(s, 1)))
    f.severity = bucket(f.score)
    f.exploitability = "confirmed" if f.verified else ("likely" if f.confidence >= 0.6 else "unconfirmed")
    return f


def bucket(score: float) -> str:
    return "Critical" if score >= 9 else "High" if score >= 7 else "Medium" if score >= 4 else "Low"


def rank(findings: list) -> list:
    live = [f for f in findings if f.status != "false_positive"]
    fp = [f for f in findings if f.status == "false_positive"]
    live.sort(key=lambda f: (-f.score, -f.confidence, f.id))
    return live + fp


# --------------------------------------------------------------------------- #
# Agentic review (LLM tool-calling) + rule-based fallback
# --------------------------------------------------------------------------- #
TOOLS = [
    {"name": "get_finding",
     "description": "Get full details (payload, evidence, sources, score) for one finding by id.",
     "input_schema": {"type": "object", "properties": {"id": {"type": "string"}}, "required": ["id"]}},
    {"name": "adjust_score",
     "description": f"Adjust a finding's score by delta (bounded to +/-{MAX_LLM_ADJUST}). Use when exploitability/impact differs from what the baseline assumed. Give a concrete reason.",
     "input_schema": {"type": "object", "properties": {"id": {"type": "string"}, "delta": {"type": "number"}, "reason": {"type": "string"}},
                      "required": ["id", "delta", "reason"]}},
    {"name": "mark_false_positive",
     "description": "Mark a finding as a likely false positive. Only when the evidence itself shows the tool misread the response.",
     "input_schema": {"type": "object", "properties": {"id": {"type": "string"}, "reason": {"type": "string"}}, "required": ["id", "reason"]}},
    {"name": "request_verification",
     "description": "Ask the Scanning Agent to re-test this finding with a specific tool/approach. Use for unconfirmed or low-confidence findings.",
     "input_schema": {"type": "object", "properties": {"id": {"type": "string"}, "tool": {"type": "string", "enum": ["sqlmap", "dalfox", "fuxploider"]},
                                                       "instructions": {"type": "string"}}, "required": ["id", "tool", "instructions"]}},
    {"name": "finish",
     "description": "Call when the review is complete.",
     "input_schema": {"type": "object", "properties": {"summary": {"type": "string"}}, "required": ["summary"]}},
]

SYSTEM = """You are the Triage Agent in a secure-code-review pipeline testing a LOCAL OWASP Juice Shop instance.
You receive de-duplicated, CWE-mapped, baseline-scored findings from sqlmap, Dalfox and fuxploider.
Your job is to sanity-check the ranking: look at evidence and decide what to do with each finding.
- If evidence is weak or heuristic-only (unverified, low confidence), request_verification with a specific tool and instruction.
- If the evidence shows a tool misread the response, mark_false_positive with the reason.
- If impact is clearly higher/lower than the baseline assumed (e.g. DB type known + union technique; stored XSS on a page every user sees; upload that executes), adjust_score with a bounded delta and reason.
- Leave well-supported findings alone. Use get_finding when the summary isn't enough. Do not invent facts that aren't in the data.
Call finish when done."""


class Reviewer:
    def __init__(self, findings: list, log: AgentLog):
        self.by_id = {f.id: f for f in findings}
        self.log = log
        self.verification_requests = []
        self.done = False

    def call(self, name: str, args: dict, mode: str) -> str:
        self.log.write("tool_call", mode=mode, tool=name, args=args)
        f = self.by_id.get(args.get("id", ""))
        if name != "finish" and f is None:
            res = {"error": f"unknown finding id {args.get('id')}"}
        elif name == "get_finding":
            res = {k: v for k, v in asdict(f).items() if k not in ("notes",)}
        elif name == "adjust_score":
            delta = max(-MAX_LLM_ADJUST, min(MAX_LLM_ADJUST, float(args["delta"])))
            old = f.score
            f.score = max(0.0, min(10.0, round(f.score + delta, 1)))
            f.severity = bucket(f.score)
            f.notes.append(f"score {old}->{f.score}: {args['reason']}")
            res = {"id": f.id, "old": old, "new": f.score, "severity": f.severity}
            self.log.write("decision", mode=mode, action="adjust_score", id=f.id, old=old, new=f.score, reason=args["reason"])
        elif name == "mark_false_positive":
            f.status = "false_positive"
            f.notes.append(f"false positive: {args['reason']}")
            res = {"id": f.id, "status": f.status}
            self.log.write("decision", mode=mode, action="mark_false_positive", id=f.id, reason=args["reason"])
        elif name == "request_verification":
            f.status = "needs_verification" if f.status == "open" else f.status
            req = {"id": f.id, "tool": args["tool"], "url": f.url, "method": f.method, "parameter": f.parameter,
                   "instructions": args["instructions"]}
            self.verification_requests.append(req)
            f.notes.append(f"verification requested ({args['tool']}): {args['instructions']}")
            res = {"queued": True}
            self.log.write("decision", mode=mode, action="request_verification", **req)
        elif name == "finish":
            self.done = True
            res = {"ok": True}
            self.log.write("decision", mode=mode, action="finish", summary=args.get("summary", ""))
        else:
            res = {"error": f"unknown tool {name}"}
        return json.dumps(res)


def summarize_for_llm(findings: list) -> str:
    rows = []
    for f in findings:
        rows.append({"id": f.id, "class": f.vuln_class, "url": f.url, "method": f.method, "param": f.parameter,
                     "technique": f.technique, "verified": f.verified, "confidence": f.confidence,
                     "sources": f.sources, "dupes_merged": f.duplicate_count, "dbms": f.dbms,
                     "code_exec": f.code_exec, "score": f.score, "severity": f.severity,
                     "evidence": f.evidence[:160]})
    return json.dumps(rows, indent=1)


def llm_review(reviewer: Reviewer, findings: list, log: AgentLog, client=None) -> bool:
    """Returns True if the LLM review ran; False if unavailable (caller falls back).
    `client` can be injected for testing."""
    if client is None:
        if not os.environ.get("ANTHROPIC_API_KEY"):
            log.write("llm_unavailable", reason="ANTHROPIC_API_KEY not set")
            return False
        try:
            import anthropic
        except ImportError:
            log.write("llm_unavailable", reason="anthropic package not installed")
            return False
    client = client or anthropic.Anthropic()
    messages = [{"role": "user", "content": "Baseline-ranked findings:\n" + summarize_for_llm(findings)}]
    for turn in range(MAX_AGENT_TURNS):
        try:
            resp = client.messages.create(model=MODEL, max_tokens=2000, system=SYSTEM, tools=TOOLS, messages=messages)
        except Exception as e:  # network/auth/rate-limit: never crash the pipeline
            log.write("llm_error", turn=turn, error=f"{type(e).__name__}: {e}"[:300])
            return turn > 0  # keep decisions already made; on turn 0 let the caller fall back to rules
        messages.append({"role": "assistant", "content": resp.content})
        for block in resp.content:
            if block.type == "text" and block.text.strip():
                log.write("reasoning", mode="llm", turn=turn, text=block.text.strip()[:1000])
        calls = [b for b in resp.content if b.type == "tool_use"]
        if not calls:
            break
        results = [{"type": "tool_result", "tool_use_id": c.id, "content": reviewer.call(c.name, c.input, "llm")} for c in calls]
        messages.append({"role": "user", "content": results})
        if reviewer.done:
            break
    return True


def rule_review(reviewer: Reviewer, findings: list):
    """Offline fallback: same action space, simple rules driven by the findings' own fields."""
    for f in findings:
        if f.vuln_class == "xss" and not f.verified:
            if f.confidence < 0.4:
                reviewer.call("mark_false_positive", {"id": f.id, "reason": "grep-only match, no verified execution, confidence < 0.4"}, "rules")
            else:
                reviewer.call("request_verification", {"id": f.id, "tool": "dalfox",
                              "instructions": "Re-run with --use-headless to confirm script execution in a browser context."}, "rules")
        elif f.vuln_class == "sqli" and "time" in f.technique and len(f.sources) == 1:
            reviewer.call("request_verification", {"id": f.id, "tool": "sqlmap",
                          "instructions": "Time-based only: repeat with --technique=BEU and --time-sec=8 to rule out network jitter."}, "rules")
        elif f.vuln_class == "upload" and not f.code_exec and f.confidence < 0.8:
            reviewer.call("request_verification", {"id": f.id, "tool": "fuxploider",
                          "instructions": "Extension accepted but execution not shown; fetch uploaded file path and confirm served content-type."}, "rules")
    reviewer.call("finish", {"summary": "rule-based review complete"}, "rules")


# --------------------------------------------------------------------------- #
# Pipeline entry point (importable by the other agents)
# --------------------------------------------------------------------------- #
def apply_verification(findings: list, results: list, log: AgentLog):
    """Close the loop: fold the Scanning Agent's re-scan results back in (matched by finding id).
    results: [{"id": "...", "reproduced": true|false, "evidence": "...", "code_exec": false}]"""
    by_id = {f.id: f for f in findings}
    for r in results:
        f = by_id.get(r.get("id"))
        if f is None:
            log.write("verification_unmatched", id=r.get("id"))
            continue
        if r.get("reproduced"):
            f.verified, f.confidence = True, max(f.confidence, 0.95)
            f.code_exec = f.code_exec or bool(r.get("code_exec"))
            f.notes.append(f"re-verified by scanner: {r.get('evidence', '')}".strip())
            log.write("decision", mode="verification", action="confirmed", id=f.id, evidence=r.get("evidence", ""))
        else:
            f.status = "false_positive"
            f.notes.append(f"not reproduced on re-scan: {r.get('evidence', '')}".strip())
            log.write("decision", mode="verification", action="mark_false_positive", id=f.id, evidence=r.get("evidence", ""))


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
           verification_results: list = None, client=None, log: AgentLog = None) -> dict:
    log = log.child("triage") if log else AgentLog(os.path.join(out_dir, "agent_log.jsonl"))
    log.write("start", raw_count=len(raw_findings), model=MODEL if use_llm else None)

    findings = dedupe(raw_findings, log)
    if verification_results:
        apply_verification(findings, verification_results, log)
    findings = [map_and_score(f) for f in findings]
    findings = rank(findings)
    log.write("baseline_ranked", raw=len(raw_findings), unique=len(findings),
              ranking=[{"id": f.id, "score": f.score, "severity": f.severity, "status": f.status} for f in findings])

    live = [f for f in findings if f.status != "false_positive"]  # don't re-review settled false positives
    reviewer = Reviewer(live, log)
    ran_llm = use_llm and llm_review(reviewer, live, log, client=client)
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
    ap.add_argument("--sqlmap", nargs=2, metavar=("LOG", "URL"), action="append", default=[])
    ap.add_argument("--dalfox", metavar="JSON", action="append", default=[])
    ap.add_argument("--fuxploider", nargs=2, metavar=("LOG", "URL"), action="append", default=[])
    ap.add_argument("--normalized", metavar="JSON", action="append", default=[])
    ap.add_argument("--verification-results", metavar="JSON",
                    help="re-scan results from the Scanning Agent: [{id, reproduced, evidence}]")
    ap.add_argument("--out", default="out")
    ap.add_argument("--no-llm", action="store_true", help="skip the LLM and use the rule-based reviewer")
    a = ap.parse_args()

    raw = []
    for path, url in a.sqlmap:
        raw += parse_sqlmap(open(path).read(), url)
    for path in a.dalfox:
        raw += parse_dalfox(open(path).read())
    for path, url in a.fuxploider:
        raw += parse_fuxploider(open(path).read(), url)
    for path in a.normalized:
        raw += load_normalized(path)
    if not raw:
        sys.exit("No findings parsed. Check your input files.")

    vres = json.load(open(a.verification_results)) if a.verification_results else None
    res = triage(raw, a.out, use_llm=not a.no_llm, verification_results=vres)
    s = res["summary"]
    print(f"{s['raw_findings']} raw -> {s['unique_findings']} unique | FP: {s['false_positives']} | "
          f"needs verification: {s['needs_verification']} | mode: {s['review_mode']}")
    for f in res["findings"]:
        tag = "FP" if f["status"] == "false_positive" else f["severity"]
        print(f"  [{tag:8}] {f['score']:>4}  {f['cwe'].split(':')[0]:8} {f['method']:4} {f['url']} ({f['parameter']}) status={f['status']}")


if __name__ == "__main__":
    main()