"""Deterministic triage: dedupe, CWE/OWASP mapping, scoring and ranking."""
import re
from urllib.parse import urlparse

from models import CLASS_META, AgentLog, Finding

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
        if "stored" in t:
            s += 1.5
        elif "dom" in t:                      # executed in a real browser (headless probe)
            s += 1.0
        if f.verified:
            s += 0.5
        else:
            s -= 1.0
    elif f.vuln_class == "upload":
        if f.code_exec:
            s += 2.0
    elif f.vuln_class == "xxe":
        if f.verified:                        # local file contents came back in the response
            s += 0.5
    if f.vuln_class != "xss" and not f.verified:  # xss is already adjusted above
        s -= 1.0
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
