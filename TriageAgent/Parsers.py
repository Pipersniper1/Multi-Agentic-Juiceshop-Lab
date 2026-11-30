"""Raw tool output and Scanning Agent findings.json -> Finding objects."""
import hashlib
import json
import os
import re
from urllib.parse import urlparse, unquote

from models import CLASS_META, Finding
from scoring import endpoint_key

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
        for t in re.finditer(r"Type:\s*(.+?)\n\s*Title:\s*(.+?)\n\s*Payload:[ \t]*([^\n]+)", blk, re.S):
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


# --------------------------------------------------------------------------- #
# Scanning Agent adapter: findings.json -> Finding
#
# The scanner records {id, vuln_class, tool, endpoint, parameter, confidence, evidence,
# raw_output, subtype, ...} with vuln_class in sqli|xss|file_upload and confidence in
# confirmed|suspected. Triage does NOT trust those labels blindly; it re-derives strength
# from the evidence (Dalfox [V]/[R]/[G] markers, sqlmap's own injection blocks, fuxploider's
# "Upload of ... successful" lines) and from the scanner's raw logs when they are readable.
# --------------------------------------------------------------------------- #
CLASS_ALIASES = {"file_upload": "upload", "file-upload": "upload", "fileupload": "upload"}
DALFOX_LEVELS = {"V": 0.95, "R": 0.5, "G": 0.3}   # verified / reflected only / grep only


def _resolve_raw(raw_path, base_dirs):
    """The scanner stores raw_output relative to its own folder; try a few likely bases."""
    if not raw_path:
        return None
    for b in ([""] if os.path.isabs(raw_path) else base_dirs):
        p = raw_path if not b else os.path.join(b, raw_path)
        if os.path.isfile(p):
            return p
    return None


def _first_query_param(url: str) -> str:
    p = urlparse(url)
    q = p.query or (p.fragment.split("?", 1)[1] if "?" in p.fragment else "")
    return q.split("&")[0].split("=")[0] if q else ""


def scan_item_to_finding(it: dict, base_dirs: list):
    """Convert one scanning-agent finding. Returns None if the vulnerability class is unknown."""
    raw_cls = str(it.get("vuln_class") or "").lower()
    vc = CLASS_ALIASES.get(raw_cls, raw_cls)
    subtype = str(it.get("subtype") or "").lower()
    if vc == "upload" and not subtype and re.search(r"\bxxe\b|/etc/passwd", str(it.get("evidence") or ""), re.I):
        subtype = "xxe"
    if vc == "upload" and subtype == "xxe":
        vc = "xxe"                                   # different weakness: CWE-611, not CWE-434
    if vc not in CLASS_META:
        return None
    tool = str(it.get("tool") or "unknown").lower()
    url = str(it.get("endpoint") or "")
    param = str(it.get("parameter") or "")
    confirmed = str(it.get("confidence") or "confirmed").lower() != "suspected"
    evidence = str(it.get("evidence") or "")

    raw_file = _resolve_raw(it.get("raw_output"), base_dirs)
    raw_text = ""
    if raw_file:
        with open(raw_file, errors="replace") as fh:
            raw_text = fh.read(300000)

    f = Finding(id="", tool=tool, vuln_class=vc, url=url,
                method="POST" if vc in ("upload", "xxe") else "GET",
                parameter=param, technique=subtype, evidence=evidence[:300],
                confidence=0.9 if confirmed else 0.5, verified=confirmed,
                scanner_id=str(it.get("id") or ""), raw_output=str(it.get("raw_output") or ""))
    cmd = re.search(r"^CMD:.*$", raw_text, re.M)     # the scanner logs the exact command it ran
    if cmd and "--data" in cmd.group(0):
        f.method = "POST"

    if tool == "sqlmap":
        mine = parse_sqlmap(raw_text, url) if raw_text else []
        exact = [m for m in mine if m.parameter == param]
        sel = exact or mine
        if sel:                                      # sqlmap printed a concrete injection proof
            if not exact:
                f.parameter = sel[0].parameter       # e.g. scanner recorded "JSON" instead of "email"
            f.technique = " + ".join(dict.fromkeys(m.technique for m in sel))
            f.payload, f.dbms, f.method = sel[0].payload, sel[0].dbms, sel[0].method
            f.confidence, f.verified = 0.9, True
        else:
            kinds = re.findall(r"boolean-based blind|time-based blind|error-based|union query|stacked queries",
                               evidence, re.I)
            f.technique = " + ".join(dict.fromkeys(k.lower() for k in kinds)) or "sqli"
            m = re.search(r"back-end DBMS:\s*(.+)", evidence)
            f.dbms = m.group(1).strip() if m else ""
    elif tool == "dalfox":
        m = re.search(r"\[(V|R|G)\]", evidence)
        if m:                                        # [R]/[G] are NOT proof of execution
            f.confidence, f.verified = DALFOX_LEVELS[m.group(1)], m.group(1) == "V"
        f.technique = "stored" if re.search(r"stored", evidence, re.I) else "reflected"
        u = re.search(r"https?://\S+", evidence)
        f.payload = u.group(0) if u else ""
    elif tool == "fuxploider":
        mine = parse_fuxploider(raw_text, url) if raw_text else []
        if mine:
            m = mine[0]
            f.technique, f.payload, f.evidence = m.technique, m.payload, m.evidence
            f.confidence, f.verified, f.code_exec = m.confidence, True, m.code_exec
        else:                                        # scanner only saw "valid extension": weak signal
            f.technique, f.confidence, f.verified = "extension-allowed", 0.5, False
    elif tool == "upload_probe":
        f.technique = "xxe" if vc == "xxe" else (subtype or "type-bypass")
        f.payload = "XML external entity file:///etc/passwd" if vc == "xxe" else ""
    elif tool == "xss_probe":                        # real browser executed the payload
        f.technique, f.confidence, f.verified = "dom", 0.95, True
        f.payload = unquote(urlparse(url).fragment.split("=", 1)[-1])

    f.technique = f.technique or subtype or vc
    f.parameter = f.parameter or _first_query_param(url) or ("file" if vc in ("upload", "xxe") else "")
    f.id = _fid(tool, endpoint_key(url), f.parameter, vc)
    return f


def load_scan(path: str):
    """Load the Scanning Agent's findings.json. Returns (findings, scan_metadata, skipped_ids)."""
    with open(path) as fh:
        data = json.load(fh)
    items = data["findings"] if isinstance(data, dict) else data
    meta = data.get("scan_metadata", {}) if isinstance(data, dict) else {}
    here = os.path.dirname(os.path.abspath(path))
    bases = [os.getcwd(), here, os.path.dirname(here)]
    out, skipped = [], []
    for it in items:
        f = scan_item_to_finding(it, bases)
        if f:
            out.append(f)
        else:
            skipped.append(it.get("id") or it.get("vuln_class"))
    return out, meta, skipped


def load_normalized(path: str) -> list:
    with open(path) as f:
        raw = json.load(f)
    if isinstance(raw, dict) and "findings" in raw:   # scanning-agent format passed to the wrong flag
        return load_scan(path)[0]
    allowed = Finding.__dataclass_fields__.keys()
    out = []
    for r in raw:
        r = {k: v for k, v in r.items() if k in allowed}
        r.setdefault("id", _fid(r.get("tool"), r.get("url"), r.get("parameter"), r.get("technique")))
        out.append(Finding(**r))
    return out
