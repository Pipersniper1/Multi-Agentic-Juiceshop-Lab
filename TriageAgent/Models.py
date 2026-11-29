"""Shared data model and logging for the Triage Agent."""
import json
import os
import time
from dataclasses import dataclass, field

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
    # reported by the Scanning Agent's upload probe (XML upload that discloses local files)
    "xxe":    {"name": "XML External Entity (XXE)", "cwe": "CWE-611", "cwe_name": "Improper Restriction of XML External Entity Reference",
               "owasp": "A05:2021 - Security Misconfiguration", "base": 8.0},
}


@dataclass
class Finding:
    id: str
    tool: str
    vuln_class: str                 # sqli | xss | upload | xxe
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
    scanner_id: str = ""            # the Scanning Agent's own id (e.g. F001), for traceability
    raw_output: str = ""            # path to the scanner's full raw log, if it gave one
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
    llm_delta: float = 0.0          # total score change applied by the reviewer
