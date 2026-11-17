"""
selftest.py  --  OFFLINE sanity check (no API key, no scanners needed)
======================================================================
Proves the agentic loop + logging + findings handoff all work, by stubbing:
  * the LLM  -> a scripted sequence of tool calls that mimics an LLM which
               reacts to prior output (recon -> sqlmap -> record -> dalfox on
               the SAME endpoint because recon said it's also an XSS candidate
               -> record -> fuxploider -> record -> finish)
  * the tools -> fake "vulnerable" results instead of launching real scanners

Run:  python3 selftest.py
Then inspect output/agent_log.txt and output/findings.json.

This is ONLY for local verification/CI. The real run uses agent.py.
"""
import json
import agent
import tools


# ---- 1. stub the scanners so no real sqlmap/dalfox/fuxploider is needed ----
def fake_sqlmap(target_url, data=None, extra_args=None):
    return {"tool": "sqlmap", "vuln_class": "sqli", "endpoint": target_url,
            "vulnerable": True, "parameters": ["email"], "dbms": "SQLite",
            "evidence": "Parameter: email is vulnerable (boolean-based blind)",
            "run_note": "exit_code=0", "raw_output": "output/raw/sqlmap_demo.txt"}

def fake_dalfox(target_url, data=None, extra_args=None):
    return {"tool": "dalfox", "vuln_class": "xss", "endpoint": target_url,
            "vulnerable": True,
            "evidence": "[POC][R] reflected XSS on q parameter",
            "run_note": "exit_code=0", "raw_output": "output/raw/dalfox_demo.txt"}

def fake_fux(target_url, extra_args=None):
    return {"tool": "fuxploider", "vuln_class": "file_upload", "endpoint": target_url,
            "vulnerable": True, "evidence": "Found a valid payload: .svg uploaded",
            "run_note": "exit_code=0", "raw_output": "output/raw/fux_demo.txt"}

tools.run_sqlmap = fake_sqlmap
tools.run_dalfox = fake_dalfox
tools.run_fuxploider = fake_fux
agent.LOCAL_FN.update({"run_sqlmap": fake_sqlmap, "run_dalfox": fake_dalfox,
                       "run_fuxploider": fake_fux})


# ---- 2. stub the LLM with a scripted, "reactive" decision sequence ----
def _tc(cid, name, args):
    return {"id": cid, "type": "function",
            "function": {"name": name, "arguments": json.dumps(args)}}

SCRIPT = [
    ("I'll start with recon to see what endpoints exist and which class each maps to.",
     [_tc("c1", "recon", {"target_url": "http://localhost:3000"})]),
    ("Recon flags the login email field for SQLi. Testing it with sqlmap first.",
     [_tc("c2", "run_sqlmap", {"target_url": "http://localhost:3000/rest/user/login",
                               "data": '{"email":"a","password":"b"}'})]),
    ("sqlmap confirms SQLi on email. Recording it.",
     [_tc("c3", "record_finding", {"vuln_class": "sqli", "tool": "sqlmap",
            "endpoint": "http://localhost:3000/rest/user/login", "parameter": "email",
            "confidence": "confirmed", "evidence": "email is vulnerable",
            "raw_output": "output/raw/sqlmap_demo.txt"})]),
    ("Recon said the search 'q' param reflects input, so it's also an XSS candidate. "
     "That's a decision driven by prior output: running dalfox there next.",
     [_tc("c4", "run_dalfox", {"target_url": "http://localhost:3000/rest/products/search?q=test"})]),
    ("dalfox returns a reflected-XSS POC. Recording it.",
     [_tc("c5", "record_finding", {"vuln_class": "xss", "tool": "dalfox",
            "endpoint": "http://localhost:3000/rest/products/search?q=test", "parameter": "q",
            "confidence": "confirmed", "evidence": "reflected XSS on q",
            "raw_output": "output/raw/dalfox_demo.txt"})]),
    ("SQLi and XSS covered; now the file-upload class via fuxploider on the complaint upload.",
     [_tc("c6", "run_fuxploider", {"target_url": "http://localhost:3000/api/Complaints/"})]),
    ("fuxploider uploaded an .svg payload. Recording the file-upload finding.",
     [_tc("c7", "record_finding", {"vuln_class": "file_upload", "tool": "fuxploider",
            "endpoint": "http://localhost:3000/api/Complaints/", "parameter": "file",
            "confidence": "confirmed", "evidence": ".svg uploaded",
            "raw_output": "output/raw/fux_demo.txt"})]),
    ("All three classes investigated and recorded. Finishing.",
     [_tc("c8", "finish", {"summary": "Found SQLi (login email), reflected XSS (search q), "
                                      "and unrestricted file upload (complaints). 3 findings."})]),
]

class FakeLLM:
    provider = "selftest"
    model = "scripted"
    def __init__(self): self._i = 0
    def chat(self, messages, tools, temperature=0.2):
        content, calls = SCRIPT[self._i]
        self._i += 1
        return {"content": content, "tool_calls": calls}

agent.LLMClient = FakeLLM


# ---- 3. run it ----
if __name__ == "__main__":
    for p in (agent.JSONL_LOG, agent.TEXT_LOG):
        import os
        if os.path.exists(p): os.remove(p)
    out = agent.run_agent("http://localhost:3000", max_steps=10)
    assert len(out["findings"]) == 3, "expected 3 findings"
    classes = {f["vuln_class"] for f in out["findings"]}
    assert classes == {"sqli", "xss", "file_upload"}, classes
    print("\n[SELFTEST PASSED] 3 findings across all 3 vuln classes; logs + findings written.")
