"""Run: python -m unittest test_triage -v   (no API key or network needed)"""
import json
import os
import tempfile
import types
import unittest

import triage_agent as T

SQLMAP = """Parameter: q (GET)
    Type: boolean-based blind
    Title: AND boolean-based blind - WHERE or HAVING clause
    Payload: q=test%' AND 1=1-- abc

    Type: UNION query
    Title: Generic UNION query (NULL) - 9 columns
    Payload: q=test%' UNION ALL SELECT NULL-- abc
---
back-end DBMS: SQLite
"""
DALFOX = json.dumps([
    {"type": "V", "inject_type": "inHTML-URL", "method": "GET", "data": "http://localhost:3000/#/search?q=a", "param": "q", "payload": "<img src=x onerror=alert(1)>"},
    {"type": "V", "inject_type": "inHTML-URL", "method": "GET", "data": "http://localhost:3000/#/search?q=b", "param": "q", "payload": "<svg onload=alert(1)>"},
    {"type": "G", "inject_type": "grep", "method": "GET", "data": "http://localhost:3000/rest/products/1/reviews", "param": "id", "payload": "x"},
    {"type": "R", "inject_type": "inHTML-URL", "method": "GET", "data": "http://localhost:3000/api/Feedbacks/5", "param": "comment", "payload": "<b>x</b>"},
])
FUX = "Upload of 'a.jpg' with mime type image/jpeg successful\nUpload of 'tmp1.php' with mime type application/x-httpd-php successful\n"


def raw():
    return (T.parse_sqlmap(SQLMAP, "http://localhost:3000/rest/products/search")
            + T.parse_dalfox(DALFOX)
            + T.parse_fuxploider(FUX, "http://localhost:3000/file-upload"))


def block(type_, **kw):
    return types.SimpleNamespace(type=type_, **kw)


class FakeClient:
    """Scripted stand-in for anthropic.Anthropic(): decides based on the findings it is shown."""
    def __init__(self):
        self.messages = self
        self.turn = 0
        self.seen_tool_results = []

    def create(self, **kw):
        self.turn += 1
        if self.turn == 1:
            rows = json.loads(kw["messages"][0]["content"].split("\n", 1)[1])
            weak = next(r for r in rows if r["class"] == "xss" and not r["verified"])
            return types.SimpleNamespace(content=[
                block("text", text="Unverified XSS needs a headless re-check."),
                block("tool_use", id="t1", name="request_verification",
                      input={"id": weak["id"], "tool": "dalfox", "instructions": "--use-headless"}),
                block("tool_use", id="t2", name="adjust_score", input={"id": rows[0]["id"], "delta": 99, "reason": "x"}),
            ])
        self.seen_tool_results = kw["messages"][-1]["content"]
        return types.SimpleNamespace(content=[block("tool_use", id="t3", name="finish", input={"summary": "done"})])


class FakeGroq:
    """Scripted stand-in for groq.Groq() (OpenAI-style chat.completions + tool_calls)."""
    def __init__(self, bad_args=False):
        self.chat = types.SimpleNamespace(completions=self)
        self.turn, self.bad_args, self.tool_msgs = 0, bad_args, []

    @staticmethod
    def _call(i, name, args):
        return types.SimpleNamespace(id=i, function=types.SimpleNamespace(name=name, arguments=args))

    def create(self, **kw):
        self.turn += 1
        assert kw["messages"][0]["role"] == "system"
        if self.turn == 1:
            rows = json.loads(kw["messages"][1]["content"].split("\n", 1)[1])
            weak = next(r for r in rows if r["class"] == "xss" and not r["verified"])
            calls = [self._call("c1", "request_verification",
                                json.dumps({"id": weak["id"], "tool": "dalfox", "instructions": "headless"}))]
            if self.bad_args:  # model forgets required arguments: must not crash the pipeline
                calls.append(self._call("c2", "adjust_score", json.dumps({"id": rows[0]["id"]})))
            msg = types.SimpleNamespace(content="Checking the unverified XSS.", tool_calls=calls)
        else:
            self.tool_msgs = [m for m in kw["messages"] if m["role"] == "tool"]
            msg = types.SimpleNamespace(content="", tool_calls=[self._call("c3", "finish", json.dumps({"summary": "done"}))])
        return types.SimpleNamespace(choices=[types.SimpleNamespace(message=msg)])


class TriageTests(unittest.TestCase):
    def run_triage(self, **kw):
        d = tempfile.mkdtemp()
        return d, T.triage(raw(), d, **kw)

    def test_parsers_and_dedupe(self):
        r = raw()
        self.assertEqual(len(r), 7)
        d, res = self.run_triage(use_llm=False)
        self.assertEqual(res["summary"]["unique_findings"], 5)
        sqli = next(f for f in res["findings"] if f["vuln_class"] == "sqli")
        self.assertIn("union", sqli["technique"])
        self.assertIn("boolean", sqli["technique"])
        self.assertEqual(sqli["cwe"].split(":")[0], "CWE-89")

    def test_hash_routes_distinct(self):
        self.assertNotEqual(T.endpoint_key("http://h/#/search?q=1"), T.endpoint_key("http://h/#/login?q=1"))

    def test_rules_mode_decisions(self):
        d, res = self.run_triage(use_llm=False)
        self.assertEqual(res["summary"]["false_positives"], 1)
        self.assertEqual(res["summary"]["needs_verification"], 2)
        self.assertEqual(res["findings"][-1]["status"], "false_positive")  # FPs sort last
        for f in ("triaged_findings.json", "verification_requests.json", "agent_log.jsonl", "triage_report.md"):
            self.assertTrue(os.path.exists(os.path.join(d, f)), f)

    def test_llm_loop_with_fake_client(self):
        client = FakeClient()
        d, res = self.run_triage(use_llm=True, client=client)
        self.assertEqual(res["summary"]["review_mode"], "llm")
        self.assertEqual(res["summary"]["needs_verification"], 1)  # only the one the model chose
        # delta=99 must be clamped to +2 (and score capped at 10)
        top = res["findings"][0]
        self.assertLessEqual(top["score"], 10.0)
        log = [json.loads(l) for l in open(os.path.join(d, "agent_log.jsonl"))]
        self.assertTrue(any(e["kind"] == "reasoning" for e in log))
        self.assertTrue(any(e.get("mode") == "llm" and e.get("action") == "request_verification" for e in log))

    def test_groq_loop_with_fake_client(self):
        client = FakeGroq()
        d, res = self.run_triage(use_llm=True, client=client, provider="groq")
        self.assertEqual(res["summary"]["review_mode"], "llm")
        self.assertEqual(res["summary"]["needs_verification"], 1)
        self.assertTrue(any("queued" in m["content"] for m in client.tool_msgs))
        with open(os.path.join(d, "agent_log.jsonl")) as fh:
            log = [json.loads(l) for l in fh]
        self.assertTrue(any(e["kind"] == "llm_selected" and e["provider"] == "groq" for e in log))

    def test_groq_bad_tool_arguments_do_not_crash(self):
        d, res = self.run_triage(use_llm=True, client=FakeGroq(bad_args=True), provider="groq")
        self.assertEqual(res["summary"]["review_mode"], "llm")
        with open(os.path.join(d, "agent_log.jsonl")) as fh:
            self.assertTrue(any(json.loads(l)["kind"] == "tool_error" for l in fh))

    def test_provider_selection(self):
        keep = {k: os.environ.pop(k, None) for k in ("GROQ_API_KEY", "ANTHROPIC_API_KEY", "TRIAGE_PROVIDER", "TRIAGE_MODEL")}
        try:
            self.assertIsNone(T.pick_provider())
            os.environ["ANTHROPIC_API_KEY"] = "x"
            self.assertEqual(T.pick_provider(), "anthropic")
            os.environ["GROQ_API_KEY"] = "y"
            self.assertEqual(T.pick_provider(), "groq")          # Groq wins when both are set
            os.environ["TRIAGE_PROVIDER"] = "anthropic"
            self.assertEqual(T.pick_provider(), "anthropic")     # explicit choice wins
            self.assertEqual(T.llm_model("groq"), "llama-3.3-70b-versatile")
            os.environ["TRIAGE_MODEL"] = "custom-model"
            self.assertEqual(T.llm_model("groq"), "custom-model")
        finally:
            for k, v in keep.items():
                os.environ.pop(k, None)
                if v is not None:
                    os.environ[k] = v

    def test_llm_failure_falls_back_to_rules(self):
        class Boom:
            def __init__(self): self.messages = self
            def create(self, **kw): raise RuntimeError("api down")
        d, res = self.run_triage(use_llm=True, client=Boom())
        self.assertEqual(res["summary"]["review_mode"], "rules")

    def test_verification_feedback_loop(self):
        d, first = self.run_triage(use_llm=False)
        reqs = json.load(open(os.path.join(d, "verification_requests.json")))
        feedback = [{"id": reqs[0]["id"], "reproduced": True, "evidence": "alert fired in headless", "code_exec": True},
                    {"id": reqs[1]["id"], "reproduced": False, "evidence": "no execution"}]
        d2, second = self.run_triage(use_llm=False, verification_results=feedback)
        by_id = {f["id"]: f for f in second["findings"]}
        self.assertTrue(by_id[reqs[0]["id"]]["verified"])
        self.assertEqual(by_id[reqs[1]["id"]]["status"], "false_positive")
        self.assertEqual(second["summary"]["false_positives"], 2)

    def test_severity_buckets(self):
        self.assertEqual([T.bucket(x) for x in (9, 7, 4, 3.9)], ["Critical", "High", "Medium", "Low"])


if __name__ == "__main__":
    unittest.main()