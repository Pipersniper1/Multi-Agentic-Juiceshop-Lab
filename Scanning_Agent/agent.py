"""
agent.py  --  CYB 331 Track A: the SCANNING AGENT
=================================================
A machine learning-powered agent for scanning a LOCAL OWASP Juice Shop instance and reporting on the findings.
SQL injection, XSS, file upload with sqlmap and dalfox,
and fuxploider

What makes it "agentic" (as per the assignment):
  The agent receives a set of tools (recon and the three scanners) and a goal. On every
  step, the LLM considers the following and decides -- in free text we
  log -- which tool to run next and against which endpoint. There is NO
  hardcoded scan order. On finding SQLi at the search endpoint by sqlmap,the 
  model can reason "search reflects input, so it's also an XSS candidate" and
  Go there next to send dalfox. The requirement is to make the decision based on prior output.

Outputs (in ./output/):
  agent_log.jsonl  -- machine-readable log of every decision + tool call
  agent_log.txt    -- human-readable transcript
  findings.json    -- the structured handoff to the TRIAGE AGENT

Usage:
  python3 agent.py                 # uses TARGET_URL / MAX_STEPS from .env
  python3 agent.py --target http://localhost:3000 --max-steps 12
"""

import os
import sys
import json
import time
import argparse
import urllib.parse
from datetime import datetime, timezone

from dotenv import load_dotenv

import tools
from llm import LLMClient, LLMError

load_dotenv()

OUTPUT_DIR = os.path.join(os.path.dirname(__file__), "output")
os.makedirs(OUTPUT_DIR, exist_ok=True)
JSONL_LOG = os.path.join(OUTPUT_DIR, "agent_log.jsonl")
TEXT_LOG = os.path.join(OUTPUT_DIR, "agent_log.txt")
FINDINGS = os.path.join(OUTPUT_DIR, "findings.json")


# --------------------------------------------------------------------------
# Tool schemas advertised to the LLM (OpenAI function-calling format)
# --------------------------------------------------------------------------
TOOL_SCHEMAS = [
    {
        "type": "function",
        "function": {
            "name": "recon",
            "description": "List candidate Juice Shop endpoints and which vulnerability "
                           "class each is a candidate for. Call this first to orient yourself.",
            "parameters": {
                "type": "object",
                "properties": {
                    "target_url": {"type": "string", "description": "Base URL of the local Juice Shop."}
                },
                "required": ["target_url"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "run_sqlmap",
            "description": "Run sqlmap (SQL injection scanner) against one URL. Use --data for POST bodies.",
            "parameters": {
                "type": "object",
                "properties": {
                    "target_url": {"type": "string"},
                    "data": {"type": "string", "description": "Optional POST body (JSON or form-encoded)."},
                    "extra_args": {"type": "string", "description": "Optional extra sqlmap flags, e.g. '--level=2 --risk=2'."},
                },
                "required": ["target_url"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "run_dalfox",
            "description": "Run dalfox (XSS scanner) against one URL. Use for reflected/DOM XSS candidates.",
            "parameters": {
                "type": "object",
                "properties": {
                    "target_url": {"type": "string"},
                    "data": {"type": "string", "description": "Optional POST body for stored/POST XSS."},
                    "extra_args": {"type": "string"},
                },
                "required": ["target_url"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "run_fuxploider",
            "description": "Run fuxploider (unrestricted file-upload scanner) against an upload endpoint.",
            "parameters": {
                "type": "object",
                "properties": {
                    "target_url": {"type": "string"},
                    "extra_args": {"type": "string"},
                },
                "required": ["target_url"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "run_xss_probe",
            "description": "Headless-browser XSS check. Confirms Juice Shop's DOM-based XSS by "
                           "loading the SPA search route and detecting execution. Use when dalfox "
                           "(HTTP-only) finds no XSS. Pass ONLY the app base URL; the probe "
                           "supplies its own proven payloads.",
            "parameters": {
                "type": "object",
                "properties": {
                    "target_url": {"type": "string", "description": "App base, e.g. http://localhost:3000"},
                },
                "required": ["target_url"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "run_upload_probe",
            "description": "Direct file-upload vulnerability check over HTTP (type-bypass + XXE). "
                           "Use this on a REST upload endpoint like /file-upload when fuxploider "
                           "can't scrape a form (it returns nothing or errors).",
            "parameters": {
                "type": "object",
                "properties": {
                    "target_url": {"type": "string"},
                    "extra_args": {"type": "string"},
                },
                "required": ["target_url"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "record_finding",
            "description": "Record a confirmed or suspected vulnerability so it can be handed to the triage agent. "
                           "Call this whenever a scan reveals something worth reporting.",
            "parameters": {
                "type": "object",
                "properties": {
                    "vuln_class": {"type": "string", "enum": ["sqli", "xss", "file_upload"]},
                    "tool": {"type": "string"},
                    "endpoint": {"type": "string"},
                    "parameter": {"type": ["string", "null"]},
                    "confidence": {"type": "string", "enum": ["confirmed", "suspected"]},
                    "evidence": {"type": "string", "description": "Short proof string from the tool output."},
                    "raw_output": {"type": ["string", "null"], "description": "Path to the raw log file for this scan."},
                },
                "required": ["vuln_class", "tool", "endpoint", "confidence", "evidence"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "finish",
            "description": "Call when scanning is complete: all three vulnerability classes have been "
                           "investigated and findings recorded. Provide a one-paragraph summary.",
            "parameters": {
                "type": "object",
                "properties": {"summary": {"type": "string"}},
                "required": ["summary"],
            },
        },
    },
]

SYSTEM_PROMPT = """You are the SCANNING AGENT in a multi-agent secure-code-review pipeline for a \
CYB 331 project. Your job is to scan a LOCAL OWASP Juice Shop instance for three vulnerability \
classes: SQL injection (sqli), cross-site scripting (xss), and unrestricted file upload (file_upload).

You have these tools: recon, run_sqlmap, run_dalfox, run_fuxploider, run_xss_probe,
run_upload_probe, record_finding, finish.

How to work:
1. Start with recon. Each endpoint it returns includes a "recommended" tool and "args".
2. For each vulnerability class, call the recommended tool with the args AS GIVEN.
   Follow any "warn" note exactly (e.g. GET endpoints take no 'data'). Do not invent
   different arguments; the recommended call is the one known to work.
3. You still choose order and what to do with results -- that is the agentic part.
   Base each decision on what previous scans returned, not a fixed script.
4. Call record_finding ONLY when a scan actually returned vulnerable=true. Use the
   endpoint, parameter, evidence, and raw_output from that scan result.
   NEVER fabricate a finding from recon alone or record a "suspected" one just because
   an endpoint was listed. A class with no vulnerable result is a valid outcome.
5. Investigate all three classes (sqli, xss, file_upload), then call finish.
6. Keep reasoning to ONE or TWO sentences per step: what you learned, what you'll do next.
   Do not deliberate at length or repeat yourself -- it wastes the token budget.

Constraints:
- Only ever target the provided local URL. Never a public or shared host.
- Never repeat an identical scan. If a tool errors (e.g. a missing script), do not retry
  it the same way -- move to the next class. Aim to finish within the step budget.
"""


# --------------------------------------------------------------------------
# Logging helpers
# --------------------------------------------------------------------------
def _now():
    return datetime.now(timezone.utc).isoformat()


def _compact(result: dict) -> dict:
    """Shrink a tool result before sending it back to the LLM (saves tokens)."""
    if not isinstance(result, dict):
        return result
    # recon returns a big endpoint list; send a slim version
    if result.get("tool") == "recon":
        return {"tool": "recon", "target": result.get("target"),
                "hint": result.get("hint"),
                "endpoints": [{"classes": e["classes"], "recommended": e["recommended"],
                               "warn": e.get("warn"),
                               "escalate_if_nothing": e.get("escalate_if_nothing")}
                              for e in result.get("endpoints", [])]}
    slim = {k: v for k, v in result.items() if k != "raw_output"}
    if isinstance(slim.get("evidence"), str):
        slim["evidence"] = slim["evidence"][:400]
    # summarize a discrete-findings list so it doesn't bloat the context
    if isinstance(slim.get("findings"), list):
        slim["findings"] = [{"subtype": f.get("subtype"),
                             "evidence": (f.get("evidence") or "")[:160]}
                            for f in slim["findings"]]
    return slim


# Standard metadata per vulnerability class 
# handoff is useful to the triage/remediation agents

VULN_META = {
    "sqli": {
        "title": "SQL Injection",
        "severity": "critical",
        "description": "User-controlled input is concatenated into a SQL query, letting an "
                       "attacker alter the query to bypass authentication, read, or modify "
                       "arbitrary database records.",
        "remediation": "Use parameterized queries / prepared statements (e.g. Sequelize "
                       "bind parameters); never build SQL by string concatenation; apply "
                       "least-privilege DB accounts.",
    },
    "xss": {
        "title": "Cross-Site Scripting (XSS)",
        "severity": "high",
        "description": "Untrusted input is rendered into the page without proper encoding, "
                       "so attacker-supplied script executes in victims' browsers (session "
                       "theft, account takeover, UI redress).",
        "remediation": "Apply context-aware output encoding; avoid innerHTML and Angular "
                       "bypassSecurityTrust*; sanitize with a vetted library; enforce a "
                       "strict Content-Security-Policy.",
    },
    "file_upload": {
        "title": "Unrestricted / Malicious File Upload",
        "severity": "high",
        "description": "The server accepts uploaded files without enforcing type, size, or "
                       "content validation server-side, enabling malicious files (and, with "
                       "XML/ZIP handlers, XXE file disclosure or path-traversal writes).",
        "remediation": "Enforce a server-side allow-list of MIME types and extensions, cap "
                       "file size, store outside the web root with random names, and disable "
                       "external-entity resolution in any XML parser.",
    },
}


def _route(url):
    """Path (or Angular hash route) of an endpoint, ignoring host and query string."""
    p = urllib.parse.urlparse(url or "")
    if p.fragment.startswith("/"):
        return "#" + p.fragment.split("?")[0].rstrip("/")
    return p.path.rstrip("/")


def _register_finding(findings, fields, step):
    """Enrich with class metadata, dedupe, assign an id, log it. Returns it or None."""
    # The model sometimes names the tool after the function ("run_xss_probe" for "xss_probe").
    tool = str(fields.get("tool") or "")
    if tool.startswith("run_"):
        fields = {**fields, "tool": tool[len("run_"):]}
    key = (fields.get("vuln_class"), fields.get("endpoint"), fields.get("subtype"))
    if key in {(f["vuln_class"], f["endpoint"], f.get("subtype")) for f in findings}:
        return None
    # The model also re-records a result the safety net already captured, using the bare app URL
    # (e.g. "http://localhost:3000") instead of the sink's URL. Same class + same tool + no route
    # of its own = the same finding, so don't count it twice.
    if not fields.get("auto_captured") and not _route(fields.get("endpoint")):
        if any(f["vuln_class"] == fields.get("vuln_class") and f["tool"] == fields.get("tool")
               for f in findings):
            return None
    meta = VULN_META.get(fields.get("vuln_class"), {})
    finding = {
        "id": f"F{len(findings)+1:03d}",
        "vuln_class": fields.get("vuln_class"),
        "title": meta.get("title"),
        "severity": meta.get("severity"),
        "subtype": fields.get("subtype"),
        "tool": fields.get("tool"),
        "endpoint": fields.get("endpoint"),
        "parameter": fields.get("parameter"),
        "confidence": fields.get("confidence", "confirmed"),
        "description": meta.get("description"),
        "evidence": fields.get("evidence"),
        "remediation": meta.get("remediation"),
        "raw_output": fields.get("raw_output"),
        "discovered_at": _now(),
        "auto_captured": fields.get("auto_captured", False),
    }
    findings.append(finding)
    log_event({"type": "finding", "step": step, "finding": finding})
    print(f"          [+] recorded {finding['id']}: {finding['vuln_class']}"
          f"{'/' + finding['subtype'] if finding['subtype'] else ''} @ {finding['endpoint']}")
    return finding


def log_event(event: dict):
    event = {"ts": _now(), **event}
    with open(JSONL_LOG, "a", encoding="utf-8") as f:
        f.write(json.dumps(event) + "\n")
    # human-readable
    with open(TEXT_LOG, "a", encoding="utf-8") as f:
        kind = event.get("type", "event").upper()
        if kind == "DECISION":
            f.write(f"\n[{kind}] step {event.get('step')}: {event.get('reasoning','')}\n")
        elif kind == "TOOL_CALL":
            f.write(f"  -> {event.get('tool')}({json.dumps(event.get('args', {}))})\n")
        elif kind == "TOOL_RESULT":
            res = event.get("result", {})
            vuln = res.get("vulnerable")
            vtag = "" if vuln is None else f"  vulnerable={vuln}"
            f.write(f"     result: {res.get('tool','?')} on {res.get('endpoint','?')}{vtag}\n")
            if res.get("evidence"):
                f.write(f"     evidence: {res['evidence'][:200]}\n")
        else:
            f.write(f"[{kind}] {json.dumps(event)[:300]}\n")



# Tool dispatch
LOCAL_FN = {
    "recon": tools.recon,
    "run_sqlmap": tools.run_sqlmap,
    "run_dalfox": tools.run_dalfox,
    "run_fuxploider": tools.run_fuxploider,
    "run_upload_probe": tools.run_upload_probe,
    "run_xss_probe": tools.run_xss_probe,
}


def run_agent(target_url: str, max_steps: int):
    client = LLMClient()
    print(f"[*] Scanning Agent starting against {target_url}")
    print(f"[*] LLM provider={client.provider} model={client.model}")
    print(f"[*] Logs -> {TEXT_LOG}\n")

    log_event({"type": "start", "target": target_url, "model": client.model,
               "provider": client.provider, "max_steps": max_steps})

    findings = []
    messages = [
        {"role": "system", "content": SYSTEM_PROMPT},
        {"role": "user", "content": f"The local Juice Shop instance is at {target_url}. "
                                     f"Begin scanning. You have up to {max_steps} tool calls."},
    ]

    summary = None
    for step in range(1, max_steps + 1):
        # (Groq "output_parse_failed"). That's transient, so retry the step a few
        # times before giving up the whole run instead of aborting on one glitch.
        msg = None
        for attempt in range(4):
            try:
                msg = client.chat(messages, TOOL_SCHEMAS)
                break
            except LLMError as e:
                err = str(e)
                log_event({"type": "error", "step": step, "attempt": attempt, "error": err})
                transient = any(s in err for s in
                                ("output_parse_failed", "could not be parsed",
                                 "Parsing failed", "tool_use_failed"))
                if transient and attempt < 3:
                    print(f"[!] model output glitch (try {attempt+1}/4); retrying step...")
                    time.sleep(2)
                    continue
                print(f"[!] LLM error, ending run: {e}")
                break
        if msg is None:
            break

        # gpt-oss returns its chain-of-thought in msg["reasoning"]; other models
        # put it in content. Capture whichever is present so the demo log shows
        # WHY the agent chose each action.
        reasoning = (msg.get("content") or msg.get("reasoning") or "").strip()
        tool_calls = msg.get("tool_calls") or []

        # Log the agent's reasoning for this step (the "decision")
        if reasoning:
            print(f"[step {step}] {reasoning}")
        log_event({"type": "decision", "step": step, "reasoning": reasoning,
                   "n_tool_calls": len(tool_calls)})

        # Append the assistant turn (must include tool_calls for the API to stay consistent)
        messages.append({
            "role": "assistant",
            "content": reasoning,
            "tool_calls": tool_calls,
        })

        if not tool_calls:
            # Model answered in prose without choosing a tool; nudge it onward.
            messages.append({"role": "user",
                             "content": "Choose a tool to call next, or call finish if done."})
            continue

        stop = False
        for tc in tool_calls:
            fn = tc["function"]["name"]
            try:
                args = json.loads(tc["function"]["arguments"] or "{}")
            except json.JSONDecodeError:
                args = {}

            print(f"          -> {fn}({args})")
            log_event({"type": "tool_call", "step": step, "tool": fn, "args": args})

            if fn == "finish":
                summary = args.get("summary", "")
                tool_result = {"ok": True, "summary": summary}
                stop = True

            elif fn == "record_finding":
                rec = _register_finding(findings, args, step)
                tool_result = ({"ok": True, "recorded_as": rec["id"]} if rec
                               else {"ok": True, "note": "already recorded (deduped)"})

            elif fn in LOCAL_FN:
                try:
                    tool_result = LOCAL_FN[fn](**args)
                except (PermissionError, TypeError) as e:
                    tool_result = {"ok": False, "error": str(e)}
                except Exception as e:       # one broken scanner must not kill the whole scan
                    tool_result = {"ok": False, "error": f"{type(e).__name__}: {e}"[:300]}
                log_event({"type": "tool_result", "step": step, "result": tool_result})

                # SAFETY NET: record confirmed vulns even if the LLM forgets to.
                # A tool may report several discrete issues via result["findings"];
                # otherwise synthesize one from a vulnerable=true result.
                if isinstance(tool_result, dict):
                    discrete = tool_result.get("findings")
                    if discrete:
                        for d in discrete:
                            _register_finding(findings, {**d, "auto_captured": True}, step)
                    elif tool_result.get("vulnerable"):
                        _register_finding(findings, {
                            "vuln_class": tool_result.get("vuln_class"),
                            "tool": tool_result.get("tool"),
                            "endpoint": tool_result.get("endpoint"),
                            "parameter": (tool_result.get("parameters") or [None])[0],
                            "evidence": tool_result.get("evidence"),
                            "raw_output": tool_result.get("raw_output"),
                            "auto_captured": True,
                        }, step)

            else:
                tool_result = {"ok": False, "error": f"unknown tool {fn}"}

            # Feed the result back to the model as a tool message
            # Keep tool output fed back to the model small: it accumulates in the
            # context every turn, and the free tier caps tokens-per-minute. The
            # full output still goes to the logs / raw files untouched.
            messages.append({
                "role": "tool",
                "tool_call_id": tc["id"],
                "name": fn,
                "content": json.dumps(_compact(tool_result))[:2000],
            })

        if stop:
            break

    # ---- write the handoff file for the triage agent ----
    out = {
        "scan_metadata": {
            "target": target_url,
            "generated_by": "scanning_agent",
            "model": client.model,
            "provider": client.provider,
            "finished_at": _now(),
            "steps_used": step,
            "summary": summary,
        },
        "findings": findings,
    }
    with open(FINDINGS, "w", encoding="utf-8") as f:
        json.dump(out, f, indent=2)
    log_event({"type": "end", "n_findings": len(findings), "summary": summary})

    print(f"\n[*] Done. {len(findings)} finding(s) recorded.")
    print(f"[*] Handoff for triage agent -> {FINDINGS}")
    if summary:
        print(f"[*] Agent summary: {summary}")
    return out


def main():
    ap = argparse.ArgumentParser(description="CYB331 Track A Scanning Agent")
    ap.add_argument("--target", default=os.getenv("TARGET_URL", "http://localhost:3000"))
    ap.add_argument("--max-steps", type=int, default=int(os.getenv("MAX_STEPS", "14")))
    args = ap.parse_args()

    # fresh logs each run so the demo is clean
    for p in (JSONL_LOG, TEXT_LOG):
        if os.path.exists(p):
            os.remove(p)

    try:
        run_agent(args.target, args.max_steps)
    except LLMError as e:
        print(f"[!] Startup error: {e}")
        sys.exit(1)


if __name__ == "__main__":
    main()
