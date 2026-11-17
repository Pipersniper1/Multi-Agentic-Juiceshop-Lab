# Scanning Agent — CYB 331 Track A

The **Scanning Agent** component of our agentic secure-code-review pipeline.
It scans a **local** OWASP Juice Shop instance for **SQL injection**, **XSS**, and
**file-upload** vulnerabilities using `sqlmap`, `dalfox`, and `fuxploider`.

Unlike a plain script, an LLM drives the loop: it calls `recon`, then **decides
which scanner to run next and against which endpoint based on what previous
scans returned** — no hardcoded order. That satisfies the assignment's "at least
one agent must make a decision based on prior output" requirement.

It produces a clean `findings.json` for the **Triage Agent** to consume.

---

## 1. Architecture

```
          ┌──────────────────────────────────────────────┐
          │              SCANNING AGENT (agent.py)          │
          │                                                 │
          │   LLM (Groq / llama-3.3-70b) with tool-calling  │
          │        │  decides next action each step         │
          │        ▼                                        │
          │   recon → run_sqlmap / run_dalfox /             │
          │           run_fuxploider → record_finding       │
          └───────┬─────────────────────────────┬──────────┘
                  │ tool calls (subprocess)      │ logs
                  ▼                              ▼
        sqlmap / dalfox / fuxploider      output/agent_log.{jsonl,txt}
                  │                              
                  ▼                              
        http://localhost:3000  (YOUR local Juice Shop)
                  │
                  ▼
        output/findings.json  ──►  (handoff to Triage Agent)
```

Files:
| File | Purpose |
|------|---------|
| `agent.py` | The agentic loop: prompts the LLM, dispatches tools, logs every decision, writes findings. |
| `tools.py` | Safe wrappers around sqlmap/dalfox/fuxploider + recon + the local-only guardrail. |
| `llm.py` | OpenAI-compatible client (works with Groq out of the box). |
| `.env.example` | Config template — copy to `.env`. |

---

## 2. Prerequisites

### a) Local Juice Shop (Docker)
```bash
docker run --rm -p 3000:3000 bkimminich/juice-shop
```
Open http://localhost:3000 in your browser to confirm it's up.
**Only ever scan this local instance.** The agent has a guardrail that refuses
any non-local host.

### b) The three scanners
```bash
# sqlmap (SQL injection)
sudo apt install sqlmap            # or: pip install sqlmap

# dalfox (XSS) — needs Go, or grab a release binary
go install github.com/hahwul/dalfox/v2@latest
#   then make sure $(go env GOPATH)/bin is on your PATH

# fuxploider (file upload) — cloned python tool
git clone https://github.com/almandin/fuxploider.git
pip install -r fuxploider/requirements.txt
#   the wrapper auto-finds ./fuxploider/fuxploider.py,
#   or set FUXPLOIDER_CMD in .env
```
Verify: `sqlmap --version`, `dalfox version`, `python3 fuxploider/fuxploider.py -h`.

### b2) Headless browser for the XSS probe
Juice Shop's XSS is DOM-based, so the agent escalates from dalfox to a
headless-browser check (`run_xss_probe`). Install Playwright + Chromium:
```bash
pip install playwright        # already in requirements.txt
playwright install chromium
```
(If you skip this, the XSS probe reports a clear "not installed" message and
the rest of the scan still runs.)

### c) A free Groq API key
1. Sign up at https://console.groq.com (no credit card).
2. Create an API key.

---

## 3. Setup
```bash
cd scanning_agent
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt

cp .env.example .env
# edit .env: paste your GROQ_API_KEY, confirm TARGET_URL
```

---

## 4. Run
```bash
python3 agent.py
# or override config:
python3 agent.py --target http://localhost:3000 --max-steps 12
```

You'll see the agent's reasoning and tool calls stream to the console.

---

## 5. Outputs (in `output/`)
| File | What it is |
|------|------------|
| `agent_log.txt` | Human-readable transcript of every decision + tool call — great for the demo/slides. |
| `agent_log.jsonl` | Same, machine-readable (one JSON event per line) — for metrics/analysis. |
| `findings.json` | **Structured handoff to the Triage Agent.** |
| `raw/` | Full raw output of every scanner run, referenced by each finding. |

### `findings.json` schema (the contract with the Triage Agent)
```json
{
  "scan_metadata": {
    "target": "http://localhost:3000",
    "model": "llama-3.3-70b-versatile",
    "steps_used": 9,
    "summary": "…",
    "finished_at": "2026-11-13T…Z"
  },
  "findings": [
    {
      "id": "F001",
      "vuln_class": "sqli",
      "tool": "sqlmap",
      "endpoint": "http://localhost:3000/rest/user/login",
      "parameter": "email",
      "confidence": "confirmed",
      "evidence": "Parameter: email … is vulnerable",
      "raw_output": "output/raw/sqlmap_20261113_….txt",
      "discovered_at": "2026-11-13T…Z"
    }
  ]
}
```
> **Share this schema with whoever is building the Triage Agent** so the two
> components line up. If they want different field names, change the
> `record_finding` tool in `agent.py` — that's the single source of truth.

---

## 6. Switching LLM provider
Everything routes through `llm.py`. To use OpenAI instead of Groq, set in `.env`:
```
LLM_PROVIDER=openai
OPENAI_API_KEY=sk-…
OPENAI_MODEL=gpt-4o-mini
```
No code changes needed.

---

## 7. Safety / scope note
Per the project rules and the law, this agent targets **only** your own local
Juice Shop. `tools._assert_local()` blocks any host that isn't
localhost/127.0.0.1/a private IP, on every single scan call.
