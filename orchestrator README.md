# CYB 331 Final Project: Agentic Secure-Code Review (Track A)

A multi-agent pipeline that scans a **local** OWASP Juice Shop instance for **SQL injection**, **cross-site scripting (XSS)** and **unrestricted file upload**, triages the findings, and (optionally) proposes and verifies fixes.

| Agent | Folder | What it does |
|---|---|---|
| Scanning Agent | `Scanning_Agent/` | An LLM (Groq, tool-calling) decides which scanner to run next and against which endpoint, using `sqlmap`, `dalfox`, `fuxploider`, plus a headless-browser XSS probe and an HTTP upload probe. |
| Triage Agent | `TriageAgent/` | De-duplicates findings, maps them to CWE / OWASP Top 10, scores and ranks them, and an LLM reviews the ranking (adjust score, mark false positive, request re-verification). |
| Remediation Agent | `Remediation_Agent/` | Proposes a code fix, applies it to a **copy** of the source, and re-tests before calling it resolved. Optional (see step 8). |
| **Orchestrator** | `orchestrator.py` | Runs the agents in order and closes the loop: when triage asks for a re-check, the orchestrator runs the requested scanner and feeds the result back into triage. |

> **Safety:** every tool refuses to run against anything that is not `localhost` / a private IP. Only ever scan your own local Juice Shop.

---

## Quick start (run order)

1. Install system tools
2. Start Juice Shop
3. Get the code and create a Python environment
4. Add your Groq API key
5. Run `python3 orchestrator.py`
6. Read the results

Tested on Ubuntu Linux (VMware VM) with Python 3.

---

## 1. Install system tools

```bash
sudo apt update
sudo apt install -y git python3 python3-venv python3-pip docker.io sqlmap golang-go unzip
```

**dalfox** (XSS scanner, v2):
```bash
go install github.com/hahwul/dalfox/v2@latest
echo 'export PATH=$PATH:$HOME/go/bin' >> ~/.bashrc && source ~/.bashrc
which dalfox          # should print a path
```

**fuxploider** (file-upload scanner). The Scanning Agent looks for it in `~/fuxploider/`:
```bash
git clone https://github.com/almandin/fuxploider ~/fuxploider
```
(Its Python requirements are installed in step 3, after the virtual environment exists.)

Check the scanners are on your PATH:
```bash
which sqlmap dalfox
ls ~/fuxploider/fuxploider.py
```

> If a scanner is missing, the run reports it as `TOOL_NOT_INSTALLED` and the agent falls back to the built-in probes. The pipeline still completes, but you will not see that tool in the results.

---

## 2. Start OWASP Juice Shop (local only)

```bash
sudo systemctl start docker
sudo docker run -d --name juiceshop -p 127.0.0.1:3000:3000 bkimminich/juice-shop
```

The first run downloads the image (about a minute). Confirm it is up:
```bash
curl -I http://localhost:3000
```
You should see `HTTP/1.1 200 OK`. Leave the container running while you use the pipeline. When you are finished: `sudo docker rm -f juiceshop`.

> Docker permission denied? Either prefix with `sudo` (as above) or run `sudo usermod -aG docker $USER && newgrp docker`.

---

## 3. Get the code and create a Python environment

```bash
# unzip the submission (or: git clone <repo url>)
unzip CYB-331-main.zip
cd CYB-331-main

python3 -m venv venv
source venv/bin/activate

pip install requests python-dotenv playwright groq
pip install -r ~/fuxploider/requirements.txt
playwright install chromium
```

Ubuntu blocks `pip` outside a virtual environment, so always run `source venv/bin/activate` (your prompt should start with `(venv)`) in every new terminal before running the project.

If `playwright install chromium` reports missing system libraries:
```bash
sudo "$(which playwright)" install-deps chromium
```

---

## 4. Add your Groq API key

The agents use the Groq API (free tier, no credit card): create a key at https://console.groq.com.

Create a file named `.env` in the **repo root** (next to `orchestrator.py`):

```bash
cat > .env <<'EOF'
LLM_PROVIDER=groq
GROQ_API_KEY=paste_your_key_here
GROQ_MODEL=openai/gpt-oss-120b
GROQ_BASE_URL=https://api.groq.com/openai/v1
TARGET_URL=http://localhost:3000
MAX_STEPS=14
TOOL_TIMEOUT=300
EOF
```

A root `.env` takes priority over `Scanning_Agent/.env`. Never commit a real key to git.

---

## 5. Run the pipeline

Make sure Juice Shop is running and the venv is active, then from the repo root:

```bash
python3 orchestrator.py
```

This takes several minutes: sqlmap is slow, and the Groq free tier occasionally pauses the run (`[rate-limited; waiting 10s and retrying...]` is normal).

What you will see:

1. **Scan phase.** Each `[step N]` line is the Scanning Agent's reasoning; each `->` line is the tool it chose; `[+] recorded F00x` means a scanner confirmed a vulnerability. The agent chooses the next tool from earlier results (for example, falling back to the XSS probe when dalfox finds nothing).
2. **Triage rounds.** `[triage round 0] N unique | FP n | needs verification n | mode llm`. If triage asked for a re-check, you will see `-> re-checking <id> with <tool>` and then a second round with the verdict applied.
3. **Final ranking**, ending with the paths to the report files.

Example final ranking:

```
=== Final ranking ===
  [High    ]  8.5  CWE-89   GET  http://localhost:3000/rest/products/search?q=test (q) status=open
  [High    ]  8.5  CWE-89   POST http://localhost:3000/rest/user/login (email) status=open
  [High    ]  7.5  CWE-79   GET  http://localhost:3000/#/search?q=... (q) status=open
  [High    ]  7.5  CWE-434  POST http://localhost:3000/file-upload (file) status=open
```

The exact findings and wording vary between runs because the LLM chooses its own steps.

### Useful options

| Command | Effect |
|---|---|
| `python3 orchestrator.py --max-steps 14 --max-rounds 2` | Tool-call budget for the scanner / max verification rounds. |
| `python3 orchestrator.py --skip-scan --scan-file Scanning_Agent/output/findings.json` | Skip scanning and re-triage an existing scan (fast, no scanner runs). |
| `python3 orchestrator.py --no-llm` | Rule-based triage review (the scanner still needs the Groq key). |
| `python3 orchestrator.py --no-verify` | Stop after the first triage round. |
| `python3 orchestrator.py --help` | All options. |

---

## 6. Read the results

| File | What it is |
|---|---|
| `output/triage/triage_report.md` | **Main report:** ranked table (severity, score, CWE, OWASP category, endpoint, status, tools) plus the agents' notes. |
| `output/triage/triaged_findings.json` | Full triaged data (input for the Remediation Agent). |
| `output/triage/pipeline_summary.json` | Rounds, verification verdicts, final counts. |
| `output/triage/agent_log.jsonl` | **Decision log** for the orchestrator and triage agent: every tool call and decision, one JSON object per line. |
| `Scanning_Agent/output/agent_log.txt` / `.jsonl` | The Scanning Agent's reasoning and tool calls. |
| `Scanning_Agent/output/findings.json` | Raw scanner handoff to triage. |
| `Scanning_Agent/output/raw/` | Raw output from sqlmap, dalfox, fuxploider and the probes. |

```bash
cat output/triage/triage_report.md
```

---

## 7. Where the agent makes decisions from prior output

- **Scanning Agent:** the LLM picks the next tool from the previous result (for example, dalfox missing or empty leads to the headless-browser XSS probe; an unreadable upload form leads to the direct upload probe). See `Scanning_Agent/output/agent_log.txt`.
- **Triage Agent:** the LLM reads the ranked findings and chooses `adjust_score`, `mark_false_positive` or `request_verification` per finding. See `output/triage/agent_log.jsonl` (`kind: decision`).
- **Orchestrator:** decides which re-checks to run, never repeats an identical re-check, and stops when no new verification is requested. A negative result from a weak tool (dalfox, fuxploider) is treated as inconclusive rather than as proof of a false positive.

---

## 8. Optional: Remediation Agent

The Remediation Agent clones a copy of the Juice Shop source, asks the LLM for one exact code replacement, applies it **to the copy**, and runs the security and smoke tests before and after the change. It reports a finding as `resolved` only if the baseline test shows the vulnerability and the patched test passes.

It needs two extra inputs:

- `--source DIR`: a git checkout of the Juice Shop source code.
- `--plan plan.json`: a JSON file that maps each finding id (from `triaged_findings.json`) to its tests: `{"<id>": {"setup": [...], "smoke": [...], "security": [...], "files": ["path/in/repo"]}}`. Each command is an argv list. The `security` command must exit `10` while the vulnerability exists and `0` once it is fixed.

```bash
git clone https://github.com/juice-shop/juice-shop ~/juice-shop
python3 orchestrator.py --skip-scan --scan-file Scanning_Agent/output/findings.json \
  --source ~/juice-shop --plan plan.json
```

Output: `output/triage/remediation_<timestamp>/` containing `remediation_report.json`, the patch files (`*.patch`) and per-step logs.

---

## Troubleshooting

| Symptom | Fix |
|---|---|
| `ModuleNotFoundError` | The venv is not active: `source venv/bin/activate`, then reinstall step 3. |
| `externally-managed-environment` | You ran `pip` outside the venv. Activate it first. |
| `Connection refused` / no findings | Juice Shop is not running: `sudo docker ps`, then redo step 2. |
| `TOOL_NOT_INSTALLED` in the log | That scanner is not installed or not on PATH (step 1). |
| `PLAYWRIGHT_NOT_INSTALLED` | Run `playwright install chromium` inside the venv. |
| `Review mode: rules` in the report | The Groq triage review did not run. Check `GROQ_API_KEY` in `.env`, that `groq` is installed, and `grep llm_ output/triage/agent_log.jsonl` for the reason. |
| `[rate-limited; waiting ...]` | Normal on the free tier; the client retries automatically. |
| `Port 3000 already in use` | Use another port (`-p 127.0.0.1:3001:3000`) and run `python3 orchestrator.py --target http://localhost:3001`. |
| Docker `permission denied` | Use `sudo`, or add yourself to the docker group (step 2). |

---

## Repository layout

```
orchestrator.py          # runs scan -> triage -> verify loop -> (optional) remediation
Scanning_Agent/          # agent.py, tools.py, llm.py
TriageAgent/             # triage_agent.py, Models.py, Parsers.py, Scoring.py, Review.py, Test_Triage.py
Remediation_Agent/       # RemediationAgent.py
```
