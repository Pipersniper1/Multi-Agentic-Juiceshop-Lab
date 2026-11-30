# CYB 331 Final Project: Agentic Secure-Code Review (Track A)

A multi-agent pipeline that scans a **local** OWASP Juice Shop instance for **SQL injection**, **cross-site scripting (XSS)** and **unrestricted file upload**. It ranks the findings, then proposes and **verifies** code fixes. One command runs every agent and produces one final report.

> **Safety:** every scanner refuses any target that isn't `localhost` or a private IP. Only ever scan your own local Juice Shop.

---

## Quick start

```bash
bash install.sh                 # 1. install everything (one time, ~15–20 min)
nano .env                       # 2. paste your free Groq API key (https://console.groq.com)
# open a NEW terminal, then:
source venv/bin/activate
python3 orchestrator.py         # 3. run all agents -> output/final_report.md
```

Tested on Ubuntu Linux (VMware VM). Give the VM **4 GB+ RAM** and **~15 GB free disk**.

---

## Architecture

![Architecture diagram](docs/architecture.png)

| Agent | Folder | What it does |
|---|---|---|
| **Orchestrator** | `orchestrator.py` | Runs every stage in order, runs the verification loop, and writes the final report. |
| **1. Scanning Agent** | `Scanning_Agent/` | An LLM picks which scanner to run next, and against which endpoint, based on earlier results. Tools: `sqlmap`, `dalfox`, `fuxploider`, a headless-browser XSS probe and an HTTP upload probe. |
| **2. Triage Agent** | `TriageAgent/` | De-duplicates findings, maps them to CWE / OWASP Top 10, and scores and ranks them. An LLM reviewer adjusts scores, marks false positives or requests re-tests. |
| **3. Remediation Agent** | `Remediation_Agent/` | On a **copy** of the Juice Shop source: proves the bug exists, has the LLM propose one exact code fix, applies it, and re-tests. A finding is `resolved` only if the security test and the smoke test both pass. |

**Pipeline:** Scan → Triage → Verification loop (≤2 rounds) → Remediation → Final report

- **Agents decide from prior output.** The scanner moves to a stronger tool when one finds nothing (e.g. dalfox finds no XSS → headless-browser probe). Triage asks for re-tests of weak findings, and the orchestrator feeds the verdicts back in.
- **Model output is treated as data, not commands.** LLM text is never passed to a scanner as command-line flags. Score changes are capped at ±2, and confirmed findings can't be marked false positive.
- **Works without the LLM.** If there's no API key or the API fails, the Triage Agent falls back to rule-based review.
- **Fixes are proven by tests.** The security test must show the bug before the patch and show it gone after, and normal behaviour must still work.

### Tech stack

| Layer | Technology |
|---|---|
| Language | Python 3 (agents, orchestrator, tests) |
| LLM | Groq API (OpenAI-compatible tool calling), model `openai/gpt-oss-120b` |
| Scanners | sqlmap (SQLi, CWE-89) · dalfox v2 (XSS, CWE-79) · fuxploider (upload, CWE-434) |
| Custom probes | Playwright + headless Chromium (DOM XSS) · `requests` (upload type-bypass / XXE) |
| Target | OWASP Juice Shop in Docker at `127.0.0.1:3000` |
| Remediation | git (patch diffs) · Node.js 22 (builds and runs the patched Juice Shop) |
| Python packages | see `requirements.txt` |

---

## What `install.sh` does

Every step skips work that's already done, so it's safe to re-run.

| Step | Installs |
|---|---|
| 1 | apt packages: git, curl, python3 + venv, Docker, sqlmap, Go |
| 2 | dalfox (via `go install`), added to your PATH |
| 3 | fuxploider, cloned to `~/fuxploider` |
| 4 | Node.js 22 via nvm |
| 5 | `./venv` with everything in `requirements.txt`, plus headless Chromium |
| 6 | a `.env` template (you paste in your Groq key) |
| 7 | starts the Juice Shop container on `127.0.0.1:3000` |
| 8 | clones the Juice Shop **source** to `~/juice-shop` and builds it (for remediation) |

Use `bash install.sh --skip-source` to skip step 8. The orchestrator will then build the source on its first run instead.

**Python packages only?** `pip install -r requirements.txt` (inside the venv). The system tools above can't come from pip.

---

## Running

Every new terminal needs:
```bash
cd CYB-331-main && source venv/bin/activate       # prompt shows (venv)
sudo docker start juiceshop                        # if the VM was restarted
python3 orchestrator.py
```

A full run takes several minutes (sqlmap is slow). `[rate-limited; waiting...]` is normal on Groq's free tier.

| Command | Effect |
|---|---|
| `python3 orchestrator.py` | Everything: scan → triage → verify → remediate → final report |
| `python3 orchestrator.py --skip-scan` | Reuse the last scan (fast) and redo triage + remediation |
| `python3 orchestrator.py --no-remediation` | Stop after triage (still writes the final report) |
| `python3 orchestrator.py --no-verify` | Skip the verification loop |
| `python3 orchestrator.py --no-llm` | Rule-based triage review (the scanner still needs the key) |
| `python3 orchestrator.py --max-steps 14 --max-rounds 2` | Scanner tool-call budget / max verification rounds |
| `python3 orchestrator.py --help` | All options |

---

## Results

| File | What it is |
|---|---|
| **`output/final_report.md`** | **Start here.** Every stage in one report: scanner findings, triage rounds and ranking, verification verdicts, and each fix with a before/after explanation and the code diff. |
| `output/final_report.json` | The same as one JSON file |
| `output/triage/triage_report.md` | Triage ranking with CWE, OWASP category and the agents' notes |
| `output/triage/agent_log.jsonl` | Decision log for the orchestrator and triage: every tool call and decision |
| `Scanning_Agent/output/agent_log.txt` | Scanning Agent's step-by-step reasoning (good for the demo) |
| `Scanning_Agent/output/raw/` | Raw sqlmap / dalfox / fuxploider / probe output |
| `output/triage/remediation_<time>/` | Patches (`*.patch`), remediation report, per-test logs |

```bash
cat output/final_report.md
```

Findings vary between runs because the LLM chooses its own steps.

---

## How remediation is verified

The orchestrator writes the test plan automatically for each finding it has a test for (`remediation_tests/checks.py`):

| Finding | Security test (must fail before, pass after) | File the LLM may edit |
|---|---|---|
| SQLi, `/rest/products/search` | `xyz')) OR 1=1--` must not return every product | `routes/search.ts` |
| SQLi, `/rest/user/login` | `' OR 1=1--` must not log in | `routes/login.ts` |
| Upload, `/file-upload` | an `.html` upload must be rejected | `routes/fileUpload.ts` |

Smoke tests confirm normal use still works: a normal search, the admin login, a PDF upload. Tests run the patched copy on port **3010**, so your Docker instance on 3000 is never touched. XSS findings show "no fix test": Juice Shop's XSS is in the Angular frontend and would need a browser-based test.

---

## Testing without the network

```bash
cd Scanning_Agent && python3 selftest.py           # scanner loop with a scripted LLM, no key needed
```

The triage unit tests (`TriageAgent/Test_Triage.py`) import modules in lowercase (`models`, `parsers`…). That works on Windows/macOS but not on Linux. On Linux, rename the TriageAgent files to lowercase once (`models.py`, `parsers.py`, `scoring.py`, `review.py`, `test_triage.py`), then:
```bash
cd TriageAgent && python3 -m unittest test_triage -v
```
The orchestrator works either way.

---

## Troubleshooting

| Symptom | Fix |
|---|---|
| `ModuleNotFoundError` | The venv isn't active: `source venv/bin/activate` |
| `externally-managed-environment` | You ran `pip` outside the venv. Activate it first. |
| `Connection refused` / no findings | Juice Shop isn't running: `sudo docker start juiceshop` |
| `TOOL_NOT_INSTALLED` in the log | Re-run `bash install.sh`, then open a new terminal |
| `dalfox: command not found` | Open a new terminal (PATH change), or `export PATH=$PATH:$HOME/go/bin` |
| `Review mode: rules` in the report | Groq review didn't run: check `GROQ_API_KEY` in `.env` |
| `[remediation] skipped: 'node' is not installed` | Open a new terminal (nvm), or re-run `bash install.sh` |
| `[remediation] skipped: 'npm install' failed` | `cd ~/juice-shop && npm install` to see why (usually low RAM) |
| Remediation `baseline_security_not_demonstrated` | Check `output/triage/remediation_*/finding-*-baseline-security.log` |
| Docker `permission denied` | Use `sudo`, or log out and back in (the installer added you to the docker group) |
| Port 3000 in use | `sudo docker run -d --name juiceshop -p 127.0.0.1:3001:3000 bkimminich/juice-shop` and add `--target http://localhost:3001` |

When finished: `sudo docker rm -f juiceshop`.

---

## Repository layout

```
CYB-331-main/
├── README.md               # this file
├── install.sh              # one-command installer
├── requirements.txt        # every Python package
├── orchestrator.py         # runs scan -> triage -> verify -> remediate -> final report
├── .env                    # your Groq key (created by install.sh; never commit it)
├── docs/architecture.png   # architecture diagram
├── Scanning_Agent/         # agent.py, tools.py, llm.py, selftest.py
├── TriageAgent/            # triage_agent.py, Models.py, Parsers.py, Scoring.py, Review.py, Test_Triage.py
├── Remediation_Agent/      # RemediationAgent.py
├── remediation_tests/      # checks.py: security + smoke tests for each fix
└── output/                 # results (created on first run)
```

**Never commit `.env`.** If a key is pushed by mistake, revoke it in the Groq console. Deleting the commit doesn't make it safe.
