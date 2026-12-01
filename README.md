# CYB 331 Final Project: Agentic Secure-Code Review (Track A)

A multi-agent pipeline that scans a **local** OWASP Juice Shop for **SQL injection**, **cross-site scripting (XSS)** and **unrestricted file upload**, ranks what it finds, then has an LLM write code fixes and **proves each fix with tests**. One command runs everything and writes one final report.

> **Safety:** every scanner refuses any target that isn't `localhost` or a private IP. Only ever scan your own local Juice Shop.

---

## Contents

1. [What you need](#1-what-you-need)
2. [Download the project](#2-download-the-project)
3. [Install everything](#3-install-everything)
4. [Add your Groq API key](#4-add-your-groq-api-key)
5. [Start Juice Shop](#5-start-juice-shop)
6. [Run the pipeline](#6-run-the-pipeline)
7. [Read the results](#7-read-the-results)
8. [How it works](#8-how-it-works)
9. [Troubleshooting](#9-troubleshooting)
10. [Manual install (if install.sh fails)](#10-manual-install-if-installsh-fails)

---

## 1. What you need

| Requirement | Notes |
|---|---|
| **Ubuntu / Debian Linux** (Kali works too) | Tested in a VMware VM. Windows/macOS: use a Linux VM. |
| **4 GB+ RAM**, **15 GB+ free disk** | Juice Shop's source build is large; each fix attempt makes a temporary copy. |
| **Internet access** during setup | To download tools, Docker images and Juice Shop. |
| **A free Groq API key** | Sign up at <https://console.groq.com> (no credit card). |

---

## 2. Download the project

**Option A: download the ZIP**

1. On the GitHub page, click **Code → Download ZIP**.
2. Unzip it to your Desktop. You should now have `~/Desktop/CYB-331-main/`.

**Option B: git clone**

```bash
cd ~/Desktop
git clone <repo-url> CYB-331-main
```

From here on, every command assumes you start in the project folder:

```bash
cd ~/Desktop/CYB-331-main
```

---

## 3. Install everything

Run the installer **as your normal user** (not with `sudo`; it asks for your password when it needs it):

```bash
bash install.sh
```

It takes about **15–20 minutes** the first time and is safe to re-run. It installs:

| Step | What it installs | Where |
|---|---|---|
| 1 | git, curl, Python 3, Docker, sqlmap, Go | system (apt) |
| 2 | dalfox (XSS scanner) | `~/go/bin` |
| 3 | fuxploider (upload scanner) | `~/fuxploider` |
| 4 | Node.js 22 (via nvm) | `~/.nvm` |
| 5 | Python packages + headless Chromium | `./venv` |
| 6 | a `.env` config file | `./.env` |
| 7 | the Juice Shop **Docker container** (the app that gets scanned) | port `3000` |
| 8 | the Juice Shop **source code**, built (the copy that gets patched) | `~/juice-shop` |

**When it finishes, close the terminal and open a new one.** This loads the new PATH, Node.js, and Docker group settings.

Check that everything installed:

```bash
cd ~/Desktop/CYB-331-main
source venv/bin/activate
sqlmap --version && dalfox version && node --version && ls ~/fuxploider/fuxploider.py && ls ~/juice-shop/package.json
```

Every command should print something, with no "not found". If one fails, see [Troubleshooting](#9-troubleshooting).

---

## 4. Add your Groq API key

1. Go to <https://console.groq.com> → **API Keys** → **Create API Key**, and copy it (starts with `gsk_`).
2. Open the config file:
   ```bash
   nano .env
   ```
3. Replace `paste_your_key_here` with your key. The file should look like this:
   ```
   LLM_PROVIDER=groq
   GROQ_API_KEY=gsk_your_real_key_here
   GROQ_MODEL=openai/gpt-oss-120b
   GROQ_BASE_URL=https://api.groq.com/openai/v1
   TARGET_URL=http://localhost:3000
   MAX_STEPS=14
   TOOL_TIMEOUT=300
   ```
4. Save and exit: `Ctrl+O`, `Enter`, `Ctrl+X`.

> **Never commit `.env`** or paste your key anywhere public. If a key leaks, revoke it in the Groq console; deleting the commit does not make it safe.

---

## 5. Start Juice Shop

The project uses Juice Shop in **two** ways:

| | What it is | Port | Used by |
|---|---|---|---|
| **Docker container** `juiceshop` | The running app that gets **scanned** | `3000` | Scanning Agent, verification |
| **Source code** `~/juice-shop` | Copied and **patched** for each fix, then run temporarily to test it | `3010` | Remediation Agent |

The patched copies run on port 3010, so your Docker instance on 3000 is never modified.

### Start the Docker app (every time you restart the VM)

```bash
sudo docker start juiceshop
```

If it says the container doesn't exist, create it (one time):

```bash
sudo docker run -d --name juiceshop -p 127.0.0.1:3000:3000 bkimminich/juice-shop
```

Wait about 30 seconds, then check that it's up:

```bash
curl -I http://localhost:3000
```

You should see `HTTP/1.1 200 OK`. You can also open <http://localhost:3000> in the VM's browser.

### The source copy (one time, done by install.sh)

`install.sh` step 8 already did this. If you skipped it, or `~/juice-shop` is missing:

```bash
git clone --depth 1 https://github.com/juice-shop/juice-shop ~/juice-shop
cd ~/juice-shop
CYPRESS_INSTALL_BINARY=0 npm install       # 10+ minutes; also builds the frontend
cd ~/Desktop/CYB-331-main
```

If you skip this, the orchestrator clones and builds it on its first run instead (same 10+ minutes).

---

## 6. Run the pipeline

In every new terminal:

```bash
cd ~/Desktop/CYB-331-main
source venv/bin/activate                 # prompt now starts with (venv)
sudo docker start juiceshop              # if the VM was restarted
python3 orchestrator.py
```

A full run takes about **10–20 minutes**. sqlmap is slow, and Groq's free tier allows 8,000 tokens per minute, so the agents often pause. These lines are **normal**, not errors:

```
[rate-limited; waiting 23s and retrying...]
[remediation: rate_limited; waiting 13s, retry 1/5]
```

### Useful options

| Command | What it does |
|---|---|
| `python3 orchestrator.py` | Everything: scan → triage → verify → fix → final report |
| `python3 orchestrator.py --skip-scan` | Reuse the last scan; redo triage and fixes (**much faster**, saves tokens) |
| `python3 orchestrator.py --no-remediation` | Stop after triage (still writes the final report) |
| `python3 orchestrator.py --no-verify` | Skip the verification re-checks |
| `python3 orchestrator.py --no-llm` | Rule-based triage, no LLM (the scanner still needs the key) |
| `python3 orchestrator.py --help` | All options |

### When you're done

```bash
sudo docker stop juiceshop
```

---

## 7. Read the results

**Start with `output/final_report.md`.** It covers every stage in one file:

```bash
cat output/final_report.md
```

| File | What it is |
|---|---|
| **`output/final_report.md`** | Scanner findings, triage ranking, verification results, and each fix with a plain-English before/after explanation and the code diff |
| `output/final_report.json` | The same, as JSON |
| `output/triage/triage_report.md` | Triage ranking with CWE, OWASP category and agent notes |
| `output/triage/agent_log.jsonl` | Every orchestrator and triage decision and tool call |
| `Scanning_Agent/output/agent_log.txt` | The Scanning Agent's step-by-step reasoning (good for the demo) |
| `Scanning_Agent/output/raw/` | Raw sqlmap / dalfox / fuxploider / probe output |
| `output/triage/remediation_<time>/` | Patches (`*.patch`), the remediation report, its decision log, and a log for every test |

Findings vary a little between runs because the LLM chooses its own steps.

### What a typical run finds and fixes

| Finding | Where | Fix test | Expected result |
|---|---|---|---|
| SQL injection (CWE-89) | `GET /rest/products/search?q=` | `xyz')) OR 1=1--` must stop returning every product; a normal search must still work | `resolved` |
| SQL injection (CWE-89) | `POST /rest/user/login` (email) | `' OR 1=1--` must stop logging in; the admin login must still work | `resolved` |
| File upload (CWE-434) | `POST /file-upload` | an `.html` upload must be rejected; a PDF upload must still work | `resolved` |
| DOM XSS (CWE-79) | `/#/search?q=` (Angular frontend) | source-level check (see below) | `unresolved` |

### Remediation statuses

| Status | Meaning |
|---|---|
| `resolved` | The patch made the security test pass **and** normal behaviour still works |
| `patched_security_failed` | The patch didn't close the hole (or didn't compile); a second attempt is made automatically |
| `patched_smoke_failed` | The patch broke normal behaviour; a second attempt is made automatically |
| `baseline_*_failed` / `baseline_security_not_demonstrated` | The test couldn't run or couldn't show the bug **before** patching: a setup problem, not the LLM |
| `proposal_error` | The Groq call failed; the error message is shown in the report |
| `no_proposal` | The model never produced a usable edit |
| `no fix test` | No automated test exists for that finding (e.g. a duplicate) |

> **About the XSS fix test:** Juice Shop's XSS is in the Angular frontend. Rebuilding Angular for a browser test takes 5–10+ minutes and lots of RAM per run, so the XSS check is **source-level**: it confirms the search term no longer goes through `bypassSecurityTrustHtml` (so Angular's built-in sanitizer applies) and that the edited file still parses as TypeScript. It does not run the fix in a browser. The SQLi and upload fixes **are** tested against a running server.

---

## 8. How it works

| Agent | Folder | What it does |
|---|---|---|
| **Orchestrator** | `orchestrator.py` | Runs every stage in order, runs the verification loop, writes the fix test plan, and writes the final report |
| **1. Scanning Agent** | `Scanning_Agent/` | An LLM decides which scanner to run next, and where, based on earlier results. Tools: `sqlmap`, `dalfox`, `fuxploider`, a headless-browser XSS probe, an HTTP upload probe |
| **2. Triage Agent** | `TriageAgent/` | De-duplicates findings, maps them to CWE / OWASP Top 10, scores and ranks them. An LLM reviewer adjusts scores, marks false positives or requests re-tests |
| **3. Remediation Agent** | `Remediation_Agent/` | On a **copy** of the Juice Shop source: proves the bug exists, has the LLM propose one exact code change, applies it, and re-tests. Only `resolved` if both the security test and the normal-use test pass |

**Pipeline:** Scan → Triage → Verification loop (≤ 2 rounds) → Remediation → Final report

- **Agents decide from prior output.** The scanner escalates when a tool finds nothing (dalfox → headless-browser probe; fuxploider → upload probe). Triage requests re-tests of weak findings, and the orchestrator feeds the results back in.
- **Model output is treated as data, not commands.** LLM text is never passed to a scanner as command-line flags. Score changes are capped at ±2, and confirmed findings can't be marked false positive. The Remediation Agent can only read and edit the one file listed for each finding.
- **Handles a flaky free-tier LLM.** Every LLM call retries on rate limits, malformed tool calls and network errors. If a patch fails its tests, the second attempt is shown the failed patch and the test output.
- **Works without the LLM for triage.** With no key, or if the API fails, triage falls back to rule-based review.

### Tech stack

| Layer | Technology |
|---|---|
| Language | Python 3 (agents, orchestrator, tests) |
| LLM | Groq API, model `openai/gpt-oss-120b` (tool calling) |
| Scanners | sqlmap (SQLi) · dalfox v2 (XSS) · fuxploider (upload) |
| Custom probes | Playwright + headless Chromium (DOM XSS) · `requests` (upload type-bypass / XXE) |
| Target | OWASP Juice Shop in Docker at `127.0.0.1:3000` |
| Remediation | git (patch diffs) · Node.js 22 (builds and runs the patched Juice Shop on port 3010) |

### Repository layout

```
CYB-331-main/
├── README.md                # this file
├── install.sh               # one-command installer
├── requirements.txt         # every Python package
├── orchestrator.py          # runs scan -> triage -> verify -> remediate -> report
├── .env                     # your Groq key (created by install.sh; never commit it)
├── docs/architecture.png    # architecture diagram
├── Scanning_Agent/          # agent.py, tools.py, llm.py, selftest.py
├── TriageAgent/             # triage_agent.py, Models.py, Parsers.py, Scoring.py, Review.py, Test_Triage.py
├── Remediation_Agent/       # RemediationAgent.py
├── remediation_tests/       # checks.py: security + normal-use tests for each fix
└── output/                  # results (created on first run)
```

### Offline tests (no API key needed)

```bash
cd Scanning_Agent && python3 selftest.py && cd ..
```

The triage unit tests import modules in lowercase (`models`, `parsers`…), which works on Windows/macOS but not Linux. On Linux, rename the files in `TriageAgent/` to lowercase once (`models.py`, `parsers.py`, `scoring.py`, `review.py`, `test_triage.py`), then:

```bash
cd TriageAgent && python3 -m unittest test_triage -v && cd ..
```

The orchestrator works either way.

---

## 9. Troubleshooting

| Symptom | Fix |
|---|---|
| `ModuleNotFoundError` | The venv isn't active: `source venv/bin/activate` |
| `externally-managed-environment` | You ran `pip` outside the venv. Activate it first. |
| `Connection refused` / no findings | Juice Shop isn't running: `sudo docker start juiceshop`, wait 30 s, `curl -I http://localhost:3000` |
| Docker `permission denied` | Use `sudo docker ...`, or log out and back in (the installer added you to the `docker` group) |
| Port 3000 already in use | `sudo docker run -d --name juiceshop -p 127.0.0.1:3001:3000 bkimminich/juice-shop`, then run with `--target http://localhost:3001` |
| `dalfox: command not found` | Open a new terminal, or `export PATH=$PATH:$HOME/go/bin` |
| `TOOL_NOT_INSTALLED` for fuxploider | `git clone --depth 1 https://github.com/almandin/fuxploider ~/fuxploider` (the upload probe still covers uploads without it) |
| `Review mode: rules` in the report | Triage's LLM didn't run: check `GROQ_API_KEY` in `.env` |
| `[remediation] skipped: 'node' is not installed` | Open a new terminal (nvm), or re-run `bash install.sh` |
| `[remediation] skipped: 'npm install' failed` | `cd ~/juice-shop && npm install` to see why (usually low RAM) |
| `baseline_smoke_failed` / `baseline_security_not_demonstrated` | Open `output/triage/remediation_*/finding-*-baseline-*.log` for the error |
| `proposal_error` | The error is printed in the report. "rate limit" with a long wait = Groq's **daily** limit is used up; try later or use `--skip-scan` to save tokens |
| Lots of `rate-limited; waiting...` lines | Normal on Groq's free tier; the run continues on its own |
| Disk filling up | Old fix attempts are kept. Delete them: `rm -rf output/triage/remediation_*` |

---

## 10. Manual install (if install.sh fails)

Run these from the project folder, in order:

```bash
# 1. System packages
sudo apt-get update
sudo apt-get install -y git curl unzip python3 python3-venv python3-pip docker.io sqlmap golang-go
sudo systemctl enable --now docker

# 2. dalfox
go install github.com/hahwul/dalfox/v2@latest
echo 'export PATH=$PATH:$HOME/go/bin' >> ~/.bashrc

# 3. fuxploider
git clone --depth 1 https://github.com/almandin/fuxploider ~/fuxploider

# 4. Node.js 22
curl -fsSL https://raw.githubusercontent.com/nvm-sh/nvm/v0.40.1/install.sh | bash
source ~/.nvm/nvm.sh
nvm install 22 && nvm alias default 22

# 5. Python environment
python3 -m venv venv
venv/bin/pip install -r requirements.txt
venv/bin/playwright install chromium
sudo venv/bin/playwright install-deps chromium

# 6. Config: create .env as shown in section 4

# 7. Juice Shop Docker app
sudo docker run -d --name juiceshop -p 127.0.0.1:3000:3000 bkimminich/juice-shop

# 8. Juice Shop source (for remediation)
git clone --depth 1 https://github.com/juice-shop/juice-shop ~/juice-shop
(cd ~/juice-shop && CYPRESS_INSTALL_BINARY=0 npm install)
```

Then open a new terminal and continue from [step 6](#6-run-the-pipeline).
