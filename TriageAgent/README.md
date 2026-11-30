Triage Agent

The Triage Agent is one of four agents in our agentic secure-code-review pipeline for OWASP Juice Shop (run locally). It sits between the Scanning Agent and the Remediation Agent:

Scanning Agent ──raw findings──▶ TRIAGE AGENT ──ranked findings──▶ Remediation Agent ▲ │ └──── verification requests ───┘ (re-scan weak findings, feed results back)

It takes raw output from sqlmap (SQL injection), Dalfox (XSS) and fuxploider (file upload), then:

De-duplicates findings that describe the same weakness. Maps each one to a CWE and an OWASP Top 10 (2021) category. Scores and ranks them by severity and exploitability. Reviews the ranking agentically: an LLM (Claude, with tool calling) decides per finding whether to keep it, adjust its score, mark it a false positive, or ask the Scanning Agent to re-test it. Logs every decision and tool call for the demo and report.

Scope: this project only tests a Juice Shop instance you run yourself (docker run -p 3000:3000 bkimminich/juice-shop). Never point any of these tools at a shared or public instance.

Quick start bash pip install groq # LLM review via Groq (or: pip install anthropic) export GROQ_API_KEY=gsk_... # without any key, a rule-based reviewer runs instead export TRIAGE_MODEL=llama-3.3-70b-versatile # optional; must be a Groq model that supports tool calling

python triage_agent.py
--sqlmap sqlmap.log http://localhost:3000/rest/products/search
--dalfox dalfox.json
--fuxploider fux.log http://localhost:3000/file-upload
--out out/

Add --no-llm to force the offline rule-based reviewer, or --provider groq|anthropic / --model NAME to choose explicitly. Python 3.9+; the core has no dependencies beyond the standard library.

Example output:

7 raw -> 5 unique | FP: 1 | needs verification: 2 | mode: llm [Critical] 9.5 CWE-89 GET http://localhost:3000/rest/products/search (q) status=open [High ] 7.0 CWE-434 POST http://localhost:3000/file-upload (file) status=needs_verification [Medium ] 6.5 CWE-79 GET http://localhost:3000/#/search?q=abc (q) status=open ... Inputs Flag Expects How to produce it --sqlmap LOG URL sqlmap console output + the URL it scanned sqlmap -u URL --batch ... | tee sqlmap.log --dalfox JSON Dalfox JSON (v3 {"findings": [...]}, or v2 / JSON lines) dalfox scan URL -f json -o dalfox.json --fuxploider LOG URL fuxploider log + the upload URL python fuxploider.py ... > fux.log (answer the start prompt with Y) --scan JSON The Scanning Agent's findings.json python agent.py (in Scanning_Agent) --normalized JSON A list of findings in the common format below Produced by the Scanning Agent, or by hand --verification-results JSON Re-scan results (see Verification loop) Produced by the Scanning Agent

Each flag except --verification-results can be repeated or combined.

Common finding format (--normalized)

The easiest way for another agent to hand findings over is a JSON list of objects with these fields. Only the first four are required.

Field Type Meaning tool string sqlmap, dalfox or fuxploider vuln_class string sqli, xss or upload url string Endpoint tested method string GET / POST (default GET) parameter string Injectable parameter or form field payload string Payload that worked technique string e.g. UNION query, boolean-based blind, reflected, stored evidence string Short proof or tool message confidence float 0–1 How sure the tool is (default 0.7) verified bool Tool confirmed exploitation, not just a heuristic hit requires_auth bool Needs a logged-in session code_exec bool Upload only: the uploaded file executed dbms string SQLi only: detected database id string Optional; generated from tool/url/parameter/technique if absent Outputs (written to --out) File Purpose triaged_findings.json summary + ranked findings (CWE, OWASP category, score, severity, status, notes). Input for the Remediation Agent. verification_requests.json Findings the agent wants re-tested, with the tool and instructions. Input for the Scanning Agent. triage_report.md Human-readable ranked table and agent notes, for the demo and report. agent_log.jsonl Every dedupe merge, tool call, decision and LLM reasoning step, one JSON object per line.

Finding status is one of open, needs_verification or false_positive. False positives sort to the bottom.

How it works

Parse

Each tool's output becomes a common Finding. sqlmap blocks give one finding per injection type; Dalfox results carry its verified / reflected / grep level as confidence; fuxploider produces one finding per run if dangerous file types (e.g. .php) were accepted.

De-duplicate

Findings merge when they share (vulnerability class, endpoint, method, parameter). Numeric IDs in paths are normalised (/api/Feedbacks/5 → /api/Feedbacks/{id}) and Juice Shop's hash routes are kept distinct (/#/search ≠ /#/login). Merging keeps the strongest evidence, every technique that worked, and which tools agreed.

Map to CWE / OWASP Class CWE OWASP Top 10 (2021) SQL injection CWE-89 A03 Injection XSS CWE-79 A03 Injection File upload CWE-434 A04 Insecure Design
Score (0–10)

A transparent heuristic, not CVSS:

Signal Effect Base score SQLi 8.0, Upload 7.0, XSS 6.0 SQLi: UNION / error / stacked technique +1.0 SQLi: DBMS identified +0.5 XSS: stored +1.5 XSS: verified / unverified +0.5 / −1.0 Upload: code execution confirmed +2.0 Requires authentication −1.0 Two or more independent tools agree +0.5 SQLi, upload or XXE: unverified −1.0

Severity buckets: Critical ≥ 9, High ≥ 7, Medium ≥ 4, Low below. Exploitability is confirmed (tool verified), likely (confidence ≥ 0.6) or unconfirmed.

Agentic review

The LLM (Groq by default, Claude also supported) receives the ranked list and chooses actions with tool calls:

Tool What it does get_finding Read full details of one finding adjust_score Move a score by a bounded delta (±2 max), with a reason mark_false_positive Drop a finding when the evidence shows a tool misread the response request_verification Ask the Scanning Agent to re-test with a specific tool and instructions finish End the review

What the model does depends on the evidence it is shown (unverified, low-confidence, single-tool, and so on). That evidence-driven choice is what makes this step agentic rather than a fixed script. Score changes are clamped in code: scores stay within 0–10 and the total change per finding is at most ±2. Verified findings cannot be marked false positive.

If there is no API key, or the API fails on the first call, a rule-based reviewer with the same action space runs instead, and the log marks each decision mode: llm or mode: rules. If the API fails after some turns, the decisions already made are kept.

Verification loop Triage writes verification_requests.json: json [{"id": "83c600e9", "tool": "dalfox", "url": "...", "method": "GET", "parameter": "comment", "instructions": "Re-run with headless to confirm execution"}] The Scanning Agent re-tests those and writes results keyed by the same id: json [{"id": "83c600e9", "reproduced": true, "evidence": "alert fired", "code_exec": false}] Re-run triage with the original findings plus --verification-results results.json. Reproduced findings become verified and are rescored; "reproduced": false marks a false positive; anything else stays needs_verification. Use a new --out folder so the first log is kept.

Finding IDs are stable hashes, so they match across runs as long as the same raw findings are supplied.

Using it from Python python from triage_agent import triage, parse_sqlmap, parse_dalfox, parse_fuxploider

raw = (parse_sqlmap(sqlmap_text, "http://localhost:3000/rest/products/search") + parse_dalfox(dalfox_json_text) + parse_fuxploider(fux_text, "http://localhost:3000/file-upload"))

result = triage(raw, out_dir="out", use_llm=True, verification_results=None) print(result["summary"]) # counts, severity breakdown, review_mode for f in result["findings"]: # ranked print(f["severity"], f["score"], f["cwe"], f["url"], f["parameter"])

triage() also accepts log= (an AgentLog) so an orchestrator can write all agents into one shared log, provider= (groq or anthropic), and client= to inject a fake LLM client (used in the tests).

Testing bash python -m unittest test_triage -v

No API key or network is needed. The suite covers the parsers, de-duplication, both review modes (the LLM path runs against a scripted fake client), score clamping, API-failure fallback, and the verification loop.

Limitations Scores are a heuristic. Justify the weights in the report rather than presenting them as CVSS. The fuxploider parser reports that dangerous files were accepted. It marks code execution only if fuxploider itself says so. Parsers target current tool output: sqlmap 1.10, Dalfox 3.x, fuxploider 1.0. Other versions may need regex tweaks. fuxploider needs -m --input-name <field> --form-action <url> for API endpoints with no HTML form, and may need a small patch to work with recent requests versions. Dalfox finds little on Juice Shop's JSON API. Its main XSS issues live in the Angular frontend, so test against the full Docker image. Project layout triage_agent.py pipeline entry point and command line models.py Finding, class metadata, logging parsers.py tool output and findings.json loaders scoring.py dedupe, CWE/OWASP mapping, scoring, ranking review.py LLM review, rule fallback, verification results test_triage.py unit tests (no network needed) requirements.txt optional LLM and .env packages README.md this file API keys and providers

Each team member uses their own API key, set as an environment variable. Never commit a key.

bash export GROQ_API_KEY=gsk_... # macOS/Linux $env:GROQ_API_KEY="gsk_..." # Windows PowerShell

The provider is chosen automatically: TRIAGE_PROVIDER if set, otherwise Groq if GROQ_API_KEY is set, otherwise Anthropic if ANTHROPIC_API_KEY is set. The default model is llama-3.3-70b-versatile for Groq and claude-sonnet-5-5 for Anthropic; override with TRIAGE_MODEL or --model. Check Groq's model list for current names, since models get retired.

.env files are listed in .gitignore. If a key is ever pushed by mistake, revoke it in the provider's console and create a new one, since deleting the commit does not make it safe again.