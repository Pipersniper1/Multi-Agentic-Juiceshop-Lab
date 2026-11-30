# Remediation Agent

The Remediation Agent proposes a focused defensive code change for eligible
findings, applies it in a temporary Git checkout, then runs the finding's
security and smoke checks. It does not modify the source repository directly
or commit changes.

## Scope and safeguards

- Handles findings classified as `sqli`, `xss`, or `upload`. False positives
  and other classes are skipped.
- Requires a verification plan for each eligible finding. Only tracked files
  explicitly listed in that finding's plan can be edited.
- The model must read an allowlisted source file and return one unique, exact
  text replacement. The agent applies the replacement only in a clone of the
  source repository at its current `HEAD`.
- A baseline security check must exit with code `10` before the patch is
  proposed. After the patch, security and smoke checks must both exit with
  code `0`.
- A patch is reported as resolved only after those checks pass. Review the
  generated patch before applying it to any working branch.

The agent sends finding context and source text read from the allowlisted files
to the Groq API. Use it only with source code and findings that you are
authorized to share with that service. Verification-plan commands execute
locally against cloned source code; inspect those commands before running the
agent.

## Requirements and setup

Use Python 3.9 or newer, Git on `PATH`, and a Groq API key. From the repository
root in PowerShell:

```powershell
py -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install groq python-dotenv
Copy-Item .\Remediation_Agent\.env.example .\Remediation_Agent\.env
```

Edit `Remediation_Agent\.env` and set `GROQ_API_KEY` to your own key. Do not
commit that file. `GROQ_MODEL` is optional and defaults to
`llama-3.3-70b-versatile`. You can instead set either variable in the process
environment; an environment variable takes precedence over `.env`.

## Inputs

The CLI requires four paths:

| Option | Expected value |
| --- | --- |
| `--source` | Existing Git repository containing the vulnerable application source. The agent reads its `HEAD` revision and clones it for each attempt. |
| `--triage` | Triage JSON with a top-level `findings` array, for example `triaged_findings.json`. Findings need an `id`, `vuln_class`, and may include `status`, `url`, `cwe`, and `method`. |
| `--plan` | JSON object keyed by finding ID. Each entry supplies allowed files and verification commands (schema below). |
| `--out` | New output directory. It must not already exist. |

### Verification plan

Each plan entry must contain:

- `files`: relative paths to tracked source files the model may read and edit.
  The agent ignores untracked files and files larger than 50 KB.
- `smoke`: command argument array that must exit `0` both before and after the
  proposed patch.
- `security`: finding-specific command argument array that must exit `10`
  before the patch and `0` afterward.
- `setup` (optional): command argument array run in each attempt's checkout
  before the baseline checks.

Commands are arrays passed directly to `subprocess.run`; they are not shell
command strings. Run them from the cloned repository root. For example:

```json
{
  "F001": {
    "files": ["src/example.py"],
    "setup": ["python", "-m", "pip", "install", "-r", "requirements.txt"],
    "smoke": ["python", "-m", "unittest"],
    "security": ["python", "scripts/check_finding.py", "--finding", "F001"]
  }
}
```

Replace the example paths and commands with real, finding-specific checks for
the target project. In particular, the security check needs to use exit code
`10` to indicate the vulnerable baseline is demonstrated, and `0` to indicate
the patched check passes. A normal test runner that only returns `0` or `1`
will not meet that contract without an appropriate wrapper.

The triage input is expected to contain findings shaped like this:

```json
{
  "findings": [
    {
      "id": "F001",
      "vuln_class": "sqli",
      "status": "open",
      "url": "http://localhost:3000/example",
      "cwe": "CWE-89",
      "method": "GET"
    }
  ]
}
```

The triage agent's `triaged_findings.json` is a suitable input. Findings
marked `false_positive` are skipped. Findings without a matching plan entry
are reported as `needs_verification_plan`.

## Run

From the repository root in PowerShell, provide paths to your target repository,
triage output, and verification plan:

```powershell
python .\Remediation_Agent\RemediationAgent.py `
  --source C:\path\to\target-repository `
  --triage C:\path\to\triaged_findings.json `
  --plan C:\path\to\verification_plan.json `
  --out C:\path\to\remediation-run
```

Optional arguments:

- `--model MODEL`: override `GROQ_MODEL`.
- `--timeout SECONDS`: timeout for each setup or verification command;
  defaults to `600`.

The agent makes at most two attempts per finding. A second attempt is made only
when the first patch fails its security or smoke check. Each attempt starts
from a fresh clone at the source repository's recorded `HEAD`.

## Outputs

All run artifacts are written beneath `--out`:

| File or directory | Purpose |
| --- | --- |
| `remediation_report.json` | Per-finding status and the source revision used. |
| `agent_log.jsonl` | Timestamped agent and model-tool activity. |
| `*.log` | Captured output from Git, setup, security, and smoke commands. Their exit codes are recorded in `agent_log.jsonl`. |
| `finding-*-attempt-*` | Per-attempt cloned checkouts. |
| `finding-*-attempt-*.patch` | Diff for a proposed patch. Review this before using it. |

Common finding statuses include `resolved`, `unresolved`,
`skipped_false_positive`, `skipped_out_of_scope`, and
`needs_verification_plan`. Failed prerequisites or checks are recorded as
attempt statuses and should be diagnosed from the corresponding logs.

## Limitations

- The agent applies a single text replacement in one file; it is not a general
  refactoring or patching system.
- Source paths in a plan must refer to tracked files in the cloned repository.
- A finding outside the supported classes or a failed baseline check is not
  automatically remediated.
- The output directory must be unique for each run.
- Generated patches are proposals. Review their correctness and run any
  project-specific checks before integrating them.
