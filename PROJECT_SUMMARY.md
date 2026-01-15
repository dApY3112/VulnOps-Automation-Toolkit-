# Project Summary — VulnOps Automation Toolkit

## Purpose
**VulnOps Automation Toolkit** is a Python CLI toolkit to automate:
- Vulnerability follow-up (tracker/risk register)
- Weekly reporting
- Remediation/audit evidence packaging

It targets mixed **IT/OT** environments where you need traceability (scan → prioritization → action → verification → closure).

## Key Outcomes (aligned to JD tasks)
- **Vulnerability follow-up**: produces a practical tracker with owner/status/SLA/due dates and remediation/verification fields.
- **Reporting**: produces a weekly Markdown report with severity breakdown, top risks, overdue list, and OT highlights.
- **Remediation actions**: tracker includes action + verification method + evidence link placeholders.
- **Audit evidence collection**: generates an evidence pack with integrity hashes (SHA256) + summary metrics + top items snapshot.
- **Risk analysis**: risk scoring combines severity + asset context + policy rules.

## Repository Layout
- Source: [vulnops-toolkit/src](vulnops-toolkit/src)
- Sample data: [vulnops-toolkit/data](vulnops-toolkit/data)
- Docs/runbooks: [vulnops-toolkit/docs](vulnops-toolkit/docs)
- Generated artifacts: `outputs/` (gitignored)

## Data Inputs
### 1) Scanner export (CSV)
Minimum supported fields (header mapping supported):
- `host` (IP/hostname)
- `plugin_name` (finding name)
- `severity` (Critical/High/Medium/Low/Info)
Optional:
- `cve`, `cvss`, `port`, `service`, `description`, `solution`, `first_seen`, `last_seen`

Implementation: normalization mapping lives in [vulnops-toolkit/src/parser.py](vulnops-toolkit/src/parser.py).

### 2) Asset inventory (CSV)
Used to enrich risk scoring:
- `asset_id, host, env, criticality, owner_team, internet_exposed, data_sensitivity`

### 3) Policy/tag rules (YAML)
Adds scoring/SLA rules for compliance and environment constraints.
Sample: [vulnops-toolkit/data/sample_policy_tags.yaml](vulnops-toolkit/data/sample_policy_tags.yaml)

## Core Pipeline (what the toolkit does)
1. **Normalize & Parse**
   - Reads scan CSV and maps it into a canonical schema.
   - Output: `outputs/normalized_findings.csv`

2. **Dedupe Findings**
   - Deduplication key: `(host, plugin_name, port, cve)`
   - Keeps the "best" record by severity, then by most recent `last_seen`.
   - Output: `outputs/deduped_findings.csv`

3. **Risk Scoring / Risk Register**
   Risk score is composed as:

$$\text{risk\_score} = w_{sev} + w_{asset} + w_{policy}$$

Where:
- Severity weights: Critical=40, High=30, Medium=20, Low=10, Info=0
- Asset context (examples):
  - `env` OT/Production: +10, Corporate/IT: +5
  - `internet_exposed=yes`: +10
  - `data_sensitivity=Restricted`: +10, Confidential: +5
- Policy rules (YAML) can add score and/or override SLA days.

Output (main tracker): `outputs/risk_register.csv`

4. **Follow-up Tracker Fields**
The risk register includes fields intended for real ops usage:
- `status` (OPEN / IN_PROGRESS / MITIGATED / FIXED / ACCEPTED_RISK / FALSE_POSITIVE / CLOSED)
- `owner`, `sla_days`, `due_date`
- `remediation_action`, `verification_method`, `evidence_link`, `notes`

5. **Weekly Report Generator**
Generates `outputs/weekly_report.md`:
- Total findings + counts by severity
- Top 10 by risk score
- New vs closed (best-effort using `first_seen` and `status`)
- Overdue items (due_date < today and not closed)
- OT highlight section

6. **Audit Evidence Pack**
Produces audit-friendly artifacts:
- `outputs/audit_evidence.json`
  - `generated_at_utc`
  - input file hashes (SHA256) for integrity
  - counts by severity/status
  - top items snapshot
- `outputs/evidence_manifest.csv`
  - template to map remediation actions to ticket/change/approval/verification artifacts

## CLI Usage
You can run via module execution:
- `python -m src.vulnops_cli run --scan ... --assets ... --policy ... --out outputs --env OT`

Or install the console script:
- `pip install -e .`
- `vulnops run --scan ... --assets ... --policy ... --out outputs --env OT`

Subcommands:
- `ingest` → normalize + dedupe
- `build-register` → risk register
- `report` → weekly report
- `evidence` → audit evidence pack
- `run` → all-in-one

## Demo (sample data)
From repo root:

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
pip install -e .

vulnops run --scan data\sample_scan.csv --assets data\sample_assets.csv --policy data\sample_policy_tags.yaml --out outputs --env OT
```

## Suggested Next Enhancements (optional)
- Two-scan diffing (new vs fixed) by comparing previous `risk_register.csv` snapshots
- Jira/ServiceNow integration (auto-create/update tickets, sync status)
- Evidence attachment automation (store artifacts and link into `evidence_link`)
- More robust SLA policy engine (per business unit/system type/maintenance windows)
