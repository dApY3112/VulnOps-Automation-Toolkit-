# VulnOps Automation Toolkit (Python)

Automates vulnerability follow-up + reporting + audit evidence generation for IT/OT environments.

## What it produces
- Tracker / risk register (CSV) for follow-up and remediation actions
- Weekly report (Markdown)
- Audit evidence pack (JSON) + evidence manifest (CSV)

## Quick start (Windows)
From the repo root:

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt

# (Optional) install as a CLI command: `vulnops ...`
pip install -e .

# All-in-one demo run using sample data
python -m src.vulnops_cli run --scan data\sample_scan.csv --assets data\sample_assets.csv --policy data\sample_policy_tags.yaml --out outputs --env OT

# Same run via console script
vulnops run --scan data\sample_scan.csv --assets data\sample_assets.csv --policy data\sample_policy_tags.yaml --out outputs --env OT
```

## CLI
- Ingest/normalize scan: `python -m src.vulnops_cli ingest --scan ... --assets ... --policy ... --out outputs`
- Build risk register: `python -m src.vulnops_cli build-register --out outputs`
- Weekly report: `python -m src.vulnops_cli report --out outputs`
- Evidence pack: `python -m src.vulnops_cli evidence --out outputs`
- All-in-one: `python -m src.vulnops_cli run --scan ... --assets ... --policy ... --out outputs --env OT`

If installed with `pip install -e .`, you can run the same commands as:
- `vulnops ingest --scan ... --assets ... --policy ... --out outputs`
- `vulnops build-register --out outputs`
- `vulnops report --out outputs`
- `vulnops evidence --out outputs`
- `vulnops run --scan ... --assets ... --policy ... --out outputs --env OT`

## Outputs
Generated under `outputs/` (gitignored):
- `normalized_findings.csv`
- `deduped_findings.csv`
- `risk_register.csv`
- `weekly_report.md`
- `audit_evidence.json`
- `evidence_manifest.csv`

## Notes
- The parser supports multiple scanner CSV formats via a column mapping dictionary.
- Risk scoring combines severity + asset context + policy tags.
