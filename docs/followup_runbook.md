# VulnOps Follow-up Runbook

## Workflow (end-to-end)
1. **Intake**: export scan results (Nessus/OpenVAS/Qualys) to CSV.
2. **Validate & Normalize**: ensure minimum fields exist (host/plugin/severity).
3. **Deduplicate**: collapse duplicates by `(host, plugin_name, port, cve)`.
4. **Prioritize**: compute risk score using severity + asset context + policy tags.
5. **Assign owner**: set `owner/status/due_date` and create remediation actions.
6. **Mitigate / Remediate**: patch/config change/compensating control.
7. **Verify**: rescan / config evidence / logs.
8. **Close**: set status to FIXED/MITIGATED/CLOSED/ACCEPTED_RISK and attach evidence.
9. **Audit evidence**: generate evidence pack + manifest and retain per policy.

## Typical cadence
- Daily: follow-up on Critical/High + overdue items
- Weekly: weekly report + management summary
- Monthly/Quarterly: audit evidence export + sampling checks

## Suggested command sequence
```powershell
python -m src.vulnops_cli ingest --scan data\sample_scan.csv --assets data\sample_assets.csv --policy data\sample_policy_tags.yaml --out outputs
python -m src.vulnops_cli build-register --out outputs
python -m src.vulnops_cli report --out outputs
python -m src.vulnops_cli evidence --out outputs

# If installed via `pip install -e .`:
vulnops ingest --scan data\sample_scan.csv --assets data\sample_assets.csv --policy data\sample_policy_tags.yaml --out outputs
vulnops build-register --out outputs
vulnops report --out outputs
vulnops evidence --out outputs
```
