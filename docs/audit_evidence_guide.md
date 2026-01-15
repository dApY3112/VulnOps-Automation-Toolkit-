# Audit Evidence Guide

## What the toolkit generates
- `outputs/audit_evidence.json`
  - Input file hashes (SHA256) to prove integrity
  - Counts by severity and status
  - Top items snapshot
  - Generation timestamp
- `outputs/evidence_manifest.csv`
  - A template to tie remediation actions to tickets/approvals/verification artifacts

## How to use in an audit
1. Retain original scan exports (CSV) and keep them immutable.
2. Generate `audit_evidence.json` to capture hashes + summary.
3. For each high-impact remediation, populate `evidence_manifest.csv`:
   - ticket/change record IDs
   - approval references
   - verification evidence paths
4. Store artifacts in a controlled repository/storage with retention policy.

## Traceability goals
- Scanner export -> hash -> normalized/deduped -> risk register -> action ticket -> verification -> closure

## Retention (example)
- Critical/High evidence: 12–24 months
- Medium/Low evidence: 6–12 months
- Follow company policy and regulatory needs
