from __future__ import annotations

import csv
import json
from datetime import datetime
from typing import Any, Dict, List, Optional

from .utils import sha256_file, today_utc_date


def build_audit_evidence(
    scan_path: str,
    assets_path: Optional[str],
    policy_path: Optional[str],
    risk_register: List[Dict[str, Any]],
) -> Dict[str, Any]:
    counts: Dict[str, int] = {}
    for r in risk_register:
        sev = str(r.get("severity", "INFO"))
        counts[sev] = counts.get(sev, 0) + 1

    status_counts: Dict[str, int] = {}
    for r in risk_register:
        st = str(r.get("status", "OPEN")).upper()
        status_counts[st] = status_counts.get(st, 0) + 1

    top_items = [
        {
            "host": r.get("host"),
            "plugin_name": r.get("plugin_name"),
            "severity": r.get("severity"),
            "risk_score": r.get("risk_score"),
            "due_date": r.get("due_date"),
            "status": r.get("status"),
            "owner": r.get("owner"),
            "evidence_link": r.get("evidence_link"),
        }
        for r in risk_register[:20]
    ]

    inputs = {
        "scan": {"path": scan_path, "sha256": sha256_file(scan_path)},
        "assets": None if not assets_path else {"path": assets_path, "sha256": sha256_file(assets_path)},
        "policy": None if not policy_path else {"path": policy_path, "sha256": sha256_file(policy_path)},
    }

    return {
        "generated_at_utc": datetime.utcnow().isoformat() + "Z",
        "report_date": today_utc_date().isoformat(),
        "inputs": inputs,
        "counts_by_severity": counts,
        "counts_by_status": status_counts,
        "top_items": top_items,
        "notes": "Audit evidence pack: integrity hashes + summary + top items.",
    }


def write_evidence_manifest_csv(path: str) -> None:
    fieldnames = [
        "request_id",
        "ticket_id",
        "change_record_id",
        "approval_reference",
        "host",
        "plugin_name",
        "remediation_action",
        "verification_method",
        "verification_evidence_path",
        "verified_by",
        "verified_date",
        "notes",
    ]
    with open(path, "w", encoding="utf-8", newline="") as f:
        w = csv.DictWriter(f, fieldnames=fieldnames)
        w.writeheader()


def write_audit_evidence_json(path: str, evidence: Dict[str, Any]) -> None:
    with open(path, "w", encoding="utf-8") as f:
        json.dump(evidence, f, indent=2, ensure_ascii=False)
