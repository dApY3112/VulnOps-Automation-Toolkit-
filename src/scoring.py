from __future__ import annotations

import csv
from dataclasses import dataclass
from datetime import date, timedelta
from typing import Any, Dict, List, Optional, Tuple

import yaml

from .utils import SEVERITY_WEIGHT, normalize_severity, today_utc_date


@dataclass
class PolicyResult:
    add_risk: int = 0
    sla_days: Optional[int] = None
    flags: List[str] = None

    def __post_init__(self) -> None:
        if self.flags is None:
            self.flags = []


def load_assets(assets_csv_path: Optional[str]) -> Dict[str, Dict[str, Any]]:
    if not assets_csv_path:
        return {}

    assets: Dict[str, Dict[str, Any]] = {}
    with open(assets_csv_path, "r", encoding="utf-8-sig", newline="") as f:
        reader = csv.DictReader(f)
        for r in reader:
            host = (r.get("host") or "").strip()
            if not host:
                continue
            assets[host] = {k: (v or "").strip() for k, v in r.items()}
    return assets


def load_policy(policy_yaml_path: Optional[str]) -> Dict[str, Any]:
    if not policy_yaml_path:
        return {}
    with open(policy_yaml_path, "r", encoding="utf-8") as f:
        return yaml.safe_load(f) or {}


def _asset_weights(asset: Dict[str, Any]) -> Tuple[int, List[str]]:
    add = 0
    flags: List[str] = []

    env = (asset.get("env") or "").strip().upper()
    if env in {"OT", "PRODUCTION", "PROD"}:
        add += 10
        flags.append(f"env:{env}")
    elif env in {"CORPORATE", "IT"}:
        add += 5
        flags.append(f"env:{env}")

    criticality = (asset.get("criticality") or "").strip().upper()
    if criticality == "HIGH":
        add += 10
        flags.append("criticality:HIGH")
    elif criticality in {"MED", "MEDIUM"}:
        add += 5
        flags.append("criticality:MED")

    internet_exposed = (asset.get("internet_exposed") or "").strip().lower()
    if internet_exposed in {"yes", "true", "1", "y"}:
        add += 10
        flags.append("internet_exposed")

    sensitivity = (asset.get("data_sensitivity") or "").strip().upper()
    if sensitivity == "RESTRICTED":
        add += 10
        flags.append("data:RESTRICTED")
    elif sensitivity == "CONFIDENTIAL":
        add += 5
        flags.append("data:CONFIDENTIAL")

    return add, flags


def _evaluate_policy(policy: Dict[str, Any], finding: Dict[str, Any], asset: Dict[str, Any]) -> PolicyResult:
    result = PolicyResult()
    rules = (policy.get("rules") or []) if isinstance(policy, dict) else []

    sev = normalize_severity(str(finding.get("severity", "INFO")))
    env = (asset.get("env") or "").strip().upper()
    internet_exposed = (asset.get("internet_exposed") or "").strip().lower()
    sensitivity = (asset.get("data_sensitivity") or "").strip().upper()

    # Built-in defaults (even if policy file is empty)
    if env == "OT" and sev in {"CRITICAL", "HIGH"}:
        result.sla_days = 7 if sev == "CRITICAL" else 14
        result.flags.append("policy:OT_SLA")

    if internet_exposed in {"yes", "true", "1", "y"}:
        result.add_risk += 0  # already handled via asset weights

    if sensitivity in {"RESTRICTED", "CONFIDENTIAL"}:
        result.add_risk += 0  # already handled via asset weights

    # Custom YAML rules
    for rule in rules:
        if not isinstance(rule, dict):
            continue

        when = rule.get("when") or {}
        if not isinstance(when, dict):
            continue

        def _match(key: str, actual: str) -> bool:
            expected = when.get(key)
            if expected is None:
                return True
            if isinstance(expected, list):
                return actual in {str(x).strip().upper() for x in expected}
            return actual == str(expected).strip().upper()

        ok = True
        ok = ok and _match("env", env)
        ok = ok and _match("severity", sev)
        ok = ok and _match("data_sensitivity", sensitivity)

        if "internet_exposed" in when:
            exp = str(when.get("internet_exposed")).strip().lower()
            ok = ok and (internet_exposed == exp)

        if not ok:
            continue

        add_risk = rule.get("add_risk")
        if isinstance(add_risk, int):
            result.add_risk += add_risk

        sla_days = rule.get("sla_days")
        if isinstance(sla_days, int):
            result.sla_days = sla_days

        tag = rule.get("tag")
        if tag:
            result.flags.append(f"policy:{tag}")

    return result


def build_risk_register(
    findings: List[Dict[str, Any]],
    assets_by_host: Dict[str, Dict[str, Any]],
    policy: Dict[str, Any],
    today: Optional[date] = None,
    env_override: Optional[str] = None,
) -> List[Dict[str, Any]]:
    now = today or today_utc_date()

    out: List[Dict[str, Any]] = []
    for f in findings:
        host = (f.get("host") or "").strip()
        asset = dict(assets_by_host.get(host, {}))
        if env_override:
            asset["env"] = env_override

        sev = normalize_severity(str(f.get("severity", "INFO")))
        score = SEVERITY_WEIGHT.get(sev, 0)

        add_asset, flags = _asset_weights(asset)
        score += add_asset

        pr = _evaluate_policy(policy, f, asset)
        score += pr.add_risk

        sla_days = pr.sla_days
        if sla_days is None:
            # Generic SLA fallback by severity
            sla_days = {"CRITICAL": 7, "HIGH": 14, "MEDIUM": 30, "LOW": 90, "INFO": 999}.get(sev, 30)

        due = now + timedelta(days=sla_days)

        out.append(
            {
                **f,
                "asset_id": asset.get("asset_id", ""),
                "env": asset.get("env", ""),
                "criticality": asset.get("criticality", ""),
                "owner_team": asset.get("owner_team", ""),
                "internet_exposed": asset.get("internet_exposed", ""),
                "data_sensitivity": asset.get("data_sensitivity", ""),
                "risk_score": score,
                "risk_flags": ";".join(flags + pr.flags),
                # Follow-up tracker columns
                "status": "OPEN",
                "owner": asset.get("owner_team", ""),
                "sla_days": sla_days,
                "due_date": due.isoformat(),
                "remediation_action": "",
                "verification_method": "rescan",
                "evidence_link": "",
                "notes": "",
            }
        )

    # High risk first
    return sorted(out, key=lambda r: (-(int(r.get("risk_score") or 0)), r.get("host", ""), r.get("plugin_name", "")))
