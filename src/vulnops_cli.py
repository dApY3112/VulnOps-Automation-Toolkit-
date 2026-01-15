from __future__ import annotations

import argparse
import json
import os
from dataclasses import asdict
from typing import Any, Dict, List, Optional

from .dedupe import dedupe_findings
from .evidence import build_audit_evidence, write_audit_evidence_json, write_evidence_manifest_csv
from .parser import CANONICAL_FIELDS, normalize_findings
from .reporting import generate_weekly_report_md
from .scoring import build_risk_register, load_assets, load_policy
from .utils import RunContext, ensure_dir, read_csv_dicts, today_utc_date, write_csv_dicts


CONTEXT_FILENAME = "context.json"
NORMALIZED_FILENAME = "normalized_findings.csv"
DEDUPED_FILENAME = "deduped_findings.csv"
RISK_REGISTER_FILENAME = "risk_register.csv"
WEEKLY_REPORT_FILENAME = "weekly_report.md"
AUDIT_EVIDENCE_FILENAME = "audit_evidence.json"
EVIDENCE_MANIFEST_FILENAME = "evidence_manifest.csv"


RISK_REGISTER_FIELDS: List[str] = [
    # Finding fields
    "host",
    "plugin_name",
    "severity",
    "cve",
    "cvss",
    "port",
    "service",
    "description",
    "solution",
    "first_seen",
    "last_seen",
    "scanner",
    "raw",
    # Asset join fields
    "asset_id",
    "env",
    "criticality",
    "owner_team",
    "internet_exposed",
    "data_sensitivity",
    # Scoring
    "risk_score",
    "risk_flags",
    # Follow-up tracker fields
    "status",
    "owner",
    "sla_days",
    "due_date",
    "remediation_action",
    "verification_method",
    "evidence_link",
    "notes",
]


def _context_path(out_dir: str) -> str:
    return os.path.join(out_dir, CONTEXT_FILENAME)


def _write_context(ctx: RunContext) -> None:
    with open(_context_path(ctx.out_dir), "w", encoding="utf-8") as f:
        json.dump(asdict(ctx), f, indent=2, ensure_ascii=False)


def _read_context(out_dir: str) -> RunContext:
    with open(_context_path(out_dir), "r", encoding="utf-8") as f:
        data = json.load(f)
    return RunContext(
        scan_path=data["scan_path"],
        assets_path=data.get("assets_path"),
        policy_path=data.get("policy_path"),
        out_dir=data["out_dir"],
        env_override=data.get("env_override"),
    )


def ingest(scan: str, assets: Optional[str], policy: Optional[str], out: str, env: Optional[str]) -> RunContext:
    ensure_dir(out)

    ctx = RunContext(scan_path=scan, assets_path=assets, policy_path=policy, out_dir=out, env_override=env)

    normalized = normalize_findings(scan)
    norm_path = os.path.join(out, NORMALIZED_FILENAME)
    write_csv_dicts(norm_path, normalized, fieldnames=CANONICAL_FIELDS)

    deduped = dedupe_findings(normalized)
    dedup_path = os.path.join(out, DEDUPED_FILENAME)
    write_csv_dicts(dedup_path, deduped, fieldnames=CANONICAL_FIELDS)

    _write_context(ctx)
    return ctx


def build_register(out: str) -> str:
    ctx = _read_context(out)

    dedup_path = os.path.join(out, DEDUPED_FILENAME)
    if not os.path.exists(dedup_path):
        raise FileNotFoundError(f"Missing deduped findings: {dedup_path}. Run ingest first.")

    findings = read_csv_dicts(dedup_path)
    assets_by_host = load_assets(ctx.assets_path)
    policy = load_policy(ctx.policy_path)

    register = build_risk_register(
        findings=findings,
        assets_by_host=assets_by_host,
        policy=policy,
        today=today_utc_date(),
        env_override=ctx.env_override,
    )

    out_path = os.path.join(out, RISK_REGISTER_FILENAME)
    write_csv_dicts(out_path, register, fieldnames=RISK_REGISTER_FIELDS)
    return out_path


def report(out: str) -> str:
    rr_path = os.path.join(out, RISK_REGISTER_FILENAME)
    if not os.path.exists(rr_path):
        raise FileNotFoundError(f"Missing risk register: {rr_path}. Run build-register first.")

    rr = read_csv_dicts(rr_path)
    md = generate_weekly_report_md(rr, report_date=today_utc_date())

    out_path = os.path.join(out, WEEKLY_REPORT_FILENAME)
    with open(out_path, "w", encoding="utf-8") as f:
        f.write(md)
    return out_path


def evidence(out: str) -> Dict[str, str]:
    ctx = _read_context(out)

    rr_path = os.path.join(out, RISK_REGISTER_FILENAME)
    if not os.path.exists(rr_path):
        raise FileNotFoundError(f"Missing risk register: {rr_path}. Run build-register first.")

    rr = read_csv_dicts(rr_path)

    ev = build_audit_evidence(
        scan_path=ctx.scan_path,
        assets_path=ctx.assets_path,
        policy_path=ctx.policy_path,
        risk_register=rr,
    )

    ev_path = os.path.join(out, AUDIT_EVIDENCE_FILENAME)
    write_audit_evidence_json(ev_path, ev)

    manifest_path = os.path.join(out, EVIDENCE_MANIFEST_FILENAME)
    write_evidence_manifest_csv(manifest_path)

    return {"audit_evidence": ev_path, "evidence_manifest": manifest_path}


def run_all(scan: str, assets: Optional[str], policy: Optional[str], out: str, env: Optional[str]) -> None:
    ingest(scan=scan, assets=assets, policy=policy, out=out, env=env)
    build_register(out=out)
    report(out=out)
    evidence(out=out)


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="vulnops", description="VulnOps Automation Toolkit")
    sub = p.add_subparsers(dest="command", required=True)

    def add_common_paths(sp: argparse.ArgumentParser, include_scan: bool) -> None:
        if include_scan:
            sp.add_argument("--scan", required=True, help="Path to scanner CSV export")
            sp.add_argument("--assets", required=False, help="Path to asset inventory CSV")
            sp.add_argument("--policy", required=False, help="Path to policy tags YAML")
        sp.add_argument("--out", required=True, help="Output directory")
        sp.add_argument("--env", required=False, help="Override asset env (e.g., OT)")

    sp_ingest = sub.add_parser("ingest", help="Normalize + dedupe scan results")
    add_common_paths(sp_ingest, include_scan=True)

    sp_reg = sub.add_parser("build-register", help="Build risk register/tracker")
    add_common_paths(sp_reg, include_scan=False)

    sp_report = sub.add_parser("report", help="Generate weekly report markdown")
    add_common_paths(sp_report, include_scan=False)

    sp_ev = sub.add_parser("evidence", help="Generate audit evidence pack")
    add_common_paths(sp_ev, include_scan=False)

    sp_run = sub.add_parser("run", help="All-in-one: ingest + register + report + evidence")
    add_common_paths(sp_run, include_scan=True)

    return p


def main(argv: Optional[List[str]] = None) -> int:
    p = build_parser()
    args = p.parse_args(argv)

    try:
        if args.command == "ingest":
            ingest(scan=args.scan, assets=args.assets, policy=args.policy, out=args.out, env=args.env)
        elif args.command == "build-register":
            build_register(out=args.out)
        elif args.command == "report":
            report(out=args.out)
        elif args.command == "evidence":
            evidence(out=args.out)
        elif args.command == "run":
            run_all(scan=args.scan, assets=args.assets, policy=args.policy, out=args.out, env=args.env)
        else:
            p.error("Unknown command")
            return 2
    except Exception as e:
        print(f"ERROR: {e}")
        return 1

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
