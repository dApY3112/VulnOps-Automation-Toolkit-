from __future__ import annotations

import json
from typing import Any, Dict, List, Optional

from .utils import (
    normalize_header,
    normalize_severity,
    parse_optional_datetime,
    parse_optional_float,
    read_csv_dicts,
)


# Scanner CSVs vary widely. We normalize via a mapping dict:
# canonical_field -> list of possible input headers
DEFAULT_COLUMN_MAP: Dict[str, List[str]] = {
    "host": ["host", "ip", "hostname", "netbios", "dns_name"],
    "plugin_name": [
        "plugin_name",
        "plugin name",
        "plugin",
        "name",
        "nvt_name",
        "nvt name",
        "nvt",
        "title",
        "finding",
    ],
    "severity": ["severity", "risk", "threat", "level"],
    "cve": ["cve", "cves"],
    "cvss": ["cvss", "cvss_score", "cvss v3 base score", "cvss_base"],
    "port": ["port", "svc_port"],
    "service": ["service", "protocol", "svc_name"],
    "description": ["description", "synopsis", "details"],
    "solution": ["solution", "fix", "remediation"],
    "first_seen": ["first_seen", "first seen", "first observed", "first_found"],
    "last_seen": ["last_seen", "last seen", "last observed", "last_found"],
    "scanner": ["scanner", "source", "tool"],
}


CANONICAL_FIELDS: List[str] = [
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
]


def _build_lookup(headers: List[str]) -> Dict[str, str]:
    # normalized -> original
    return {normalize_header(h): h for h in headers}


def _get_any(row: Dict[str, Any], header_lookup: Dict[str, str], candidates: List[str]) -> str:
    for c in candidates:
        key = normalize_header(c)
        if key in header_lookup:
            orig = header_lookup[key]
            val = row.get(orig)
            if val is None:
                continue
            s = str(val).strip()
            if s != "":
                return s
    return ""


def normalize_findings(
    scan_csv_path: str,
    column_map: Optional[Dict[str, List[str]]] = None,
) -> List[Dict[str, Any]]:
    rows = read_csv_dicts(scan_csv_path)
    if not rows:
        return []

    cmap = column_map or DEFAULT_COLUMN_MAP
    header_lookup = _build_lookup(list(rows[0].keys()))

    normalized: List[Dict[str, Any]] = []
    for r in rows:
        host = _get_any(r, header_lookup, cmap["host"])
        plugin_name = _get_any(r, header_lookup, cmap["plugin_name"])
        severity = normalize_severity(_get_any(r, header_lookup, cmap["severity"]))

        if not host or not plugin_name:
            # Skip invalid rows; upstream report will highlight missing required fields.
            continue

        cve = _get_any(r, header_lookup, cmap["cve"]).replace(";", ",")
        cvss = parse_optional_float(_get_any(r, header_lookup, cmap["cvss"]))
        port = _get_any(r, header_lookup, cmap["port"])
        service = _get_any(r, header_lookup, cmap["service"])
        description = _get_any(r, header_lookup, cmap["description"])
        solution = _get_any(r, header_lookup, cmap["solution"])
        first_seen = parse_optional_datetime(_get_any(r, header_lookup, cmap["first_seen"]))
        last_seen = parse_optional_datetime(_get_any(r, header_lookup, cmap["last_seen"]))
        scanner = _get_any(r, header_lookup, cmap["scanner"]) or "unknown"

        normalized.append(
            {
                "host": host,
                "plugin_name": plugin_name,
                "severity": severity,
                "cve": cve,
                "cvss": "" if cvss is None else cvss,
                "port": port,
                "service": service,
                "description": description,
                "solution": solution,
                "first_seen": "" if first_seen is None else first_seen.isoformat(),
                "last_seen": "" if last_seen is None else last_seen.isoformat(),
                "scanner": scanner,
                "raw": json.dumps(r, ensure_ascii=False),
            }
        )

    return normalized
