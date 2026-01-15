from __future__ import annotations

from typing import Any, Dict, List, Tuple

from .utils import SEVERITY_ORDER, normalize_severity, parse_optional_datetime


def _dedupe_key(row: Dict[str, Any]) -> Tuple[str, str, str, str]:
    host = str(row.get("host", "")).strip()
    plugin = str(row.get("plugin_name", "")).strip()
    port = str(row.get("port", "")).strip()
    cve = str(row.get("cve", "")).strip()
    return (host, plugin, port, cve)


def _row_rank(row: Dict[str, Any]) -> Tuple[int, int]:
    sev = normalize_severity(str(row.get("severity", "INFO")))
    sev_rank = SEVERITY_ORDER.get(sev, 0)

    # Prefer the newest last_seen when available.
    last_seen = parse_optional_datetime(row.get("last_seen"))
    ts = int(last_seen.timestamp()) if last_seen else 0
    return (sev_rank, ts)


def dedupe_findings(rows: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    best: Dict[Tuple[str, str, str, str], Dict[str, Any]] = {}

    for r in rows:
        k = _dedupe_key(r)
        if k not in best:
            best[k] = r
            continue
        if _row_rank(r) > _row_rank(best[k]):
            best[k] = r

    # Stable-ish output
    return sorted(best.values(), key=lambda x: (_dedupe_key(x)))
