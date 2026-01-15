from __future__ import annotations

import csv
import hashlib
import os
from dataclasses import dataclass
from datetime import date, datetime
from typing import Any, Dict, Iterable, List, Optional

from dateutil import parser as date_parser


SEVERITY_ORDER: Dict[str, int] = {
    "CRITICAL": 4,
    "HIGH": 3,
    "MEDIUM": 2,
    "LOW": 1,
    "INFO": 0,
}

SEVERITY_WEIGHT: Dict[str, int] = {
    "CRITICAL": 40,
    "HIGH": 30,
    "MEDIUM": 20,
    "LOW": 10,
    "INFO": 0,
}


def ensure_dir(path: str) -> None:
    os.makedirs(path, exist_ok=True)


def normalize_header(name: str) -> str:
    return (name or "").strip().lower().replace(" ", "_")


def normalize_severity(value: str) -> str:
    v = (value or "").strip().upper()
    if v in SEVERITY_ORDER:
        return v
    aliases = {
        "CRIT": "CRITICAL",
        "INFORMATIONAL": "INFO",
        "INFORMATION": "INFO",
    }
    return aliases.get(v, "INFO")


def parse_optional_float(value: Any) -> Optional[float]:
    if value is None:
        return None
    s = str(value).strip()
    if s == "":
        return None
    try:
        return float(s)
    except ValueError:
        return None


def parse_optional_int(value: Any) -> Optional[int]:
    if value is None:
        return None
    s = str(value).strip()
    if s == "":
        return None
    try:
        return int(float(s))
    except ValueError:
        return None


def parse_optional_datetime(value: Any) -> Optional[datetime]:
    if value is None:
        return None
    s = str(value).strip()
    if s == "":
        return None
    try:
        return date_parser.parse(s)
    except Exception:
        return None


def iso_date(d: Optional[date]) -> str:
    if d is None:
        return ""
    return d.isoformat()


def sha256_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def read_csv_dicts(path: str) -> List[Dict[str, str]]:
    with open(path, "r", encoding="utf-8-sig", newline="") as f:
        reader = csv.DictReader(f)
        return [dict(row) for row in reader]


def write_csv_dicts(path: str, rows: Iterable[Dict[str, Any]], fieldnames: List[str]) -> None:
    with open(path, "w", encoding="utf-8", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()
        for row in rows:
            out = {k: row.get(k, "") for k in fieldnames}
            writer.writerow(out)


@dataclass(frozen=True)
class RunContext:
    scan_path: str
    assets_path: Optional[str]
    policy_path: Optional[str]
    out_dir: str
    env_override: Optional[str] = None


def today_utc_date() -> date:
    return datetime.utcnow().date()
