"""Parser for Windows Security events exported to CSV.

Expected columns: TimeCreated, EventID, Computer, TargetUserName,
SubjectUserName, IpAddress, LogonType  (see README for the PowerShell export).
"""
import csv
from datetime import datetime

from ..schema import make_event
from .common import ParseStats, to_naive_utc

LOGON_TYPES = {"2", "3", "7", "10", "11"}   # interactive, network, unlock, RDP, cached
SYSTEM_USERS = {"", "-", "SYSTEM", "LOCAL SERVICE", "NETWORK SERVICE", "ANONYMOUS LOGON"}


def _clean_user(name):
    name = (name or "").strip()
    if name.upper() in SYSTEM_USERS or name.endswith("$") or name.startswith(("UMFD-", "DWM-")):
        return None
    return name


def _clean_ip(ip):
    ip = (ip or "").strip()
    return None if ip in {"", "-", "::1", "127.0.0.1"} else ip


def parse_row(row):
    """Return an event, or None for rows we deliberately ignore. Raises on bad data."""
    event_id = int(row["EventID"])
    ts = to_naive_utc(datetime.fromisoformat(row["TimeCreated"].strip().replace("Z", "+00:00")))
    host = row["Computer"].strip()
    raw = ",".join(str(v) for v in row.values())
    base = dict(timestamp=ts, host=host, source="windows_security", raw=raw)
    target, subject = _clean_user(row.get("TargetUserName")), _clean_user(row.get("SubjectUserName"))

    if event_id in (4624, 4625):
        if (row.get("LogonType") or "").strip() not in LOGON_TYPES or not target:
            return None
        ok = event_id == 4624
        return make_event(**base, event_type="login_success" if ok else "login_failed",
                          username=target, source_ip=_clean_ip(row.get("IpAddress")),
                          status="success" if ok else "failure")
    if event_id == 4672 and subject:
        return make_event(**base, event_type="privilege_assigned", username=subject, status="success")
    if event_id == 4720 and target:
        return make_event(**base, event_type="user_created", username=target, status="success")
    if event_id == 1102:
        return make_event(**base, event_type="log_cleared", username=subject, status="success")
    return None


def parse_file(path, **_):
    events, stats = [], ParseStats()
    with open(path, newline="", encoding="utf-8-sig", errors="replace") as fh:
        for row in csv.DictReader(fh):
            stats.total += 1
            try:
                event = parse_row(row)
            except (KeyError, ValueError, AttributeError):
                stats.malformed += 1
                continue
            if event:
                events.append(event)
                stats.parsed += 1
            else:
                stats.skipped += 1
    return events, stats
