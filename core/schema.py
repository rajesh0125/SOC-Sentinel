"""Normalized event schema shared by every parser and detection rule.

Every log format (Linux, Windows, web, firewall) is converted into this one
shape, so the detection engine never cares where a line came from.
"""
from datetime import datetime

EVENT_FIELDS = [
    "timestamp", "host", "source", "event_type", "username",
    "source_ip", "dest_port", "status", "url", "raw",
]

VALID_EVENT_TYPES = {
    "login_failed", "login_success", "privilege_assigned",
    "user_created", "log_cleared", "connection_attempt", "http_request",
}


def to_dt(ts):
    """ISO string (or datetime) -> naive UTC datetime."""
    return ts if isinstance(ts, datetime) else datetime.fromisoformat(ts)


def make_event(**kwargs):
    """Build a validated, normalized event dict. Missing fields become None."""
    unknown = set(kwargs) - set(EVENT_FIELDS)
    if unknown:
        raise ValueError(f"Unknown event fields: {sorted(unknown)}")
    event = {field: None for field in EVENT_FIELDS}
    event.update(kwargs)
    if event["event_type"] not in VALID_EVENT_TYPES:
        raise ValueError(f"Unknown event_type: {event['event_type']}")
    if event["timestamp"] is None:
        raise ValueError("timestamp is required")
    event["timestamp"] = to_dt(event["timestamp"]).isoformat(timespec="seconds")
    event["status"] = event["status"] or "info"
    event["source"] = event["source"] or "unknown"
    return event
