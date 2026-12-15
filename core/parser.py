"""Dispatcher: pick the right parser for a log source type."""
from .parsers import firewall, jsonl, linux_auth, web_access, windows_events

PARSERS = {
    "linux_auth": linux_auth.parse_file,
    "windows_security": windows_events.parse_file,
    "web_access": web_access.parse_file,
    "firewall": firewall.parse_file,
    "jsonl": jsonl.parse_file,
}


def parse_file(path, source_type, **kwargs):
    """Return (events, ParseStats). kwargs: year (syslog formats), host (web logs)."""
    if source_type not in PARSERS:
        raise ValueError(f"Unknown source type {source_type!r}; choose from {sorted(PARSERS)}")
    return PARSERS[source_type](path, **kwargs)
