"""Shared parsing helpers."""
from dataclasses import asdict, dataclass
from datetime import datetime, timezone


@dataclass
class ParseStats:
    total: int = 0       # non-empty lines / rows read
    parsed: int = 0      # turned into normalized events
    skipped: int = 0     # valid but not security-relevant (cron, service logons...)
    malformed: int = 0   # could not be understood at all

    def as_dict(self):
        return asdict(self)


def parse_lines(path, line_parser, **kwargs):
    """Run line_parser(line, **kwargs) -> (event | None, reason) over a text file."""
    events, stats = [], ParseStats()
    with open(path, encoding="utf-8", errors="replace") as fh:
        for line in fh:
            if not line.strip():
                continue
            stats.total += 1
            event, reason = line_parser(line, **kwargs)
            if event:
                events.append(event)
                stats.parsed += 1
            elif reason == "malformed":
                stats.malformed += 1
            else:
                stats.skipped += 1
    return events, stats


def syslog_datetime(mon, day, clock, year):
    """Syslog timestamps carry no year, so the caller supplies it."""
    return datetime.strptime(f"{year} {mon} {int(day)} {clock}", "%Y %b %d %H:%M:%S")


def to_naive_utc(dt):
    return dt.astimezone(timezone.utc).replace(tzinfo=None) if dt.tzinfo else dt
