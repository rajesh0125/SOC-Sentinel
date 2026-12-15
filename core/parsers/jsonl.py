"""Parser for already-normalized JSONL events (one JSON object per line)."""
import json

from ..schema import make_event
from .common import ParseStats


def parse_file(path, **_):
    events, stats = [], ParseStats()
    with open(path, encoding="utf-8") as fh:
        for line in fh:
            if not line.strip():
                continue
            stats.total += 1
            try:
                data = json.loads(line)
                data.setdefault("raw", line.strip())
                events.append(make_event(**data))
                stats.parsed += 1
            except (ValueError, TypeError):
                stats.malformed += 1
    return events, stats
