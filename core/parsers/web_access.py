"""Parser for Apache/Nginx access logs (combined format)."""
import re
from datetime import datetime

from ..schema import make_event
from .common import parse_lines, to_naive_utc

# 1.2.3.4 - - [27/Nov/2026:01:30:00 +0000] "GET /admin HTTP/1.1" 404 512 "-" "Mozilla/5.0"
COMBINED_RE = re.compile(
    r'^(?P<ip>\S+) \S+ \S+ \[(?P<ts>[^\]]+)\] "(?P<method>[A-Z]+) (?P<url>\S+)(?: [^"]*)?" '
    r"(?P<status>\d{3}) (?P<size>\S+)"
)


def parse_line(line, host="web01"):
    m = COMBINED_RE.match(line.strip())
    if not m:
        return None, "malformed"
    try:
        ts = to_naive_utc(datetime.strptime(m["ts"], "%d/%b/%Y:%H:%M:%S %z"))
    except ValueError:
        return None, "malformed"
    code = int(m["status"])
    return make_event(timestamp=ts, host=host, source="web_access", event_type="http_request",
                      source_ip=m["ip"], url=m["url"], status="failure" if code >= 400 else "success",
                      raw=line.strip()), None


def parse_file(path, host="web01", **_):
    return parse_lines(path, parse_line, host=host)
