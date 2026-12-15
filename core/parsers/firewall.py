"""Parser for iptables-style firewall logs."""
import re
from datetime import datetime

from ..schema import make_event
from .common import parse_lines, syslog_datetime

# Nov 27 04:20:00 edge-fw01 kernel: IN=eth0 SRC=1.2.3.4 DST=10.0.0.5 PROTO=TCP SPT=51234 DPT=22 ACTION=DROP
FW_RE = re.compile(
    r"^(?P<mon>[A-Z][a-z]{2})\s+(?P<day>\d{1,2})\s+(?P<time>\d{2}:\d{2}:\d{2})\s+(?P<host>\S+)\s+\S+:\s+"
    r".*?SRC=(?P<src>\S+)\s+DST=(?P<dst>\S+).*?PROTO=(?P<proto>\S+).*?DPT=(?P<dpt>\d+)(?:.*?ACTION=(?P<action>\w+))?"
)


def parse_line(line, year=None):
    m = FW_RE.match(line.strip())
    if not m:
        return None, "malformed"
    ts = syslog_datetime(m["mon"], m["day"], m["time"], year or datetime.now().year)
    blocked = (m["action"] or "").upper() in {"DROP", "DENY", "REJECT"}
    return make_event(timestamp=ts, host=m["host"], source="firewall", event_type="connection_attempt",
                      source_ip=m["src"], dest_port=int(m["dpt"]),
                      status="failure" if blocked else "success", raw=line.strip()), None


def parse_file(path, year=None, **_):
    return parse_lines(path, parse_line, year=year)
