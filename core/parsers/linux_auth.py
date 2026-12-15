"""Parser for Linux /var/log/auth.log (syslog format)."""
import re
from datetime import datetime

from ..schema import make_event
from .common import parse_lines, syslog_datetime

# Nov 27 01:30:00 server01 sshd[4821]: Failed password for admin from 1.2.3.4 port 40100 ssh2
SYSLOG_RE = re.compile(
    r"^(?P<mon>[A-Z][a-z]{2})\s+(?P<day>\d{1,2})\s+(?P<time>\d{2}:\d{2}:\d{2})\s+"
    r"(?P<host>\S+)\s+(?P<proc>[\w\-/.]+)(?:\[(?P<pid>\d+)\])?:\s+(?P<msg>.*)$"
)
FAILED_RE = re.compile(
    r"Failed (?:password|publickey) for (?:invalid user )?(?P<user>\S+) "
    r"from (?P<ip>[0-9a-fA-F:.]+) port (?P<port>\d+)"
)
ACCEPTED_RE = re.compile(
    r"Accepted (?:password|publickey|keyboard-interactive/pam) for (?P<user>\S+) "
    r"from (?P<ip>[0-9a-fA-F:.]+) port (?P<port>\d+)"
)
SUDO_RE = re.compile(
    r"^\s*(?P<user>\S+)\s*:\s*TTY=\S+\s*;\s*(?:PWD=.+?\s*;\s*)?USER=root\s*;\s*COMMAND="
)
USERADD_RE = re.compile(r"new user: name=(?P<user>[^,\s]+)")
CLEARED_RE = re.compile(r"audit log was cleared by (?P<user>\S+)", re.I)


def parse_line(line, year=None):
    """Return (event, reason). reason is 'malformed' or 'skipped' when event is None."""
    line = line.rstrip("\n")
    m = SYSLOG_RE.match(line)
    if not m:
        return None, "malformed"
    year = year or datetime.now().year
    ts = syslog_datetime(m["mon"], m["day"], m["time"], year)
    proc, msg = m["proc"], m["msg"]
    base = dict(timestamp=ts, host=m["host"], source="linux_auth", raw=line.strip())

    if proc == "sshd":
        f = FAILED_RE.search(msg)
        if f:
            return make_event(**base, event_type="login_failed", username=f["user"],
                              source_ip=f["ip"], dest_port=22, status="failure"), None
        a = ACCEPTED_RE.search(msg)
        if a:
            return make_event(**base, event_type="login_success", username=a["user"],
                              source_ip=a["ip"], dest_port=22, status="success"), None
    elif proc == "sudo":
        s = SUDO_RE.match(msg)
        if s:
            return make_event(**base, event_type="privilege_assigned",
                              username=s["user"], status="success"), None
    elif proc == "useradd":
        u = USERADD_RE.search(msg)
        if u:
            return make_event(**base, event_type="user_created",
                              username=u["user"], status="success"), None
    elif proc == "audit":
        c = CLEARED_RE.search(msg)
        if c:
            return make_event(**base, event_type="log_cleared",
                              username=c["user"], status="success"), None
    return None, "skipped"


def parse_file(path, year=None, **_):
    return parse_lines(path, parse_line, year=year)
