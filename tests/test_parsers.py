import csv
import tempfile
from pathlib import Path

from core.parser import parse_file
from core.parsers import firewall, linux_auth, web_access, windows_events


def test_linux_failed_and_accepted():
    ev, _ = linux_auth.parse_line(
        "Nov 27 01:30:00 server01 sshd[4821]: Failed password for admin from 203.0.113.200 port 40100 ssh2", 2026)
    assert (ev["event_type"], ev["username"], ev["source_ip"], ev["host"]) == \
           ("login_failed", "admin", "203.0.113.200", "server01")
    assert ev["timestamp"] == "2026-11-27T01:30:00"
    ev, _ = linux_auth.parse_line(
        "Nov 27 01:32:54 server01 sshd[4821]: Accepted publickey for amit from 10.0.0.11 port 40311 ssh2", 2026)
    assert ev["event_type"] == "login_success" and ev["username"] == "amit"


def test_linux_invalid_user_and_single_digit_day():
    ev, _ = linux_auth.parse_line(
        "Nov  7 09:01:02 srv sshd[1]: Failed password for invalid user bob from 1.2.3.4 port 22 ssh2", 2026)
    assert ev["username"] == "bob" and ev["timestamp"] == "2026-11-07T09:01:02"


def test_linux_sudo_useradd_audit():
    ev, _ = linux_auth.parse_line(
        "Nov 27 01:34:54 s1 sudo:    admin : TTY=pts/0 ; PWD=/home/admin ; USER=root ; COMMAND=/bin/bash", 2026)
    assert ev["event_type"] == "privilege_assigned" and ev["username"] == "admin"
    ev, _ = linux_auth.parse_line(
        "Nov 27 01:37:54 s1 useradd[9]: new user: name=svc_backup, UID=1005, GID=1005", 2026)
    assert ev["event_type"] == "user_created" and ev["username"] == "svc_backup"
    ev, _ = linux_auth.parse_line("Nov 27 01:41:54 s1 audit: The audit log was cleared by admin", 2026)
    assert ev["event_type"] == "log_cleared" and ev["username"] == "admin"


def test_linux_malformed_vs_skipped():
    assert linux_auth.parse_line("### corrupted ###", 2026) == (None, "malformed")
    assert linux_auth.parse_line("Nov 27 12:00:01 s1 CRON[3]: (root) CMD (x)", 2026) == (None, "skipped")


def test_linux_file_counts_bad_lines():
    with tempfile.TemporaryDirectory() as d:
        p = Path(d) / "auth.log"
        p.write_text("Nov 27 01:30:00 s1 sshd[1]: Failed password for a from 1.1.1.1 port 1 ssh2\n"
                     "garbage\n\nNov 27 12:00:01 s1 CRON[3]: job\n")
        events, stats = parse_file(p, "linux_auth", year=2026)
        assert len(events) == 1 and stats.total == 3 and stats.malformed == 1 and stats.skipped == 1


def test_windows_events():
    base = {"TimeCreated": "2026-11-27T22:40:00Z", "Computer": "WIN-SRV01", "TargetUserName": "Administrator",
            "SubjectUserName": "", "IpAddress": "198.51.100.150", "LogonType": "10"}
    ev = windows_events.parse_row({**base, "EventID": "4625"})
    assert ev["event_type"] == "login_failed" and ev["source_ip"] == "198.51.100.150"
    assert windows_events.parse_row({**base, "EventID": "4624", "LogonType": "5"}) is None   # service logon
    assert windows_events.parse_row({**base, "EventID": "4624", "TargetUserName": "WIN-SRV01$"}) is None
    ev = windows_events.parse_row({**base, "EventID": "4720", "TargetUserName": "helpdesk2"})
    assert ev["event_type"] == "user_created" and ev["username"] == "helpdesk2"
    ev = windows_events.parse_row({**base, "EventID": "1102", "TargetUserName": "", "SubjectUserName": "Administrator"})
    assert ev["event_type"] == "log_cleared"


def test_windows_file_handles_bad_rows():
    with tempfile.TemporaryDirectory() as d:
        p = Path(d) / "w.csv"
        with open(p, "w", newline="") as fh:
            w = csv.writer(fh)
            w.writerow(["TimeCreated", "EventID", "Computer", "TargetUserName", "SubjectUserName", "IpAddress", "LogonType"])
            w.writerow(["2026-11-27T10:00:00", "4625", "WS-01", "neha", "", "10.0.0.5", "2"])
            w.writerow(["not-a-date", "4625", "WS-01", "neha", "", "10.0.0.5", "2"])
        events, stats = parse_file(p, "windows_security")
        assert len(events) == 1 and stats.malformed == 1


def test_web_access():
    line = '198.51.100.77 - - [27/Nov/2026:06:10:00 +0000] "GET /.env HTTP/1.1" 404 512 "-" "curl/8"'
    ev, _ = web_access.parse_line(line, host="web01")
    assert ev["url"] == "/.env" and ev["status"] == "failure" and ev["timestamp"] == "2026-11-27T06:10:00"
    ev, _ = web_access.parse_line(line.replace("404", "200"), host="web01")
    assert ev["status"] == "success"
    assert web_access.parse_line("not a log line")[1] == "malformed"


def test_firewall():
    line = ("Nov 27 04:20:00 edge-fw01 kernel: IN=eth0 OUT= SRC=203.0.113.99 DST=10.0.0.5 "
            "PROTO=TCP SPT=51234 DPT=22 ACTION=DROP")
    ev, _ = firewall.parse_line(line, 2026)
    assert ev["dest_port"] == 22 and ev["status"] == "failure" and ev["source_ip"] == "203.0.113.99"
