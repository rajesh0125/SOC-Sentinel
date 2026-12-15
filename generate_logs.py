import argparse
import csv
import json
import random
from datetime import datetime, timedelta
from pathlib import Path

BASE = datetime(2026, 11, 27)
PLATFORM = {"server01": "linux", "server02": "linux", "WIN-SRV01": "windows",
            "WS-01": "windows", "edge-fw01": "firewall", "web01": "web"}
LINUX_USERS = ["rajesh", "amit", "vikram", "sunita", "arjun", "kavita", "rohan", "meera"]
WIN_USERS = ["neha", "priya"]
USER_IP = {u: f"10.0.0.{10 + i}" for i, u in enumerate(LINUX_USERS + WIN_USERS)}
NORMAL_PATHS = ["/", "/index.html", "/products", "/login", "/about", "/contact"]
PROBE_PATHS = ["/admin", "/.env", "/wp-login.php", "/phpmyadmin",
               "/config.php", "/.git/config", "/backup.zip", "/server-status"]


class Gen:
    def __init__(self, seed):
        self.rng = random.Random(seed)
        self.recs, self.truth = [], []

    def rec(self, ts, host, etype, user=None, ip=None, port=None, url=None, code=None,
            action=None, ltype=None, actor=None):
        self.recs.append(dict(ts=ts, host=host, etype=etype, user=user, ip=ip, port=port,
                              url=url, code=code, action=action, ltype=ltype, actor=actor))

    def label(self, scenario, malicious, ip, user, start, end):
        self.truth.append({"scenario": scenario, "malicious": malicious, "source_ip": ip,
                           "username": user, "start": start.isoformat(timespec="seconds"),
                           "end": end.isoformat(timespec="seconds")})

    # ---- normal background ----
    def normal(self):
        r = self.rng
        for user in LINUX_USERS + WIN_USERS:
            ip = USER_IP[user]
            host = "WS-01" if user in WIN_USERS else r.choice(["server01", "server02"])
            for _ in range(r.randint(2, 4)):
                ts = BASE + timedelta(hours=r.randint(9, 18), minutes=r.randint(0, 59), seconds=r.randint(0, 59))
                if r.random() < 0.15:          # occasional typo
                    self.rec(ts, host, "login_failed", user, ip)
                    ts += timedelta(seconds=r.randint(20, 90))
                self.rec(ts, host, "login_success", user, ip)
            for _ in range(r.randint(20, 40)):
                ts = BASE + timedelta(hours=r.randint(9, 18), minutes=r.randint(0, 59), seconds=r.randint(0, 59))
                self.rec(ts, "web01", "http_request", ip=ip, url=r.choice(NORMAL_PATHS), code=200)
            for _ in range(r.randint(5, 10)):
                ts = BASE + timedelta(hours=r.randint(9, 18), minutes=r.randint(0, 59), seconds=r.randint(0, 59))
                self.rec(ts, "edge-fw01", "connection_attempt", ip=ip, port=r.choice([22, 80, 443]), action="ACCEPT")

    # ---- scenarios ----
    def failures_then_success(self, start, ip, user, host, failures, success=True, gap=(5, 20), ltype=None):
        ts = start
        for _ in range(failures):
            self.rec(ts, host, "login_failed", user, ip, ltype=ltype)
            ts += timedelta(seconds=self.rng.randint(*gap))
        if success:
            self.rec(ts, host, "login_success", user, ip, ltype=ltype)
        return ts

    def brute_force(self, start, ip, user, host, failures=12, success=True, scenario="brute_force",
                    malicious=True, ltype=None):
        end = self.failures_then_success(start, ip, user, host, failures, success, ltype=ltype)
        self.label(scenario, malicious, ip, user, start, end)

    def takeover(self, start, ip, user, host, new_user, failures=15, ltype=None):
        ts = self.failures_then_success(start, ip, user, host, failures, ltype=ltype)
        ts += timedelta(minutes=2)
        self.rec(ts, host, "privilege_assigned", user, ip)
        ts += timedelta(minutes=3)
        self.rec(ts, host, "user_created", new_user, ip, actor=user)
        ts += timedelta(minutes=4)
        self.rec(ts, host, "log_cleared", user, ip)
        self.label("account_takeover", True, ip, user, start, ts)

    def spraying(self, start, ip, host, rounds=2):
        ts = start
        for _ in range(rounds):
            for user in LINUX_USERS + ["admin", "root", "guest", "test"]:
                self.rec(ts, host, "login_failed", user, ip)
                ts += timedelta(seconds=self.rng.randint(3, 8))
        self.label("password_spraying", True, ip, None, start, ts)

    def port_scan(self, start, ip, host, n_ports=100):
        ts = start
        for port in self.rng.sample(range(1, 1025), n_ports):
            self.rec(ts, host, "connection_attempt", ip=ip, port=port, action="DROP")
            ts += timedelta(milliseconds=self.rng.randint(50, 300))
        self.label("port_scan", True, ip, None, start, ts)

    def web_probing(self, start, ip):
        ts = start
        for _ in range(2):
            for path in PROBE_PATHS:
                self.rec(ts, "web01", "http_request", ip=ip, url=path, code=404)
                ts += timedelta(seconds=self.rng.randint(1, 4))
        self.label("web_probing", True, ip, None, start, ts)

    def scenarios(self):
        h = lambda hh, mm=0: BASE + timedelta(hours=hh, minutes=mm)
        self.takeover(h(1, 30), "203.0.113.200", "admin", "server01", "svc_backup")
        self.spraying(h(2, 5), "198.51.100.23", "server01")
        self.brute_force(h(3, 12), "203.0.113.45", "admin", "server01")
        self.port_scan(h(4, 20), "203.0.113.99", "edge-fw01")
        self.brute_force(h(5, 40), "203.0.113.46", "root", "server02", failures=20, success=False)
        self.web_probing(h(6, 10), "198.51.100.77")
        self.brute_force(h(10, 15), USER_IP["neha"], "neha", "WS-01", failures=6,
                         scenario="forgot_password", malicious=False, ltype="2")
        self.takeover(h(22, 40), "198.51.100.150", "Administrator", "WIN-SRV01", "helpdesk2",
                      failures=14, ltype="10")


# ---- renderers: abstract record -> native log line ----
def linux_line(r, rng):
    s, h, pid = r["ts"].strftime("%b %d %H:%M:%S"), r["host"], rng.randint(1000, 9999)
    port = rng.randint(30000, 60000)
    t = r["etype"]
    if t == "login_failed":
        return f"{s} {h} sshd[{pid}]: Failed password for {r['user']} from {r['ip']} port {port} ssh2"
    if t == "login_success":
        return f"{s} {h} sshd[{pid}]: Accepted password for {r['user']} from {r['ip']} port {port} ssh2"
    if t == "privilege_assigned":
        return f"{s} {h} sudo: {r['user']} : TTY=pts/0 ; PWD=/home/{r['user']} ; USER=root ; COMMAND=/bin/bash"
    if t == "user_created":
        return (f"{s} {h} useradd[{pid}]: new user: name={r['user']}, UID=1005, GID=1005, "
                f"home=/home/{r['user']}, shell=/bin/bash")
    return f"{s} {h} audit: The audit log was cleared by {r['user']}"


WIN_IDS = {"login_failed": 4625, "login_success": 4624, "privilege_assigned": 4672,
           "user_created": 4720, "log_cleared": 1102}


def windows_row(r):
    t = r["etype"]
    ltype = r["ltype"] or ("2" if r["ip"] and r["ip"].startswith("10.") else "10")
    target = r["user"] if t in ("login_failed", "login_success", "user_created") else ""
    subject = r["actor"] if t == "user_created" else (r["user"] if t in ("privilege_assigned", "log_cleared") else "")
    return [r["ts"].isoformat(timespec="seconds"), WIN_IDS[t], r["host"], target, subject,
            r["ip"] or "-", ltype if t in ("login_failed", "login_success") else ""]


def web_line(r):
    return (f'{r["ip"]} - - [{r["ts"].strftime("%d/%b/%Y:%H:%M:%S")} +0000] "GET {r["url"]} HTTP/1.1" '
            f'{r["code"]} 512 "-" "Mozilla/5.0"')


def firewall_line(r, rng):
    return (f'{r["ts"].strftime("%b %d %H:%M:%S")} {r["host"]} kernel: IN=eth0 OUT= SRC={r["ip"]} '
            f'DST=10.0.0.5 PROTO=TCP SPT={rng.randint(30000, 60000)} DPT={r["port"]} ACTION={r["action"]}')


def generate(out_dir="logs", seed=42):
    """Write the four native log files and ground_truth.json; return the answer key."""
    g = Gen(seed)
    g.normal()
    g.scenarios()
    recs = sorted(g.recs, key=lambda r: r["ts"])
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    rng = random.Random(seed + 1)
    lin = [linux_line(r, rng) for r in recs if PLATFORM[r["host"]] == "linux"]
    lin[10:10] = ["Nov 27 12:00:01 server01 CRON[311]: (root) CMD (run-parts /etc/cron.hourly)",
                  "### corrupted entry ###"]                   # noise: one skipped, one malformed line
    (out / "auth.log").write_text("\n".join(lin) + "\n", encoding="utf-8")
    with open(out / "win_security.csv", "w", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh)
        w.writerow(["TimeCreated", "EventID", "Computer", "TargetUserName", "SubjectUserName",
                    "IpAddress", "LogonType"])
        w.writerows(windows_row(r) for r in recs if PLATFORM[r["host"]] == "windows")
    (out / "access.log").write_text("\n".join(web_line(r) for r in recs if PLATFORM[r["host"]] == "web") + "\n")
    (out / "firewall.log").write_text(
        "\n".join(firewall_line(r, rng) for r in recs if PLATFORM[r["host"]] == "firewall") + "\n")
    (out / "ground_truth.json").write_text(json.dumps(g.truth, indent=2))
    return g.truth


def demo_sources(log_dir="logs", year=2026):
    d = Path(log_dir)
    return [{"path": str(d / "auth.log"), "type": "linux_auth", "year": year},
            {"path": str(d / "win_security.csv"), "type": "windows_security"},
            {"path": str(d / "access.log"), "type": "web_access", "host": "web01"},
            {"path": str(d / "firewall.log"), "type": "firewall", "year": year}]


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description="Generate synthetic native-format logs")
    ap.add_argument("--out", default="logs")
    ap.add_argument("--seed", type=int, default=42)
    args = ap.parse_args()
    truth = generate(args.out, args.seed)
    print(f"Wrote auth.log, win_security.csv, access.log, firewall.log and ground_truth.json "
          f"({len(truth)} labelled scenarios) to {args.out}/")
