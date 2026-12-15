"""Threat detection engine: nine configurable rules.

Every rule takes the full list of normalized events and returns alerts.
An alert is a *hypothesis* that keeps its evidence so an analyst can verify it.
"""
import hashlib
from collections import defaultdict
from datetime import timedelta

from .baseline import build_baseline, zscore
from .schema import to_dt


# ---------- helpers ----------
def find_bursts(items, window, predicate):
    """Find bursts of events: windows (<= `window` long) where predicate(window_items) is true.

    Overlapping windows merge into ONE burst, so a long attack raises one alert, not
    hundreds. Returns [(burst_items, index_of_first_trigger)].
    """
    items = sorted(items, key=lambda e: e["timestamp"])
    times = [to_dt(e["timestamp"]) for e in items]
    spans, left = [], 0
    for right in range(len(items)):
        while times[right] - times[left] > window:
            left += 1
        if predicate(items[left:right + 1]):
            if spans and left <= spans[-1][1]:
                spans[-1][1] = right
            else:
                spans.append([left, right, right])
    return [(items[a:b + 1], trig - a) for a, b, trig in spans]


def _evidence(events, limit=40):
    rows = [{"timestamp": e["timestamp"], "host": e["host"],
             "raw": e["raw"] or f'{e["event_type"]} user={e["username"]} ip={e["source_ip"]}'}
            for e in events]
    return rows if len(rows) <= limit else rows[:10] + rows[-(limit - 10):]


def _alert(rule, cfg, meta, events, description, detected=None,
           host=None, username=None, source_ip=None, count=None):
    events = sorted(events, key=lambda e: e["timestamp"])
    m = meta[rule]
    start, end = events[0]["timestamp"], events[-1]["timestamp"]
    host = host or events[0]["host"]
    key = f"{rule}|{host}|{username}|{source_ip}|{start}"
    return {
        "alert_id": "ALR-" + hashlib.sha1(key.encode()).hexdigest()[:6].upper(),
        "rule": rule, "title": m["title"], "severity": cfg["rules"][rule]["severity"],
        "host": host, "username": username, "source_ip": source_ip,
        "start": start, "end": end, "detected_at": detected or end,
        "count": count or len(events), "description": description,
        "mitre_technique": m["technique"], "tactic": m["tactic"],
        "evidence": _evidence(events),
    }


def _outside_hours(ts, cfg):
    wh = cfg["general"]["working_hours"]
    hour = to_dt(ts).hour + to_dt(ts).minute / 60
    return not (wh["start"] <= hour < wh["end"])


def _group(events, event_type, key_fn, extra=lambda e: True):
    groups = defaultdict(list)
    for e in events:
        if e["event_type"] == event_type and extra(e):
            groups[key_fn(e)].append(e)
    return groups


# ---------- rules ----------
def rule_brute_force(events, cfg, meta, ctx):
    r = cfg["rules"]["brute_force"]
    out = []
    groups = _group(events, "login_failed", lambda e: (e["source_ip"], e["username"], e["host"]),
                    lambda e: e["source_ip"] and e["username"])
    for (ip, user, host), items in groups.items():
        for burst, trig in find_bursts(items, timedelta(minutes=r["window_minutes"]),
                                       lambda w: len(w) >= r["threshold"]):
            out.append(_alert("brute_force", cfg, meta, burst,
                              f"{len(burst)} failed logins for '{user}' from {ip} on {host}",
                              burst[trig]["timestamp"], host, user, ip))
    return out


def rule_password_spraying(events, cfg, meta, ctx):
    r = cfg["rules"]["password_spraying"]
    out = []
    groups = _group(events, "login_failed", lambda e: (e["source_ip"], e["host"]),
                    lambda e: e["source_ip"] and e["username"])
    for (ip, host), items in groups.items():
        for burst, trig in find_bursts(items, timedelta(minutes=r["window_minutes"]),
                                       lambda w: len({e["username"] for e in w}) >= r["min_users"]):
            users = {e["username"] for e in burst}
            out.append(_alert("password_spraying", cfg, meta, burst,
                              f"{ip} tried {len(users)} different accounts ({len(burst)} attempts) on {host}",
                              burst[trig]["timestamp"], host, None, ip))
    return out


def rule_success_after_failures(events, cfg, meta, ctx):
    r = cfg["rules"]["success_after_failures"]
    window = timedelta(minutes=r["window_minutes"])
    fails, out = defaultdict(list), []
    for e in sorted(events, key=lambda e: e["timestamp"]):
        if not (e["source_ip"] and e["username"]):
            continue
        key = (e["source_ip"], e["username"], e["host"])
        t = to_dt(e["timestamp"])
        if e["event_type"] == "login_failed":
            fails[key].append(e)
        elif e["event_type"] == "login_success":
            recent = [f for f in fails[key] if t - window <= to_dt(f["timestamp"]) <= t]
            if len(recent) >= r["min_failures"]:
                out.append(_alert("success_after_failures", cfg, meta, recent + [e],
                                  f"Login for '{e['username']}' from {e['source_ip']} succeeded after "
                                  f"{len(recent)} failures",
                                  e["timestamp"], e["host"], e["username"], e["source_ip"]))
                fails[key] = []          # deduplicate: these failures are now consumed
    return out


def _cluster(pairs, gap):
    """Group (event, note) pairs whose events are within `gap` of each other."""
    pairs = sorted(pairs, key=lambda p: p[0]["timestamp"])
    clusters = []
    for pair in pairs:
        if clusters and to_dt(pair[0]["timestamp"]) - to_dt(clusters[-1][-1][0]["timestamp"]) <= gap:
            clusters[-1].append(pair)
        else:
            clusters.append([pair])
    return clusters


def rule_unusual_login_time(events, cfg, meta, ctx):
    r, wh = cfg["rules"]["unusual_login_time"], cfg["general"]["working_hours"]
    baseline, flagged = ctx["baseline"], defaultdict(list)
    for e in events:
        if e["event_type"] != "login_success" or not e["username"]:
            continue
        t = to_dt(e["timestamp"])
        hour, stats, note = t.hour + t.minute / 60, baseline.get(e["username"]), None
        if stats and stats["n"] >= r["min_baseline_samples"] and stats["std"] > 0:
            z = zscore(hour, stats)
            if abs(z) > r["z_threshold"]:
                note = f"z-score {z:.1f} against the user's normal login hour ({stats['mean']:.1f}h)"
        elif _outside_hours(e["timestamp"], cfg):
            note = f"outside working hours ({wh['start']:02d}:00-{wh['end']:02d}:00)"
        if note:
            flagged[(e["username"], e["host"], e["source_ip"])].append((e, note))
    out = []
    for (user, host, ip), pairs in flagged.items():
        for cluster in _cluster(pairs, timedelta(minutes=60)):
            evs = [p[0] for p in cluster]
            out.append(_alert("unusual_login_time", cfg, meta, evs,
                              f"Login for '{user}' at {to_dt(evs[0]['timestamp']):%H:%M}: {cluster[0][1]}",
                              evs[0]["timestamp"], host, user, ip))
    return out


def rule_privileged_session(events, cfg, meta, ctx):
    flagged = defaultdict(list)
    for e in events:
        if e["event_type"] == "privilege_assigned" and _outside_hours(e["timestamp"], cfg):
            flagged[(e["username"], e["host"])].append((e, ""))
    out = []
    for (user, host), pairs in flagged.items():
        for cluster in _cluster(pairs, timedelta(minutes=30)):
            evs = [p[0] for p in cluster]
            out.append(_alert("privileged_session", cfg, meta, evs,
                              f"'{user}' received elevated privileges at {to_dt(evs[0]['timestamp']):%H:%M} "
                              f"on {host}, outside working hours",
                              evs[0]["timestamp"], host, user, None))
    return out


def rule_new_user_created(events, cfg, meta, ctx):
    allowed = set(cfg["general"]["allowed_new_users"])
    return [_alert("new_user_created", cfg, meta, [e], f"New account '{e['username']}' created on {e['host']}",
                   e["timestamp"], e["host"], e["username"], e["source_ip"])
            for e in events if e["event_type"] == "user_created" and e["username"] not in allowed]


def rule_log_cleared(events, cfg, meta, ctx):
    return [_alert("log_cleared", cfg, meta, [e], f"Audit log cleared on {e['host']} by '{e['username']}'",
                   e["timestamp"], e["host"], e["username"], e["source_ip"])
            for e in events if e["event_type"] == "log_cleared"]


def rule_port_scan(events, cfg, meta, ctx):
    r = cfg["rules"]["port_scan"]
    out = []
    groups = _group(events, "connection_attempt", lambda e: (e["source_ip"], e["host"]),
                    lambda e: e["source_ip"] and e["dest_port"] is not None)
    for (ip, host), items in groups.items():
        for burst, trig in find_bursts(items, timedelta(seconds=r["window_seconds"]),
                                       lambda w: len({e["dest_port"] for e in w}) >= r["min_ports"]):
            ports = {e["dest_port"] for e in burst}
            out.append(_alert("port_scan", cfg, meta, burst,
                              f"{ip} probed {len(ports)} distinct ports in under "
                              f"{r['window_seconds']}s ({host})",
                              burst[trig]["timestamp"], host, None, ip))
    return out


def rule_web_probing(events, cfg, meta, ctx):
    r = cfg["rules"]["web_probing"]
    paths = [p.lower() for p in r["sensitive_paths"]]
    out = []
    groups = _group(events, "http_request", lambda e: (e["source_ip"], e["host"]),
                    lambda e: e["status"] == "failure" and e["url"] and e["source_ip"]
                    and any(p in e["url"].lower() for p in paths))
    for (ip, host), items in groups.items():
        for burst, trig in find_bursts(items, timedelta(minutes=r["window_minutes"]),
                                       lambda w: len(w) >= r["min_hits"]):
            distinct = len({e["url"] for e in burst})
            out.append(_alert("web_probing", cfg, meta, burst,
                              f"{ip} made {len(burst)} failed requests to {distinct} sensitive paths",
                              burst[trig]["timestamp"], host, None, ip))
    return out


RULES = {
    "brute_force": rule_brute_force,
    "password_spraying": rule_password_spraying,
    "success_after_failures": rule_success_after_failures,
    "unusual_login_time": rule_unusual_login_time,
    "privileged_session": rule_privileged_session,
    "new_user_created": rule_new_user_created,
    "log_cleared": rule_log_cleared,
    "port_scan": rule_port_scan,
    "web_probing": rule_web_probing,
}


def run_all(events, cfg, meta):
    """Run every enabled rule; return alerts sorted by start time."""
    ctx = {"baseline": build_baseline(events)}
    alerts = []
    for name, rule in RULES.items():
        if cfg["rules"][name].get("enabled", True):
            alerts.extend(rule(events, cfg, meta, ctx))
    return sorted(alerts, key=lambda a: (a["start"], a["rule"]))
