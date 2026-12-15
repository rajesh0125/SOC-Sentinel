"""Event correlation: merge related alerts into one incident."""
import hashlib
from datetime import timedelta

from .schema import to_dt

LOGIN_RULES = {"brute_force", "success_after_failures", "unusual_login_time"}
POST_RULES = {"privileged_session", "new_user_created", "log_cleared"}   # post-compromise activity


def _gap(a, b):
    s1, e1, s2, e2 = (to_dt(a["start"]), to_dt(a["end"]), to_dt(b["start"]), to_dt(b["end"]))
    if s2 > e1:
        return s2 - e1
    if s1 > e2:
        return s1 - e2
    return timedelta(0)


def related(a, b, gap):
    """Two alerts belong together if they are close in time AND share an entity."""
    if _gap(a, b) > gap:
        return False
    if a["source_ip"] and a["source_ip"] == b["source_ip"]:
        return True
    if a["host"] != b["host"]:
        return False
    if a["username"] and a["username"] == b["username"]:
        return True
    ra, rb = a["rule"], b["rule"]
    return ((ra in LOGIN_RULES and rb in POST_RULES) or (rb in LOGIN_RULES and ra in POST_RULES)
            or (ra in POST_RULES and rb in POST_RULES))


def _title(rules):
    if rules & LOGIN_RULES and rules & POST_RULES:
        return "Possible account takeover with post-compromise activity"
    if "success_after_failures" in rules:
        return "Suspicious login after repeated failures"
    for rule, title in [("password_spraying", "Password spraying campaign"),
                        ("brute_force", "Brute force attempt"),
                        ("port_scan", "Port scan"),
                        ("web_probing", "Web reconnaissance (path probing)"),
                        ("unusual_login_time", "Login outside normal hours"),
                        ("new_user_created", "Unexpected account creation"),
                        ("log_cleared", "Audit log cleared"),
                        ("privileged_session", "Unexpected privileged session")]:
        if rule in rules:
            return title
    return "Security incident"


def build_incidents(alerts, cfg, meta):
    gap = timedelta(minutes=cfg["general"]["correlation_gap_minutes"])
    parent = list(range(len(alerts)))

    def find(i):
        while parent[i] != i:
            parent[i] = parent[parent[i]]
            i = parent[i]
        return i

    for i in range(len(alerts)):
        for j in range(i + 1, len(alerts)):
            if related(alerts[i], alerts[j], gap):
                parent[find(j)] = find(i)

    groups = {}
    for i, alert in enumerate(alerts):
        groups.setdefault(find(i), []).append(alert)

    incidents = []
    for members in groups.values():
        members.sort(key=lambda a: a["start"])
        rules = {a["rule"] for a in members}
        hosts = sorted({a["host"] for a in members})
        users = sorted({a["username"] for a in members if a["username"]})
        ips = sorted({a["source_ip"] for a in members if a["source_ip"]})
        start, end = members[0]["start"], max(a["end"] for a in members)
        evidence = {(e["timestamp"], e["raw"]): e for a in members for e in a["evidence"]}
        techniques, seen = [], set()
        for a in members:
            if a["mitre_technique"] not in seen:
                seen.add(a["mitre_technique"])
                m = meta[a["rule"]]
                techniques.append({"technique": m["technique"], "name": m["name"], "tactic": m["tactic"]})
        detected = min(a["detected_at"] for a in members)
        incidents.append({
            "incident_id": "INC-" + hashlib.sha1(f"{start}|{ips}|{hosts}".encode()).hexdigest()[:6].upper(),
            "title": _title(rules), "status": "Open", "notes": "",
            "start": start, "end": end, "hosts": hosts, "usernames": users, "source_ips": ips,
            "rules": sorted(rules), "mitre": techniques,
            "alert_ids": [a["alert_id"] for a in members], "alert_count": len(members),
            "alerts": members,
            "evidence": sorted(evidence.values(), key=lambda e: e["timestamp"]),
            "mttd_seconds": max(0, int((to_dt(detected) - to_dt(start)).total_seconds())),
            "summary": (f"{len(members)} alert(s) on {', '.join(hosts)} involving "
                        f"{', '.join(users + ips) or 'unknown entities'} between {start} and {end}."),
        })
    return sorted(incidents, key=lambda i: i["start"])
