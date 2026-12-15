"""Explainable risk scoring: every point is traceable to a condition."""
from .config import is_trusted_ip
from .correlation import POST_RULES


def _severity(score, bands):
    if score >= bands["critical"]:
        return "Critical"
    if score >= bands["high"]:
        return "High"
    if score >= bands["medium"]:
        return "Medium"
    return "Low"


def score_incident(inc, cfg, meta):
    """Add score, severity, score breakdown and recommendations to an incident (in place)."""
    sc, mods = cfg["scoring"], cfg["scoring"]["modifiers"]
    privileged = {u.lower() for u in cfg["general"]["privileged_users"]}
    breakdown, seen = [], set()

    for alert in inc["alerts"]:                       # each rule type counts once
        rule = alert["rule"]
        if rule not in seen:
            seen.add(rule)
            breakdown.append({"label": alert["title"], "points": sc["alert_weights"][rule],
                              "detail": alert["description"]})

    users = [u for u in inc["usernames"] if u.lower() in privileged]
    if users:
        breakdown.append({"label": "Privileged account involved", "points": mods["privileged_account"],
                          "detail": ", ".join(users)})
    external = [ip for ip in inc["source_ips"] if not is_trusted_ip(ip, cfg)]
    if external:
        breakdown.append({"label": "Source IP outside trusted networks", "points": mods["external_ip"],
                          "detail": ", ".join(external)})
    trusted_context = (inc["source_ips"] and not external and not users
                       and not (seen & (POST_RULES | {"unusual_login_time"})))
    if trusted_context:
        breakdown.append({"label": "Trusted IP and normal hours (baseline match)",
                          "points": mods["trusted_context_discount"],
                          "detail": "Source is internal and nothing suggests post-compromise activity"})

    score = max(0, min(100, sum(b["points"] for b in breakdown)))
    steps = []
    for rule in sorted(seen, key=lambda r: [a["rule"] for a in inc["alerts"]].index(r)):
        steps += [s for s in meta[rule]["steps"] if s not in steps]
    inc.update(score=score, severity=_severity(score, sc["bands"]),
               breakdown=breakdown, recommendations=steps,
               raw_score=sum(b["points"] for b in breakdown))
    return inc
