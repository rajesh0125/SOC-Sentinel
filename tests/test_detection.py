from datetime import datetime, timedelta

from core.config import load_config, load_meta
from core.correlation import build_incidents
from core.detection import find_bursts, run_all
from core.risk_engine import score_incident
from core.schema import make_event

CFG, META = load_config(), load_meta()
T0 = datetime(2026, 11, 27, 10, 0, 0)


def ev(minutes, etype, user="alice", ip="203.0.113.7", host="srv", seconds=0, **kw):
    ts = T0 + timedelta(minutes=minutes, seconds=seconds)
    return make_event(timestamp=ts, host=host, source="t", event_type=etype, username=user, source_ip=ip,
                      status="failure" if etype == "login_failed" else "success", **kw)


def rules(events):
    return sorted(a["rule"] for a in run_all(events, CFG, META))


def test_brute_force_fires_at_threshold():
    assert "brute_force" in rules([ev(0, "login_failed", seconds=i * 10) for i in range(5)])


def test_brute_force_not_below_threshold():
    assert "brute_force" not in rules([ev(0, "login_failed", seconds=i * 10) for i in range(4)])


def test_brute_force_respects_window():
    spread = [ev(i * 3, "login_failed") for i in range(6)]       # one failure every 3 minutes
    assert "brute_force" not in rules(spread)


def test_one_alert_per_burst():
    burst = [ev(0, "login_failed", seconds=i * 5) for i in range(30)]
    assert rules(burst).count("brute_force") == 1


def test_two_separate_bursts_make_two_alerts():
    events = [ev(0, "login_failed", seconds=i * 5) for i in range(6)] + \
             [ev(120, "login_failed", seconds=i * 5) for i in range(6)]
    assert rules(events).count("brute_force") == 2


def test_password_spraying():
    spray = [ev(0, "login_failed", user=f"user{i}", seconds=i * 4) for i in range(9)]
    r = rules(spray)
    assert "password_spraying" in r and "brute_force" not in r


def test_success_after_failures_and_dedup():
    events = [ev(0, "login_failed", seconds=i * 10) for i in range(6)] + [ev(2, "login_success"), ev(3, "login_success")]
    assert rules(events).count("success_after_failures") == 1


def test_success_without_failures_is_quiet():
    assert rules([ev(0, "login_success")]) == []


def test_unusual_login_time():
    night = make_event(timestamp=datetime(2026, 11, 27, 3, 15), host="srv", source="t",
                       event_type="login_success", username="bob", source_ip="10.0.0.2", status="success")
    assert "unusual_login_time" in rules([night])
    assert "unusual_login_time" not in rules([ev(0, "login_success")])      # 10:00 is working time


def test_new_user_and_log_cleared():
    r = rules([ev(0, "user_created", user="svc"), ev(1, "log_cleared", user="admin")])
    assert "new_user_created" in r and "log_cleared" in r


def test_allowed_new_user_is_ignored():
    cfg = load_config()
    cfg["general"]["allowed_new_users"] = ["svc"]
    assert not [a for a in run_all([ev(0, "user_created", user="svc")], cfg, META) if a["rule"] == "new_user_created"]


def test_port_scan_distinct_ports():
    scan = [ev(0, "connection_attempt", user=None, dest_port=p, seconds=0) for p in range(1, 60)]
    assert "port_scan" in rules(scan)
    same_port = [ev(0, "connection_attempt", user=None, dest_port=443) for _ in range(100)]
    assert "port_scan" not in rules(same_port)        # busy client hitting one port is normal


def test_web_probing_needs_sensitive_failures():
    probe = [ev(0, "http_request", user=None, url="/admin", seconds=i) for i in range(12)]
    for e in probe:
        e["status"] = "failure"
    assert "web_probing" in rules(probe)
    normal = [ev(0, "http_request", user=None, url="/index.html", seconds=i) for i in range(12)]
    assert "web_probing" not in rules(normal)


def test_disabled_rule_does_not_run():
    cfg = load_config()
    cfg["rules"]["brute_force"]["enabled"] = False
    events = [ev(0, "login_failed", seconds=i * 5) for i in range(8)]
    assert not [a for a in run_all(events, cfg, META) if a["rule"] == "brute_force"]


def test_find_bursts_trigger_index():
    items = [ev(0, "login_failed", seconds=i) for i in range(8)]
    (burst, trig), = find_bursts(items, timedelta(minutes=1), lambda w: len(w) >= 5)
    assert len(burst) == 8 and trig == 4


def _incidents(events):
    alerts = run_all(events, CFG, META)
    incidents = build_incidents(alerts, CFG, META)
    for inc in incidents:
        score_incident(inc, CFG, META)
    return incidents


def test_correlation_merges_into_one_incident_and_scores_critical():
    night = datetime(2026, 11, 27, 1, 30)
    def n(sec, etype, user="admin", **kw):
        return make_event(timestamp=night + timedelta(seconds=sec), host="srv", source="t", event_type=etype,
                          username=user, source_ip=kw.pop("ip", "203.0.113.9"), status="failure" if etype == "login_failed" else "success", **kw)
    events = [n(i * 10, "login_failed") for i in range(8)] + [n(90, "login_success"),
              n(200, "privilege_assigned"), n(300, "user_created", user="svc"), n(400, "log_cleared")]
    incidents = _incidents(events)
    assert len(incidents) == 1
    inc = incidents[0]
    assert inc["severity"] == "Critical" and inc["score"] == 100 and inc["raw_score"] >= 100
    assert {b["label"] for b in inc["breakdown"]} >= {"Privileged account involved", "Source IP outside trusted networks"}


def test_trusted_context_discount_keeps_forgetful_user_low():
    events = [ev(0, "login_failed", user="neha", ip="10.0.0.5", seconds=i * 8) for i in range(6)] + \
             [ev(2, "login_success", user="neha", ip="10.0.0.5")]
    incidents = _incidents(events)
    assert len(incidents) == 1 and incidents[0]["severity"] == "Low" and incidents[0]["score"] == 25


def test_unrelated_alerts_stay_separate():
    a = [ev(0, "login_failed", ip="203.0.113.1", seconds=i * 5) for i in range(6)]
    b = [ev(300, "connection_attempt", user=None, ip="203.0.113.2", dest_port=p, host="fw") for p in range(1, 70)]
    assert len(_incidents(a + b)) == 2
