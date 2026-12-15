import tempfile
from pathlib import Path

import generate_logs
from core import storage
from core.config import load_config
from core.pipeline import run_pipeline
from dashboard import data


def _frames():
    tmp = tempfile.mkdtemp()
    generate_logs.generate(Path(tmp) / "logs")
    run_pipeline(generate_logs.demo_sources(Path(tmp) / "logs"), str(Path(tmp) / "t.db"))
    return data.load_frames(storage.connect(str(Path(tmp) / "t.db")))


def test_kpis():
    events, incidents, alerts = _frames()
    k = data.kpi_summary(events, incidents, alerts, load_config())
    assert k["events"] == len(events) > 500 and k["hosts"] == 6
    assert k["open_critical"] == 3 and k["highest_open_score"] == 100
    assert k["active_rules"] == k["total_rules"] == 9 and k["alerts"] == len(alerts)
    assert k["avg_mttd"] != "-"


def test_chart_frames():
    events, incidents, alerts = _frames()
    assert data.events_per_hour(events)["events"].sum() == len(events)
    assert "Credential Access" in set(data.tactic_counts(incidents)["tactic"])
    assert data.top_source_ips(alerts).iloc[0]["flagged_events"] > 0
    assert data.failures_by_hour_host(events)["failures"].sum() == (events["event_type"] == "login_failed").sum()


def test_closing_incidents_updates_kpis():
    events, incidents, alerts = _frames()
    for i in incidents:
        i["status"] = "Resolved"
    k = data.kpi_summary(events, incidents, alerts, load_config())
    assert k["open_critical"] == 0 and k["resolved_pct"] == 100 and k["highest_open_score"] is None


def test_format_seconds():
    assert data.format_seconds(44) == "44 s" and data.format_seconds(125) == "2 min 5 s"
