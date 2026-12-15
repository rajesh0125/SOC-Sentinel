"""Pure data helpers for the dashboard (no Streamlit import, so they are unit-testable)."""
from collections import Counter

import pandas as pd

from core import storage

CLOSED = {"Resolved", "False positive"}


def load_frames(conn):
    """Return (events DataFrame, incidents list, alerts DataFrame)."""
    events = pd.read_sql_query("SELECT * FROM events", conn)
    if not events.empty:
        events["timestamp"] = pd.to_datetime(events["timestamp"])
    return events, storage.load_incidents(conn), pd.DataFrame(storage.load_alerts(conn))


def format_seconds(s):
    if s is None:
        return "-"
    return f"{s} s" if s < 60 else f"{s // 60} min {s % 60} s"


def kpi_summary(events, incidents, alerts, cfg):
    open_inc = [i for i in incidents if i["status"] not in CLOSED]
    mttd = [i["mttd_seconds"] for i in incidents]
    return {
        "events": len(events),
        "alerts": len(alerts),
        "hosts": int(events["host"].nunique()) if len(events) else 0,
        "open_critical": sum(1 for i in open_inc if i["severity"] == "Critical"),
        "resolved_pct": round(100 * (len(incidents) - len(open_inc)) / len(incidents)) if incidents else 0,
        "avg_mttd": format_seconds(round(sum(mttd) / len(mttd))) if mttd else "-",
        "highest_open_score": max((i["score"] for i in open_inc), default=None),
        "active_rules": sum(1 for r in cfg["rules"].values() if r.get("enabled", True)),
        "total_rules": len(cfg["rules"]),
    }


def events_per_hour(events):
    if events.empty:
        return pd.DataFrame(columns=["timestamp", "events"])
    return events.set_index("timestamp").resample("1h").size().rename("events").reset_index()


def tactic_counts(incidents):
    counts = Counter(m["tactic"] for i in incidents for m in i["mitre"])
    return pd.DataFrame(sorted(counts.items(), key=lambda kv: -kv[1]), columns=["tactic", "incidents"])


def top_source_ips(alerts, n=8):
    if alerts.empty:
        return pd.DataFrame(columns=["source_ip", "flagged_events"])
    s = alerts.dropna(subset=["source_ip"]).groupby("source_ip")["count"].sum().nlargest(n)
    return s.rename("flagged_events").reset_index()


def failures_by_hour_host(events):
    failed = events[events["event_type"] == "login_failed"].copy() if len(events) else events
    if failed.empty:
        return pd.DataFrame(columns=["hour", "host", "failures"])
    failed["hour"] = failed["timestamp"].dt.hour
    return failed.groupby(["host", "hour"]).size().rename("failures").reset_index()
