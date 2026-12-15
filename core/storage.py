"""SQLite storage for events, alerts, incidents and the analyst audit trail."""
import json
import os
import sqlite3
from datetime import datetime

SCHEMA = """
CREATE TABLE IF NOT EXISTS events (
  id INTEGER PRIMARY KEY AUTOINCREMENT, timestamp TEXT, host TEXT, source TEXT, event_type TEXT,
  username TEXT, source_ip TEXT, dest_port INTEGER, status TEXT, url TEXT, raw TEXT);
CREATE INDEX IF NOT EXISTS idx_events_ts ON events(timestamp);
CREATE TABLE IF NOT EXISTS alerts (
  alert_id TEXT PRIMARY KEY, incident_id TEXT, rule TEXT, title TEXT, severity TEXT, host TEXT,
  username TEXT, source_ip TEXT, start TEXT, end TEXT, detected_at TEXT, count INTEGER,
  description TEXT, mitre_technique TEXT, tactic TEXT, evidence TEXT);
CREATE TABLE IF NOT EXISTS incidents (
  incident_id TEXT PRIMARY KEY, title TEXT, severity TEXT, score INTEGER, status TEXT, notes TEXT,
  start TEXT, end TEXT, hosts TEXT, usernames TEXT, source_ips TEXT, rules TEXT, mitre TEXT,
  breakdown TEXT, recommendations TEXT, evidence TEXT, enrichment TEXT,
  mttd_seconds INTEGER, alert_count INTEGER, summary TEXT);
CREATE TABLE IF NOT EXISTS audit (
  id INTEGER PRIMARY KEY AUTOINCREMENT, ts TEXT, actor TEXT, action TEXT, incident_id TEXT);
"""
JSON_FIELDS = ["hosts", "usernames", "source_ips", "rules", "mitre", "breakdown",
               "recommendations", "evidence", "enrichment"]
STATUSES = ["Open", "Investigating", "Resolved", "False positive"]


def connect(db_path):
    folder = os.path.dirname(os.path.abspath(db_path))
    os.makedirs(folder, exist_ok=True)
    conn = sqlite3.connect(db_path)
    conn.row_factory = sqlite3.Row
    return conn


def init_db(conn):
    conn.executescript(SCHEMA)
    conn.commit()


def replace_events(conn, events):
    conn.execute("DELETE FROM events")
    conn.executemany(
        "INSERT INTO events (timestamp, host, source, event_type, username, source_ip, dest_port,"
        " status, url, raw) VALUES (:timestamp,:host,:source,:event_type,:username,:source_ip,"
        ":dest_port,:status,:url,:raw)", events)
    conn.commit()


def log_audit(conn, actor, action, incident_id=None):
    conn.execute("INSERT INTO audit (ts, actor, action, incident_id) VALUES (?,?,?,?)",
                 (datetime.now().isoformat(timespec="seconds"), actor, action, incident_id))
    conn.commit()


def save_results(conn, alerts, incidents):
    """Replace alerts/incidents but keep analyst status and notes for incidents seen before."""
    old = {r["incident_id"]: (r["status"], r["notes"])
           for r in conn.execute("SELECT incident_id, status, notes FROM incidents")}
    conn.execute("DELETE FROM alerts")
    conn.execute("DELETE FROM incidents")
    incident_of = {aid: inc["incident_id"] for inc in incidents for aid in inc["alert_ids"]}
    for inc in incidents:
        status, notes = old.get(inc["incident_id"], (inc["status"], inc["notes"]))
        row = {k: inc[k] for k in ("incident_id", "title", "severity", "score", "start", "end",
                                   "mttd_seconds", "alert_count", "summary")}
        row.update(status=status, notes=notes)
        row.update({f: json.dumps(inc.get(f, []), default=str) for f in JSON_FIELDS})
        cols = ", ".join(row)
        conn.execute(f"INSERT INTO incidents ({cols}) VALUES ({', '.join(':' + c for c in row)})", row)
    for a in alerts:
        row = {k: a[k] for k in ("alert_id", "rule", "title", "severity", "host", "username", "source_ip",
                                 "start", "end", "detected_at", "count", "description",
                                 "mitre_technique", "tactic")}
        row.update(incident_id=incident_of.get(a["alert_id"]), evidence=json.dumps(a["evidence"]))
        cols = ", ".join(row)
        conn.execute(f"INSERT INTO alerts ({cols}) VALUES ({', '.join(':' + c for c in row)})", row)
    conn.commit()


def load_incidents(conn):
    """Incidents (highest score first), each with its alerts attached under "alerts"."""
    alerts_by_incident = {}
    for a in load_alerts(conn):
        alerts_by_incident.setdefault(a["incident_id"], []).append(a)
    out = []
    for r in conn.execute("SELECT * FROM incidents ORDER BY score DESC, start"):
        d = dict(r)
        for f in JSON_FIELDS:
            d[f] = json.loads(d[f] or "[]")
        d["alerts"] = alerts_by_incident.get(d["incident_id"], [])
        out.append(d)
    return out


def load_alerts(conn):
    out = []
    for r in conn.execute("SELECT * FROM alerts ORDER BY start"):
        d = dict(r)
        d["evidence"] = json.loads(d["evidence"] or "[]")
        out.append(d)
    return out


def load_audit(conn):
    return [dict(r) for r in conn.execute("SELECT ts, actor, action, incident_id FROM audit ORDER BY id DESC")]


def set_status(conn, incident_id, status, actor="analyst"):
    conn.execute("UPDATE incidents SET status=? WHERE incident_id=?", (status, incident_id))
    conn.commit()
    log_audit(conn, actor, f"Status set to {status}", incident_id)


def set_notes(conn, incident_id, notes, actor="analyst"):
    conn.execute("UPDATE incidents SET notes=? WHERE incident_id=?", (notes, incident_id))
    conn.commit()
    log_audit(conn, actor, "Analyst notes updated", incident_id)
