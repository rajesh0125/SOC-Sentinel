"""End-to-end pipeline: parse -> detect -> correlate -> score -> store -> report."""
from . import storage
from .config import load_config, load_meta
from .correlation import build_incidents
from .detection import run_all
from .enrichment import enrich_ip
from .parser import parse_file
from .report import write_reports
from .risk_engine import score_incident


def run_pipeline(sources, db_path, config_path=None, meta_path=None, reports_dir=None):
    """sources: list of {"path", "type", optional "year", "host"}. Returns a result dict."""
    cfg, meta = load_config(config_path), load_meta(meta_path)
    events, stats = [], {}
    for src in sources:
        opts = {k: src[k] for k in ("year", "host") if src.get(k)}
        found, st = parse_file(src["path"], src["type"], **opts)
        events += found
        stats[f"{src['type']}:{src['path']}"] = st.as_dict()
    events.sort(key=lambda e: e["timestamp"])

    alerts = run_all(events, cfg, meta)
    incidents = build_incidents(alerts, cfg, meta)
    for inc in incidents:
        inc["enrichment"] = [enrich_ip(ip, cfg) for ip in inc["source_ips"]]
        score_incident(inc, cfg, meta)
    incidents.sort(key=lambda i: (-i["score"], i["start"]))

    conn = storage.connect(db_path)
    storage.init_db(conn)
    storage.replace_events(conn, events)
    storage.save_results(conn, alerts, incidents)
    storage.log_audit(conn, "system", f"Pipeline run: {len(events)} events, "
                                      f"{len(alerts)} alerts, {len(incidents)} incidents")
    stored = storage.load_incidents(conn)     # statuses/notes preserved from earlier runs
    conn.close()
    status_of = {i["incident_id"]: (i["status"], i["notes"]) for i in stored}
    for inc in incidents:
        inc["status"], inc["notes"] = status_of[inc["incident_id"]]
    report_paths = write_reports(incidents, reports_dir) if reports_dir else []
    return {"events": len(events), "alerts": alerts, "incidents": incidents,
            "stats": stats, "reports": report_paths}
