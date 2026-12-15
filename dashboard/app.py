"""SOC Sentinel dashboard.  Run from the project root:  streamlit run dashboard/app.py"""
import sys
import tempfile
from pathlib import Path

import pandas as pd
import plotly.express as px
import plotly.graph_objects as go
import streamlit as st

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

import generate_logs                                    # noqa: E402
from core import storage                                # noqa: E402
from core.config import load_config, load_meta          # noqa: E402
from core.pipeline import run_pipeline                  # noqa: E402
from core.report import incident_html, incident_markdown  # noqa: E402
from dashboard import data                              # noqa: E402

DB_PATH = ROOT / "database" / "alerts.db"
SEV_ORDER = ["Critical", "High", "Medium", "Low"]
SEV_COLOR = {"Critical": "#dc2626", "High": "#ea580c", "Medium": "#ca8a04", "Low": "#16a34a"}

st.set_page_config(page_title="SOC Sentinel", page_icon="🛡️", layout="wide")
st.markdown("""<style>
.block-container{padding-top:1.4rem}
.badge{display:inline-block;padding:2px 12px;border-radius:12px;color:#fff;font-weight:600;font-size:.85rem}
.chip{display:inline-block;border:1px solid #8884;border-radius:6px;padding:2px 9px;margin:2px 4px 2px 0;font-size:.85rem}
[data-testid="stMetric"]{background:#8881;border:1px solid #8883;border-radius:10px;padding:10px 14px}
</style>""", unsafe_allow_html=True)


def badge(sev):
    return f'<span class="badge" style="background:{SEV_COLOR[sev]}">{sev}</span>'


def analyze(sources):
    with st.spinner("Parsing, detecting, correlating, scoring..."):
        run_pipeline(sources, DB_PATH, reports_dir=ROOT / "reports")
    st.rerun()


# ---------------- sidebar ----------------
cfg, meta = load_config(), load_meta()
conn = storage.connect(DB_PATH)
storage.init_db(conn)

with st.sidebar:
    st.title("🛡️ SOC Sentinel")
    st.caption("Mini-SIEM: parse, detect, correlate, score, report")
    st.subheader("Data")
    if st.button("Load demo data", use_container_width=True):
        generate_logs.generate(ROOT / "logs")
        analyze(generate_logs.demo_sources(ROOT / "logs"))
    uploads = {
        "linux_auth": st.file_uploader("Linux auth.log", key="u1"),
        "windows_security": st.file_uploader("Windows Security CSV", key="u2"),
        "web_access": st.file_uploader("Apache/Nginx access log", key="u3"),
        "firewall": st.file_uploader("Firewall log", key="u4"),
    }
    year = st.number_input("Year of syslog timestamps", 2000, 2100, pd.Timestamp.now().year)
    if st.button("Analyze uploaded logs", use_container_width=True, disabled=not any(uploads.values())):
        tmp, sources = Path(tempfile.mkdtemp()), []
        for kind, up in uploads.items():
            if up:
                path = tmp / f"{kind}.log"
                path.write_bytes(up.getvalue())
                sources.append({"path": str(path), "type": kind, "year": int(year)})
        analyze(sources)

events, incidents, alerts = data.load_frames(conn)
if events.empty:
    st.title("SOC Sentinel")
    st.info("No data yet. Click **Load demo data** in the sidebar, or upload your own logs.")
    st.stop()

with st.sidebar:
    st.subheader("Filters")
    sev_f = st.multiselect("Severity", SEV_ORDER, default=SEV_ORDER)
    status_f = st.multiselect("Status", storage.STATUSES, default=storage.STATUSES)
    host_f = st.multiselect("Host", sorted({h for i in incidents for h in i["hosts"]}))
    st.caption("Demo logs are synthetic. Detections are hypotheses; verify the evidence.")

shown = [i for i in incidents if i["severity"] in sev_f and i["status"] in status_f
         and (not host_f or set(host_f) & set(i["hosts"]))]
k = data.kpi_summary(events, incidents, alerts, cfg)

st.title("Security overview")
c = st.columns(4)
c[0].metric("Total events", f"{k['events']:,}")
c[1].metric("Security alerts", k["alerts"])
c[2].metric("Open critical incidents", k["open_critical"])
c[3].metric("Monitored hosts", k["hosts"])
c = st.columns(4)
c[0].metric("Mean time to detect", k["avg_mttd"], help="First related event to first alert")
c[1].metric("Incidents closed", f"{k['resolved_pct']}%")
c[2].metric("Highest open risk score", k["highest_open_score"] if k["highest_open_score"] is not None else "-")
c[3].metric("Active rules", f"{k['active_rules']} / {k['total_rules']}")

tab_over, tab_inc, tab_rules, tab_audit = st.tabs(["Overview", "Incidents", "Detection rules", "Audit trail"])

# ---------------- overview ----------------
with tab_over:
    left, right = st.columns([2, 1])
    per_hour = data.events_per_hour(events)
    fig = px.area(per_hour, x="timestamp", y="events", title="Events per hour")
    if shown:
        marks = pd.DataFrame({"t": [pd.Timestamp(i["start"]) for i in shown], "sev": [i["severity"] for i in shown],
                              "title": [i["title"] for i in shown]})
        marks["hour"] = marks["t"].dt.floor("h")
        marks = marks.merge(per_hour, left_on="hour", right_on="timestamp", how="left")
        fig.add_trace(go.Scatter(x=marks["t"], y=marks["events"], mode="markers", name="Incident start",
                                 text=marks["title"], marker=dict(size=11, color=[SEV_COLOR[s] for s in marks["sev"]],
                                                                  line=dict(width=1, color="white"))))
    left.plotly_chart(fig, use_container_width=True)
    counts = pd.Series([i["severity"] for i in incidents]).value_counts().reindex(SEV_ORDER).fillna(0).reset_index()
    counts.columns = ["severity", "incidents"]
    right.plotly_chart(px.pie(counts, names="severity", values="incidents", hole=0.6, color="severity",
                              color_discrete_map=SEV_COLOR, title="Incidents by severity"), use_container_width=True)
    a, b, c3 = st.columns(3)
    ips = data.top_source_ips(alerts)
    a.plotly_chart(px.bar(ips, x="flagged_events", y="source_ip", orientation="h", title="Top suspicious source IPs")
                   .update_yaxes(autorange="reversed"), use_container_width=True)
    b.plotly_chart(px.bar(data.tactic_counts(incidents), x="incidents", y="tactic", orientation="h",
                          title="Incidents by MITRE tactic").update_yaxes(autorange="reversed"),
                   use_container_width=True)
    heat = data.failures_by_hour_host(events)
    c3.plotly_chart(px.density_heatmap(heat, x="hour", y="host", z="failures", histfunc="sum",
                                       title="Failed logins by hour and host"), use_container_width=True)

# ---------------- incidents ----------------
with tab_inc:
    if not shown:
        st.info("No incidents match the current filters.")
    else:
        table = pd.DataFrame([{"Incident": i["incident_id"], "Severity": i["severity"], "Score": i["score"],
                               "Status": i["status"], "Title": i["title"], "Hosts": ", ".join(i["hosts"]),
                               "Source IPs": ", ".join(i["source_ips"]), "Start": i["start"]} for i in shown])
        st.dataframe(table, use_container_width=True, hide_index=True, column_config={
            "Score": st.column_config.ProgressColumn("Score", min_value=0, max_value=100, format="%d")})
        by_id = {i["incident_id"]: i for i in shown}
        chosen = st.selectbox("Open an incident", list(by_id), format_func=lambda x: f"{x}  {by_id[x]['title']}")
        inc = by_id[chosen]
        st.divider()
        g, info = st.columns([1, 2])
        gauge = go.Figure(go.Indicator(mode="gauge+number", value=inc["score"], title={"text": "Risk score"},
                                       gauge={"axis": {"range": [0, 100]}, "bar": {"color": SEV_COLOR[inc["severity"]]},
                                              "steps": [{"range": [0, 40], "color": "#dcfce7"},
                                                        {"range": [40, 60], "color": "#fef9c3"},
                                                        {"range": [60, 80], "color": "#ffedd5"},
                                                        {"range": [80, 100], "color": "#fee2e2"}]}))
        gauge.update_layout(height=240, margin=dict(l=20, r=20, t=50, b=10))
        g.plotly_chart(gauge, use_container_width=True)
        info.markdown(f"### {inc['incident_id']}: {inc['title']}  {badge(inc['severity'])}", unsafe_allow_html=True)
        info.write(inc["summary"])
        info.caption(f"Status: {inc['status']}  |  Time to detect: {data.format_seconds(inc['mttd_seconds'])}  |  "
                     f"{inc['alert_count']} alerts merged")
        info.markdown("".join(
            f'<span class="chip"><a href="https://attack.mitre.org/techniques/{m["technique"].replace(".", "/")}/" '
            f'target="_blank">{m["technique"]}</a> {m["name"]} ({m["tactic"]})</span>' for m in inc["mitre"]),
            unsafe_allow_html=True)

        s1, s2 = st.columns(2)
        with s1:
            st.subheader("Why this score")
            bd = pd.DataFrame(inc["breakdown"]).rename(columns={"label": "Condition", "points": "Points", "detail": "Detail"})
            st.dataframe(bd, use_container_width=True, hide_index=True)
            capped = " (capped at 100)" if inc["score"] < sum(b["points"] for b in inc["breakdown"]) else ""
            st.caption(f"Total: {sum(b['points'] for b in inc['breakdown'])}{capped}. "
                       "Weights are project-defined, not an industry standard.")
            st.subheader("IP context")
            if inc["enrichment"]:
                st.dataframe(pd.DataFrame(inc["enrichment"]), use_container_width=True, hide_index=True)
        with s2:
            st.subheader("Timeline")
            tl = pd.DataFrame([{"Time": a["start"], "Alert": a["title"], "Severity": a["severity"],
                                "Detail": a["description"]} for a in inc["alerts"]])
            st.dataframe(tl, use_container_width=True, hide_index=True)
            st.subheader("Investigate next")
            for n, step in enumerate(inc["recommendations"], 1):
                st.markdown(f"{n}. {step}")

        with st.expander(f"Evidence ({len(inc['evidence'])} log lines)"):
            st.code("\n".join(f"{e['timestamp']}  {e['raw']}" for e in inc["evidence"]), language="text")

        st.subheader("Analyst workflow")
        w1, w2 = st.columns(2)
        new_status = w1.selectbox("Status", storage.STATUSES, index=storage.STATUSES.index(inc["status"]),
                                  key=f"st_{chosen}")
        if w1.button("Save status", key=f"sv_{chosen}"):
            storage.set_status(conn, chosen, new_status)
            st.rerun()
        notes = w2.text_area("Analyst notes", inc["notes"] or "", key=f"nt_{chosen}", height=110)
        if w2.button("Save notes", key=f"sn_{chosen}"):
            storage.set_notes(conn, chosen, notes)
            st.rerun()
        d1, d2 = st.columns(2)
        d1.download_button("Download report (Markdown)", incident_markdown(inc), f"{chosen}.md", "text/markdown")
        d2.download_button("Download report (HTML)", incident_html(inc), f"{chosen}.html", "text/html")

# ---------------- rules ----------------
with tab_rules:
    rows = []
    for name, r in cfg["rules"].items():
        logic = ", ".join(f"{k_}={v}" for k_, v in r.items() if k_ not in ("enabled", "severity", "sensitive_paths"))
        rows.append({"Rule": meta[name]["title"], "Enabled": r.get("enabled", True), "Severity": r["severity"],
                     "MITRE": f"{meta[name]['technique']} {meta[name]['name']}", "Tactic": meta[name]["tactic"],
                     "Weight": cfg["scoring"]["alert_weights"][name], "Logic": logic or "every matching event"})
    st.dataframe(pd.DataFrame(rows), use_container_width=True, hide_index=True)
    m = cfg["scoring"]["modifiers"]
    st.markdown(f"**Modifiers:** privileged account {m['privileged_account']:+d}, external IP {m['external_ip']:+d}, "
                f"trusted context {m['trusted_context_discount']:+d}.  **Bands:** Low below "
                f"{cfg['scoring']['bands']['medium']}, Medium {cfg['scoring']['bands']['medium']}+, High "
                f"{cfg['scoring']['bands']['high']}+, Critical {cfg['scoring']['bands']['critical']}+.")
    st.caption("Edit config/config.yaml, then re-run the pipeline. Thresholds are tuned per environment.")

# ---------------- audit ----------------
with tab_audit:
    audit = storage.load_audit(conn)
    if audit:
        st.dataframe(pd.DataFrame(audit), use_container_width=True, hide_index=True)
    else:
        st.info("No analyst activity yet.")
