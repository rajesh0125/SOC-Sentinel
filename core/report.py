"""Automated incident reports (Markdown and HTML)."""
import html


def incident_markdown(inc):
    L = [f"# Incident report {inc['incident_id']}: {inc['title']}", "",
         f"- **Severity:** {inc['severity']} ({inc['score']}/100)",
         f"- **Status:** {inc['status']}",
         f"- **Window:** {inc['start']} to {inc['end']}",
         f"- **Hosts:** {', '.join(inc['hosts'])}",
         f"- **Accounts:** {', '.join(inc['usernames']) or 'n/a'}",
         f"- **Source IPs:** {', '.join(inc['source_ips']) or 'n/a'}",
         f"- **Time to detect:** {inc['mttd_seconds']} s after the first related event", "",
         "## Summary", inc["summary"], "", "## Why this score", "",
         "| Condition | Points | Detail |", "|---|---:|---|"]
    L += [f"| {b['label']} | {b['points']:+d} | {b['detail']} |" for b in inc["breakdown"]]
    L += ["", "_Weights are project-defined, not an industry standard. "
          "Detections are hypotheses; verify against the evidence below._", "",
          "## MITRE ATT&CK", ""]
    L += [f"- {m['technique']} {m['name']} ({m['tactic']})" for m in inc["mitre"]]
    L += ["", "## Alerts", ""]
    L += [f"- {a['start']}: **{a['title']}** ({a['severity']}) - {a['description']}" for a in inc["alerts"]]
    if inc.get("enrichment"):
        L += ["", "## IP context", ""]
        L += [f"- {e['ip']}: {e['scope']}" + (f", reputation {e['reputation']}/100" if e["reputation"] else "")
              + (f" ({e['note']})" if e["note"] else "") for e in inc["enrichment"]]
    L += ["", "## Evidence", "", "```"]
    L += [f"{e['timestamp']}  {e['raw']}" for e in inc["evidence"]]
    L += ["```", "", "## Recommended investigation steps", ""]
    L += [f"{i}. {s}" for i, s in enumerate(inc["recommendations"], 1)]
    L += ["", "## Analyst notes", "", inc.get("notes") or "_(none yet)_", ""]
    return "\n".join(L)


def incident_html(inc):
    e = html.escape
    rows = "".join(f"<tr><td>{e(b['label'])}</td><td>{b['points']:+d}</td><td>{e(b['detail'])}</td></tr>"
                   for b in inc["breakdown"])
    evidence = e("\n".join(f"{x['timestamp']}  {x['raw']}" for x in inc["evidence"]))
    steps = "".join(f"<li>{e(s)}</li>" for s in inc["recommendations"])
    mitre = "".join(f"<li>{e(m['technique'])} {e(m['name'])} ({e(m['tactic'])})</li>" for m in inc["mitre"])
    return f"""<!DOCTYPE html><html lang="en"><head><meta charset="utf-8">
<title>{e(inc['incident_id'])}</title><style>
body{{font:15px/1.6 system-ui,sans-serif;max-width:860px;margin:30px auto;padding:0 16px;color:#16202a}}
table{{border-collapse:collapse;width:100%}}td,th{{border-bottom:1px solid #dde;padding:6px;text-align:left}}
pre{{background:#f3f5f7;padding:12px;overflow:auto;font-size:12px}}
.sev{{display:inline-block;padding:2px 12px;border-radius:12px;background:#dc2626;color:#fff;font-weight:600}}
</style></head><body>
<h1>{e(inc['incident_id'])}: {e(inc['title'])}</h1>
<p><span class="sev">{e(inc['severity'])} {inc['score']}/100</span> Status: {e(inc['status'])}</p>
<p>{e(inc['summary'])}</p>
<h2>Why this score</h2><table><tr><th>Condition</th><th>Points</th><th>Detail</th></tr>{rows}</table>
<p><em>Weights are project-defined, not an industry standard.</em></p>
<h2>MITRE ATT&amp;CK</h2><ul>{mitre}</ul>
<h2>Evidence</h2><pre>{evidence}</pre>
<h2>Recommended investigation steps</h2><ol>{steps}</ol>
<h2>Analyst notes</h2><p>{e(inc.get('notes') or '(none yet)')}</p>
</body></html>"""


def write_reports(incidents, out_dir):
    import os
    os.makedirs(out_dir, exist_ok=True)
    paths = []
    for inc in incidents:
        for ext, fn in (("md", incident_markdown), ("html", incident_html)):
            path = os.path.join(out_dir, f"{inc['incident_id']}.{ext}")
            with open(path, "w", encoding="utf-8") as fh:
                fh.write(fn(inc))
            paths.append(path)
    return paths
