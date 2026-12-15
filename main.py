import argparse
import json
import sys
from pathlib import Path

from core.evaluate import evaluate
from core.pipeline import run_pipeline
import generate_logs


def build_parser():
    ap = argparse.ArgumentParser(description="SOC Sentinel - log analysis and threat detection")
    ap.add_argument("--demo", action="store_true", help="generate synthetic logs and analyze them")
    ap.add_argument("--linux", help="Linux auth.log")
    ap.add_argument("--windows", help="Windows Security events CSV")
    ap.add_argument("--web", help="Apache/Nginx access log")
    ap.add_argument("--firewall", help="iptables-style firewall log")
    ap.add_argument("--jsonl", help="already-normalized JSONL events")
    ap.add_argument("--web-host", default="web01", help="host name to give web log events")
    ap.add_argument("--year", type=int, default=None, help="year for syslog timestamps (default: current)")
    ap.add_argument("--db", default="database/alerts.db")
    ap.add_argument("--config", default=None)
    ap.add_argument("--reports", default="reports")
    return ap


def main(argv=None):
    ap = build_parser()
    args = ap.parse_args(argv)
    truth = None
    if args.demo:
        truth = generate_logs.generate("logs")
        sources = generate_logs.demo_sources("logs", args.year or 2026)
    else:
        sources = [{"path": p, "type": t, "year": args.year, "host": args.web_host if t == "web_access" else None}
                   for p, t in [(args.linux, "linux_auth"), (args.windows, "windows_security"),
                                (args.web, "web_access"), (args.firewall, "firewall"),
                                (args.jsonl, "jsonl")] if p]
        if not sources:
            ap.error("give at least one log file, or use --demo")

    result = run_pipeline(sources, args.db, args.config, reports_dir=args.reports)

    print("\nParsing summary")
    for name, st in result["stats"].items():
        print(f"  {name}: {st['parsed']} parsed, {st['skipped']} skipped, {st['malformed']} malformed")
    print(f"\n{result['events']} events -> {len(result['alerts'])} alerts -> {len(result['incidents'])} incidents\n")
    print(f"{'ID':<11}{'Severity':<10}{'Score':<7}{'Title':<56}Source IPs")
    for i in result["incidents"]:
        print(f"{i['incident_id']:<11}{i['severity']:<10}{i['score']:<7}{i['title'][:54]:<56}{', '.join(i['source_ips'])}")
    if truth:
        m = evaluate(result["incidents"], truth)
        print(f"\nAgainst the answer key: precision {m['precision']}, recall {m['recall']}, "
              f"false positives {m['false_positives']}, missed {m['missed']}")
    print(f"\nDatabase: {args.db}\nReports:  {args.reports}/  ({len(result['reports'])} files)")
    print("Dashboard: streamlit run dashboard/app.py")
    return result


if __name__ == "__main__":
    main()
