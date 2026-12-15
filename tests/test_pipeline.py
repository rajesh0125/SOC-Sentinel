import json
import tempfile
from pathlib import Path

import generate_logs
from core import storage
from core.evaluate import evaluate
from core.pipeline import run_pipeline


def _run(tmp, seed=42):
    truth = generate_logs.generate(Path(tmp) / "logs", seed)
    res = run_pipeline(generate_logs.demo_sources(Path(tmp) / "logs"), str(Path(tmp) / "t.db"),
                       reports_dir=str(Path(tmp) / "reports"))
    return truth, res


def test_every_attack_detected_with_no_false_positives():
    with tempfile.TemporaryDirectory() as tmp:
        truth, res = _run(tmp)
        m = evaluate(res["incidents"], truth)
        assert m["recall"] == 1.0 and m["precision"] == 1.0 and m["false_positives"] == 0, m


def test_benign_forgotten_password_is_low():
    with tempfile.TemporaryDirectory() as tmp:
        truth, res = _run(tmp)
        ip = next(t["source_ip"] for t in truth if not t["malicious"])
        inc = next(i for i in res["incidents"] if ip in i["source_ips"])
        assert inc["severity"] == "Low"


def test_takeovers_are_critical_and_cover_both_platforms():
    with tempfile.TemporaryDirectory() as tmp:
        truth, res = _run(tmp)
        for ip in ("203.0.113.200", "198.51.100.150"):
            inc = next(i for i in res["incidents"] if ip in i["source_ips"])
            assert inc["severity"] == "Critical" and "log_cleared" in inc["rules"]


def test_parser_stats_report_noise():
    with tempfile.TemporaryDirectory() as tmp:
        _, res = _run(tmp)
        linux = next(v for k, v in res["stats"].items() if k.startswith("linux_auth"))
        assert linux["skipped"] == 1 and linux["malformed"] == 1


def test_results_are_reproducible():
    with tempfile.TemporaryDirectory() as a, tempfile.TemporaryDirectory() as b:
        _, r1 = _run(a)
        _, r2 = _run(b)
        assert [i["incident_id"] for i in r1["incidents"]] == [i["incident_id"] for i in r2["incidents"]]


def test_status_and_notes_survive_a_rerun():
    with tempfile.TemporaryDirectory() as tmp:
        _, res = _run(tmp)
        db, target = str(Path(tmp) / "t.db"), res["incidents"][0]["incident_id"]
        conn = storage.connect(db)
        storage.set_status(conn, target, "Investigating")
        storage.set_notes(conn, target, "Called the admin")
        conn.close()
        res2 = run_pipeline(generate_logs.demo_sources(Path(tmp) / "logs"), db)
        inc = next(i for i in res2["incidents"] if i["incident_id"] == target)
        assert inc["status"] == "Investigating" and inc["notes"] == "Called the admin"
        conn = storage.connect(db)
        assert any(a["incident_id"] == target for a in storage.load_audit(conn))


def test_reports_are_written_and_contain_evidence():
    with tempfile.TemporaryDirectory() as tmp:
        _, res = _run(tmp)
        md = next(p for p in res["reports"] if p.endswith(".md"))
        text = Path(md).read_text()
        assert "## Why this score" in text and "## Evidence" in text
        assert "Failed password" in text or "4625" in text or "Event" in text or "," in text


def test_detection_time_is_measured():
    with tempfile.TemporaryDirectory() as tmp:
        _, res = _run(tmp)
        inc = next(i for i in res["incidents"] if "203.0.113.200" in i["source_ips"])
        assert 0 < inc["mttd_seconds"] < 120          # 5th failure happens well inside two minutes


def test_report_works_from_database_rows():
    from core.report import incident_html, incident_markdown
    with tempfile.TemporaryDirectory() as tmp:
        _run(tmp)
        conn = storage.connect(str(Path(tmp) / "t.db"))
        incidents = storage.load_incidents(conn)
        assert incidents and incidents[0]["alerts"]
        assert incidents[0]["incident_id"] in incident_markdown(incidents[0])
        assert "<h1>" in incident_html(incidents[0])
