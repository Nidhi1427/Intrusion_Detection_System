from datetime import datetime, timedelta, timezone
import sqlite3
from contextlib import closing

from src.pipeline import detect, normalize, save_alerts
from src.evaluation import evaluate

RULES = {"authentication": {"threshold": 5, "window_seconds": 300},
         "scanning": {"unique_ports": 3, "window_seconds": 60},
         "traffic": {"window_seconds": 60, "baseline_windows": 2, "multiplier": 3, "min_connections": 3}}
START = datetime(2026, 1, 1, tzinfo=timezone.utc)


def zeek(seconds, port):
    return normalize({"ts": (START + timedelta(seconds=seconds)).timestamp(), "id.orig_h": "192.0.2.1", "id.resp_h": "192.0.2.2", "id.resp_p": port}, "zeek")


def test_scan_and_baseline_spike():
    events = [zeek(1, 80), zeek(61, 80), zeek(121, 80), zeek(122, 81), zeek(123, 82)]
    categories = {a["category"] for a in detect(events, RULES)}
    assert categories == {"Network Scanning", "Traffic Anomaly"}


def test_auth_window_and_idempotent_storage(tmp_path):
    def auth(s):
        return normalize({"timestamp": (START + timedelta(seconds=s)).isoformat(), "source_ip": "a", "destination_ip": "b", "outcome": "failure"}, "auth")
    assert not detect([auth(i * 100) for i in range(5)], RULES)
    alerts = detect([auth(i) for i in range(5)], RULES)
    assert len(alerts) == 1
    path = tmp_path / "alerts.db"
    save_alerts(path, alerts)
    save_alerts(path, alerts)
    with closing(sqlite3.connect(path)) as db:
        assert db.execute("SELECT count(*) FROM alerts").fetchone()[0] == 1


def test_metrics_and_undefined_values():
    result = evaluate([{"malicious": True, "alert": True, "category": "scan"}, {"malicious": False, "alert": True}, {"malicious": True, "alert": False, "category": "scan"}])
    assert result["precision"] == result["recall"] == result["f1"] == 0.5
    assert result["false_positive_rate"] == 1
    assert result["detection_rate_by_category"]["scan"] == 0.5
    assert evaluate([])["precision"] is None
