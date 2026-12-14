"""Normalize offline sensor logs, detect suspicious activity, and persist alerts."""
from __future__ import annotations

import hashlib
import json
import sqlite3
from collections import defaultdict, deque
from contextlib import closing
from datetime import datetime, timezone
from pathlib import Path


def timestamp(value):
    if isinstance(value, (int, float)):
        return datetime.fromtimestamp(value, timezone.utc)
    result = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    if result.tzinfo is None:
        raise ValueError("timestamps must include a timezone")
    return result.astimezone(timezone.utc)


def read_json_lines(path):
    with open(path, encoding="utf-8") as stream:
        for number, line in enumerate(stream, 1):
            if line.strip() and not line.startswith("#"):
                try:
                    yield json.loads(line)
                except json.JSONDecodeError as exc:
                    raise ValueError(f"{path}:{number}: invalid JSON: {exc.msg}") from exc


def normalize(record, source):
    """Convert Suricata EVE, Zeek JSON, or explicit auth JSON into an event."""
    if source == "suricata":
        event = dict(timestamp=record["timestamp"], source_ip=record.get("src_ip"),
                     destination_ip=record.get("dest_ip"), destination_port=record.get("dest_port"),
                     kind=record.get("event_type"), details=record.get("alert", {}))
    elif source == "zeek":
        event = dict(timestamp=record["ts"], source_ip=record.get("id.orig_h"),
                     destination_ip=record.get("id.resp_h"), destination_port=record.get("id.resp_p"),
                     kind="connection", details={"state": record.get("conn_state"),
                     "packets": sum(record.get(k, 0) or 0 for k in ("orig_pkts", "resp_pkts")),
                     "bytes": sum(record.get(k, 0) or 0 for k in ("orig_ip_bytes", "resp_ip_bytes"))})
    elif source == "auth":
        event = dict(timestamp=record["timestamp"], source_ip=record.get("source_ip"),
                     destination_ip=record.get("destination_ip"), destination_port=record.get("destination_port"),
                     kind="auth_failure" if record.get("outcome") == "failure" else "auth_other", details={})
    else:
        raise ValueError(f"unknown source: {source}")
    event["timestamp"] = timestamp(event["timestamp"])
    event["source"] = source
    return event


def make_alert(event, rule, category, severity, description, source="Python Detection Engine"):
    alert = dict(timestamp=event["timestamp"].isoformat(), rule_name=rule, category=category,
                 severity=severity, source_ip=event.get("source_ip"), destination_ip=event.get("destination_ip"),
                 destination_port=event.get("destination_port"), description=description, source=source, status="NEW")
    identity = json.dumps(alert, sort_keys=True, separators=(",", ":"))
    alert["alert_id"] = hashlib.sha256(identity.encode()).hexdigest()[:24]
    return alert


def detect(events, rules):
    """Apply time-window rules. Input is sorted here to support offline replay."""
    failures, scans = defaultdict(deque), defaultdict(deque)
    buckets = defaultdict(lambda: defaultdict(lambda: defaultdict(int)))
    alerts = []
    auth, scan, traffic = rules["authentication"], rules["scanning"], rules["traffic"]
    for event in sorted(events, key=lambda item: item["timestamp"]):
        now = event["timestamp"].timestamp()
        src, dst = event.get("source_ip"), event.get("destination_ip")
        if event["source"] == "suricata" and event["kind"] == "alert":
            details = event["details"]
            severity = {1: "CRITICAL", 2: "HIGH", 3: "MEDIUM"}.get(details.get("severity"), "LOW")
            alerts.append(make_alert(event, details.get("signature", "Suricata alert"), "Signature", severity,
                                     details.get("signature", "Suricata signature matched"), "Suricata"))
        if event["kind"] == "auth_failure" and src and dst:
            queue = failures[(src, dst, event.get("destination_port"))]
            while queue and queue[0] < now - auth["window_seconds"]:
                queue.popleft()
            queue.append(now)
            if len(queue) == auth["threshold"]:
                alerts.append(make_alert(event, "Repeated Authentication Failures", "Brute Force Indicator", "HIGH", f"{len(queue)} authentication failures within {auth['window_seconds']} seconds"))
        # Zeek conn.log is the canonical connection source, avoiding double-counting EVE flows.
        if event["source"] == "zeek" and src and dst:
            queue = scans[(src, dst)]
            while queue and queue[0][0] < now - scan["window_seconds"]:
                queue.popleft()
            before = len({port for _, port in queue})
            port = event.get("destination_port")
            if port is not None:
                queue.append((now, port))
            count = len({p for _, p in queue})
            if before < scan["unique_ports"] <= count:
                alerts.append(make_alert(event, "Port Scan Indicator", "Network Scanning", "MEDIUM", f"Connections to {count} distinct ports within {scan['window_seconds']} seconds"))
            bucket = buckets[src][int(now // traffic["window_seconds"])]
            bucket["connections"] += 1
            for metric in ("packets", "bytes"):
                bucket[metric] += event["details"].get(metric, 0)
    # Compare each occupied window against the preceding fixed number of windows,
    # including empty windows; require a nonzero baseline and minimum volume.
    for src, series in buckets.items():
        for bucket, values in sorted(series.items()):
            n = traffic["baseline_windows"]
            if bucket - min(series) < n:
                continue
            for metric in ("connections", "packets", "bytes"):
                count = values[metric]
                baseline = sum(series.get(i, {}).get(metric, 0) for i in range(bucket - n, bucket)) / n
                minimum = traffic.get("min_" + metric, 10 if metric == "connections" else 1)
                if not (baseline > 0 and count >= minimum and count >= baseline * traffic["multiplier"]):
                    continue
                event = dict(timestamp=datetime.fromtimestamp((bucket + 1) * traffic["window_seconds"], timezone.utc), source_ip=src, destination_ip=None, destination_port=None)
                alerts.append(make_alert(event, f"{metric.title()} Volume Spike", "Traffic Anomaly", "HIGH", f"{count} {metric} versus baseline {baseline:.2f} per window"))
    return alerts


def save_alerts(path, alerts):
    with closing(sqlite3.connect(path)) as db, db:
        db.execute("""CREATE TABLE IF NOT EXISTS alerts (
            alert_id TEXT PRIMARY KEY, timestamp TEXT NOT NULL, rule_name TEXT NOT NULL,
            category TEXT NOT NULL, severity TEXT NOT NULL, source_ip TEXT, destination_ip TEXT,
            destination_port INTEGER, description TEXT NOT NULL, source TEXT NOT NULL, status TEXT NOT NULL)""")
        columns = ("alert_id", "timestamp", "rule_name", "category", "severity", "source_ip", "destination_ip", "destination_port", "description", "source", "status")
        db.executemany(f"INSERT OR IGNORE INTO alerts ({','.join(columns)}) VALUES ({','.join('?' for _ in columns)})", [tuple(a.get(k) for k in columns) for a in alerts])


def update_alert(path, alert_id, status, notes):
    if status not in {"NEW", "INVESTIGATING", "RESOLVED", "FALSE POSITIVE"}:
        raise ValueError("invalid status")
    with closing(sqlite3.connect(path)) as db, db:
        db.execute("CREATE TABLE IF NOT EXISTS reviews (alert_id TEXT PRIMARY KEY, notes TEXT NOT NULL)")
        cursor = db.execute("UPDATE alerts SET status = ? WHERE alert_id = ?", (status, alert_id))
        if cursor.rowcount != 1:
            raise ValueError("alert not found")
        db.execute("INSERT INTO reviews VALUES (?, ?) ON CONFLICT(alert_id) DO UPDATE SET notes=excluded.notes", (alert_id, notes))


def load_events(sources):
    return [normalize(record, source) for source, paths in sources.items() for path in paths for record in read_json_lines(Path(path))]
