import argparse
import json
import sqlite3
import time
from datetime import datetime, timezone
from contextlib import closing
import yaml
from .pipeline import detect, load_events, read_json_lines, save_alerts
from .evaluation import evaluate


def main():
    parser = argparse.ArgumentParser(description="Replay JSON sensor logs and store IDS alerts")
    parser.add_argument("--suricata", action="append", default=[], help="EVE JSON file (repeatable)")
    parser.add_argument("--zeek", action="append", default=[], help="Zeek conn.log JSON file (repeatable)")
    parser.add_argument("--auth", action="append", default=[], help="authentication JSONL file (repeatable)")
    parser.add_argument("--rules", default="config/detection_rules.yaml")
    parser.add_argument("--db", default="alerts.db")
    parser.add_argument("--evaluate", help="case-level labeled JSONL file")
    parser.add_argument("--watch", type=float, metavar="SECONDS", help="replay inputs periodically (Ctrl+C to stop)")
    args = parser.parse_args()
    if args.evaluate:
        print(json.dumps(evaluate(list(read_json_lines(args.evaluate))), indent=2))
    if args.suricata or args.zeek or args.auth:
        with open(args.rules, encoding="utf-8") as stream:
            rules = yaml.safe_load(stream)
        if args.watch is not None and args.watch <= 0:
            parser.error("--watch must be positive")
        sources = {"suricata": args.suricata, "zeek": args.zeek, "auth": args.auth}
        while True:
            try:
                events = load_events(sources)
                alerts = detect(events, rules)
                save_alerts(args.db, alerts)
                message = f"Processed {len(events)} events; generated {len(alerts)} alerts (duplicate IDs ignored)."
                state = "OK"
            except (OSError, ValueError, KeyError, TypeError) as exc:
                if args.watch is None:
                    raise
                state, message = "ERROR", str(exc)
            print(message, flush=True)
            if args.watch is None:
                break
            with closing(sqlite3.connect(args.db)) as db, db:
                db.execute("CREATE TABLE IF NOT EXISTS sensor_health (id INTEGER PRIMARY KEY, checked_at TEXT, state TEXT, message TEXT)")
                db.execute("INSERT OR REPLACE INTO sensor_health VALUES (1, ?, ?, ?)", (datetime.now(timezone.utc).isoformat(), state, message))
            try:
                time.sleep(args.watch)
            except KeyboardInterrupt:
                break
    elif not args.evaluate:
        parser.error("provide at least one input or --evaluate")


if __name__ == "__main__":
    main()
