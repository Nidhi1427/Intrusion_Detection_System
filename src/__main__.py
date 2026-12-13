import argparse
import json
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
    args = parser.parse_args()
    if args.evaluate:
        print(json.dumps(evaluate(list(read_json_lines(args.evaluate))), indent=2))
    if args.suricata or args.zeek or args.auth:
        with open(args.rules, encoding="utf-8") as stream:
            rules = yaml.safe_load(stream)
        events = load_events({"suricata": args.suricata, "zeek": args.zeek, "auth": args.auth})
        alerts = detect(events, rules)
        save_alerts(args.db, alerts)
        print(f"Processed {len(events)} events; generated {len(alerts)} alerts (duplicate IDs ignored).")
    elif not args.evaluate:
        parser.error("provide at least one input or --evaluate")


if __name__ == "__main__":
    main()
