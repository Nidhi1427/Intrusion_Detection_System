# Offline network intrusion detection

An offline lab pipeline combines Suricata signature alerts, Zeek connection telemetry, and explicit server-side authentication outcomes. Python normalizes the logs, detects suspicious patterns, and stores standardized alerts in SQLite for a Streamlit dashboard. An alert is an indicator, not proof of compromise.

## Quick start

Requires Python 3.12 or newer. From the repository root:

```sh
python -m venv .venv
# Windows PowerShell: .venv\Scripts\Activate.ps1
# Linux/macOS: source .venv/bin/activate
python -m pip install -r requirements.txt
python -m src --auth examples/auth.jsonl
python -m streamlit run dashboard/app.py
python -m src --evaluate examples/evaluation.jsonl
python -m pytest
```

## Analyze a PCAP

Install Suricata and Zeek separately and use traffic you are authorized to inspect. Run both on the same capture using their installed configuration and rules. For example, on a Unix-like installation:

```sh
mkdir -p logs/suricata logs/zeek
suricata -c /etc/suricata/suricata.yaml -r /absolute/path/sample.pcap -l logs/suricata
cd logs/zeek
zeek -r /absolute/path/sample.pcap LogAscii::use_json=T
cd ../..
python -m src --suricata logs/suricata/eve.json --zeek logs/zeek/conn.log --auth examples/auth.jsonl
```

Suricata must have EVE JSON and the desired signature rules enabled in its installed configuration. Zeek's `conn.log` must be JSON. The input options can be repeated. Use Wireshark to inspect captures; it is not required to run the pipeline. No PCAPs or vendor configurations are bundled. See the official [Suricata](https://docs.suricata.io/), [Zeek](https://docs.zeek.org/), [Python](https://docs.python.org/3/), [Wireshark](https://www.wireshark.org/docs/), and [Streamlit](https://docs.streamlit.io/) documentation.

## Inputs and detection

Each file is newline-delimited JSON. Zeek input is `conn.log`, and EVE input can contain mixed event types; only EVE alerts produce signature alerts. Authentication input is a separate server/application log with `timestamp` (ISO 8601 with timezone), `source_ip`, `destination_ip`, optional `destination_port`, and `outcome` (`failure` for a failed login). Passive sensors generally cannot determine authentication outcomes inside encrypted SSH or HTTPS.

Rules in `config/detection_rules.yaml` control the number of failures per source/destination/service, distinct destination ports per source/destination, and connection, packet, and IP-byte volume spikes per source. Packet and byte counts use Zeek conn.log's orig/resp packet and IP-byte fields and are attributed to the connection's start window, not the actual packet arrival times. Missing fields contribute zero. Windows use event timestamps and the inputs are sorted before processing. Spike baselines use a fixed number of preceding windows, including empty windows, after an initial warm-up; a zero baseline cannot trigger a spike. Counts come only from Zeek to avoid counting the same traffic twice. This prototype does not merge sensor records into individual flows. Tune thresholds using representative lab data. Alerts are stored idempotently by deterministic ID; the dashboard reports stored alerts, not total events.

For periodic ingestion, add `--watch 30` to a command with input files. It rereads the complete files every 30 seconds, preserving window context and analyst reviews. A health record reports the last replay result and time; an old timestamp can indicate a stopped process. Invalid or partially written JSON causes that cycle to fail and retry on the next cycle. This simple approach is intended for small lab logs: it does not handle rotation or retain earlier files automatically, and its memory and processing costs grow with input size. Stop with Ctrl+C. The dashboard groups alerts and lets analysts save statuses and notes locally in SQLite.

## Evaluation

The evaluation command accepts JSONL records with `case_id`, boolean `malicious`, boolean `alert`, optional `category`, and optional `latency_seconds` for detected malicious cases. Each case must represent the same predefined unit of observation for both ground truth and detection, such as one labeled host/time window. Match alerts to cases independently before preparing this file; the command does not infer matches from the alert database. It reports confusion counts, precision, recall, F1, false-positive rate, category detection rates, alerting case count, and mean supplied detection latency. Undefined ratios are `null`. The bundled records demonstrate formatting only and are not an accuracy claim. Use a separate labeled dataset and document matching rules to obtain meaningful results.

`examples/lab-zeek.jsonl` is synthetic telemetry containing one normal host and a host that contacts ten ports within one minute. `examples/lab-labels.jsonl` records expected results per source host for that minute, using the default rules; scan latency is measured from the first connection. Run `python -m src --zeek examples/lab-zeek.jsonl --db lab.db` and select that database and label file in the dashboard. These tiny hand-labeled examples are for exercising the workflow, not estimating real-world accuracy. The authentication example supplies a separate synthetic failure case.
