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
streamlit run dashboard/app.py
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

Rules in `config/detection_rules.yaml` control the number of failures per source/destination/service, distinct destination ports per source/destination, and connection-volume spikes per source. Windows use event timestamps and the inputs are sorted before processing. Spike baselines use a fixed number of preceding windows, including empty windows, after an initial warm-up; a zero baseline cannot trigger a spike. Connection counts come only from Zeek to avoid counting the same traffic twice. This prototype does not measure packet or byte rates, merge sensor records into individual flows, or monitor live traffic. Tune thresholds using representative lab data. Alerts are stored idempotently by deterministic ID; the dashboard reports stored alerts, not total events.

## Evaluation

The evaluation command accepts JSONL records with `case_id`, boolean `malicious`, boolean `alert`, optional `category`, and optional `latency_seconds` for detected malicious cases. Each case must represent the same predefined unit of observation for both ground truth and detection, such as one labeled host/time window. Match alerts to cases independently before preparing this file; the command does not infer matches from the alert database. It reports confusion counts, precision, recall, F1, false-positive rate, category detection rates, alerting case count, and mean supplied detection latency. Undefined ratios are `null`. The bundled records demonstrate formatting only and are not an accuracy claim. Use a separate labeled dataset and document matching rules to obtain meaningful results.
