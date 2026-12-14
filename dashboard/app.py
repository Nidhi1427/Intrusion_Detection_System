import json
import sqlite3
import sys
from contextlib import closing
from pathlib import Path

import pandas as pd
import streamlit as st

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from src.evaluation import evaluate
from src.pipeline import read_json_lines, update_alert

st.set_page_config(page_title="Network IDS", layout="wide")
st.title("Network intrusion detection")
st.caption("Alerts indicate suspicious activity; they do not confirm compromise. Timestamps are UTC.")
path = st.sidebar.text_input("SQLite database", "alerts.db")
if not Path(path).is_file():
    st.info("Run the ingestion command first to create the alerts database.")
    st.stop()
try:
    with closing(sqlite3.connect(Path(path).resolve().as_uri() + "?mode=ro", uri=True)) as db:
        frame = pd.read_sql_query("SELECT * FROM alerts ORDER BY timestamp DESC", db)
        tables = {r[0] for r in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        health = db.execute("SELECT checked_at, state, message FROM sensor_health WHERE id=1").fetchone() if "sensor_health" in tables else None
        reviews = dict(db.execute("SELECT alert_id, notes FROM reviews")) if "reviews" in tables else {}
except Exception as exc:
    st.error(f"Could not read alerts: {exc}")
    st.stop()
st.sidebar.caption(f"Last replay: {health[0]} — {health[1]}: {health[2]}" if health else "No monitoring health record. Offline ingestion may still be available.")
severities = ["CRITICAL", "HIGH", "MEDIUM", "LOW"]
selected = st.sidebar.multiselect("Severity", severities, default=severities)
category = st.sidebar.multiselect("Category", sorted(frame.category.dropna().unique()), default=sorted(frame.category.dropna().unique()))
src = st.sidebar.text_input("Source IP contains")
dst = st.sidebar.text_input("Destination IP contains")
frame["time"] = pd.to_datetime(frame.timestamp, utc=True, errors="coerce")
if not frame.empty and frame.time.notna().any():
    limits = (frame.time.min().date(), frame.time.max().date())
    dates = st.sidebar.date_input("Date range (UTC)", value=limits, min_value=limits[0], max_value=limits[1])
else:
    dates = ()
frame = frame[frame.severity.isin(selected) & frame.category.isin(category)]
frame = frame[frame.source_ip.fillna("").str.contains(src, case=False, regex=False) & frame.destination_ip.fillna("").str.contains(dst, case=False, regex=False)]
if len(dates) == 2:
    frame = frame[(frame.time.dt.date >= dates[0]) & (frame.time.dt.date <= dates[1])]
a, b, c = st.columns(3)
a.metric("Alerts", len(frame))
b.metric("Suspicious source hosts", frame.source_ip.nunique())
c.metric("High or critical", int(frame.severity.isin(["HIGH", "CRITICAL"]).sum()))
if frame.empty:
    st.info("No alerts match the selected filters.")
else:
    st.subheader("Alerts")
    st.dataframe(frame.drop(columns="time"), use_container_width=True, hide_index=True)
    st.subheader("Alert timeline (UTC)")
    st.bar_chart(frame.set_index("time").resample("1h").size())
    left, right = st.columns(2)
    with left:
        st.subheader("Severity distribution")
        st.bar_chart(frame.severity.value_counts().reindex(severities, fill_value=0))
    with right:
        st.subheader("Alerts by source")
        st.bar_chart(frame.source_ip.dropna().value_counts().head(10))
    st.subheader("Repeated alert groups")
    groups = frame.groupby(["rule_name", "source_ip", "destination_ip"], dropna=False).size().reset_index(name="count")
    st.dataframe(groups.sort_values("count", ascending=False), hide_index=True)
    st.subheader("Review an alert")
    alert_id = st.selectbox("Alert", frame.alert_id.tolist(), format_func=lambda x: f"{x} — {frame.loc[frame.alert_id == x, 'rule_name'].iloc[0]}")
    statuses = ["NEW", "INVESTIGATING", "RESOLVED", "FALSE POSITIVE"]
    current = frame.loc[frame.alert_id == alert_id, "status"].iloc[0]
    with st.form("review"):
        status = st.selectbox("Status", statuses, index=statuses.index(current) if current in statuses else 0)
        notes = st.text_area("Analyst notes", value=reviews.get(alert_id, ""))
        if st.form_submit_button("Save review"):
            update_alert(path, alert_id, status, notes)
            st.rerun()

st.subheader("Labeled evaluation")
evaluation_path = st.text_input("Evaluation JSONL file", "examples/evaluation.jsonl")
st.caption("Cases must be independently matched to alerts. The bundled example is illustrative, not an accuracy claim.")
try:
    cases = list(read_json_lines(evaluation_path))
    result = evaluate(cases)
    st.write(f"Dataset: {evaluation_path} • {len(cases)} cases")
    st.dataframe(pd.DataFrame([[result['tp'], result['fn']], [result['fp'], result['tn']]], index=["Actual malicious", "Actual normal"], columns=["Alert", "No alert"]))
    st.json({k: result[k] for k in ("precision", "recall", "f1", "false_positive_rate", "mean_latency_seconds", "detection_rate_by_category")})
except (OSError, ValueError, KeyError, json.JSONDecodeError) as exc:
    st.warning(f"Cannot load evaluation: {exc}")
