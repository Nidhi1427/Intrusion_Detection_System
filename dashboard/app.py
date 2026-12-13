import sqlite3
from contextlib import closing
from pathlib import Path

import pandas as pd
import streamlit as st

st.set_page_config(page_title="Network IDS", layout="wide")
st.title("Network intrusion detection")
st.caption("Alerts identify suspicious activity and do not confirm compromise.")
path = st.sidebar.text_input("SQLite database", "alerts.db")
if not Path(path).is_file():
    st.info("Run the ingestion command first to create the alerts database.")
    st.stop()
try:
    with closing(sqlite3.connect(f"file:{Path(path).resolve().as_posix()}?mode=ro", uri=True)) as db:
        frame = pd.read_sql_query("SELECT * FROM alerts ORDER BY timestamp DESC", db)
except Exception as exc:
    st.error(f"Could not read alerts: {exc}")
    st.stop()
if frame.empty:
    st.info("No alerts recorded.")
    st.stop()
severity = st.sidebar.multiselect("Severity", sorted(frame.severity.unique()), default=sorted(frame.severity.unique()))
frame = frame[frame.severity.isin(severity)]
a, b, c = st.columns(3)
a.metric("Alerts", len(frame))
b.metric("Suspicious source hosts", frame.source_ip.nunique())
c.metric("High or critical", frame.severity.isin(["HIGH", "CRITICAL"]).sum())
st.subheader("Alerts")
st.dataframe(frame, use_container_width=True, hide_index=True)
left, right = st.columns(2)
with left:
    st.subheader("Severity distribution")
    st.bar_chart(frame.severity.value_counts())
with right:
    st.subheader("Alerts by source")
    st.bar_chart(frame.source_ip.dropna().value_counts().head(10))
