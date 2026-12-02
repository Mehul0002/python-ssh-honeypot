#!/usr/bin/env python3
"""
Streamlit dashboard for the SSH honeypot.
Run with:  streamlit run dashboard.py
"""

import json
import os

import pandas as pd
import streamlit as st

LOG_FILE = os.path.join("logs", "attacks.jsonl")

st.set_page_config(page_title="SSH Honeypot Dashboard", layout="wide")
st.title("SSH Honeypot Dashboard")


@st.cache_data(ttl=5)
def load_events(path):
    if not os.path.exists(path):
        return pd.DataFrame()

    rows = []
    with open(path, encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            try:
                rows.append(json.loads(line))
            except json.JSONDecodeError:
                continue

    df = pd.DataFrame(rows)
    if not df.empty:
        df["timestamp"] = pd.to_datetime(df["timestamp"], utc=True)
    return df


def top_table(series, label):
    counts = (
        series.value_counts()
        .head(10)
        .rename_axis(label)
        .reset_index(name="count")
    )
    st.dataframe(counts, hide_index=True)


with st.sidebar:
    st.header("Controls")
    if st.button("Refresh data"):
        st.cache_data.clear()
        st.rerun()
    st.caption(f"Reading from: `{LOG_FILE}`")

df = load_events(LOG_FILE)

if df.empty:
    st.info(
        "No events yet. Start the honeypot with `python honeypot.py`, "
        "then run `python attack_simulator.py` in another terminal."
    )
    st.stop()

logins = df[df["event"] == "login_attempt"]
connections = df[df["event"] == "connection"]

col1, col2, col3, col4 = st.columns(4)
col1.metric("Connections", len(connections))
col2.metric("Login attempts", len(logins))
col3.metric("Unique attacker IPs", logins["src_ip"].nunique() if not logins.empty else 0)
col4.metric("Unique usernames", logins["username"].nunique() if not logins.empty else 0)

st.subheader("Login attempts over time (per minute)")
if not logins.empty:
    per_minute = logins.groupby(logins["timestamp"].dt.floor("min")).size().rename("attempts")
    st.line_chart(per_minute)
else:
    st.write("No login attempts yet.")

left, right = st.columns(2)
with left:
    st.subheader("Top attacker IPs")
    if not logins.empty:
        top_table(logins["src_ip"], "IP address")
with right:
    st.subheader("Top usernames tried")
    if not logins.empty:
        top_table(logins["username"], "Username")

left2, right2 = st.columns(2)
with left2:
    st.subheader("Top passwords tried")
    if not logins.empty:
        top_table(logins["password"], "Password")
with right2:
    st.subheader("Top client SSH versions")
    if "client_version" in df.columns and df["client_version"].notna().any():
        top_table(df["client_version"].dropna(), "Client version")

st.subheader("Recent events")
columns = [c for c in ["timestamp", "event", "src_ip", "username", "password", "client_version"] if c in df.columns]
recent = df.sort_values("timestamp", ascending=False)[columns].head(200)
st.dataframe(recent, hide_index=True)

if not logins.empty:
    st.download_button(
        "Download login attempts as CSV",
        data=logins.to_csv(index=False),
        file_name="login_attempts.csv",
        mime="text/csv",
    )
