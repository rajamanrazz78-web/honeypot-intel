import os, sqlite3
import pandas as pd
import streamlit as st

st.set_page_config(page_title="Honeypot Intel", layout="wide")
st.title("Honeypot Threat Intelligence")
try:
    db = sqlite3.connect(os.getenv("DB", "data/db/events.db"))
    df = pd.read_sql("SELECT * FROM events", db)
except Exception:
    df = pd.DataFrame()
if df.empty:
    st.info("No events yet. Refresh after some traffic arrives.")
    st.stop()

df["time"] = pd.to_datetime(df["time"], utc=True, format="ISO8601")
source = st.sidebar.multiselect("Source", ["web", "ssh"], ["web", "ssh"])
df = df[df.source.isin(source)]
st.sidebar.button("Refresh")

a, b, c = st.columns(3)
a.metric("Events", len(df))
b.metric("Unique IPs", df.ip.nunique())
c.metric("Countries", df.country[df.country != "Unknown"].nunique())
st.subheader("Events per hour")
st.line_chart(df.set_index("time").resample("1h").size())

panels = [("Top IPs", "ip"), ("Countries", "country"), ("Networks", "org"),
          ("Event types", "kind"), ("Usernames", "username"), ("Passwords", "password")]
cols = st.columns(3)
for i, (title, field) in enumerate(panels):
    with cols[i % 3]:
        st.subheader(title)
        st.dataframe(df[field].value_counts().head(10))

st.subheader("Latest events")
st.dataframe(df.sort_values("time", ascending=False).head(200), hide_index=True)
