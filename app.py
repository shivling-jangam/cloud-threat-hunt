import json
from pathlib import Path

import pandas as pd
import streamlit as st

st.set_page_config(page_title="Cloud Threat Hunt", page_icon="☁️", layout="wide")
BASE = Path(__file__).parent
RES = BASE / "results"

if not (RES / "summary.json").exists():
    st.error("results/summary.json not found. Run: python hunt.py --sample")
    st.stop()

summary = json.loads((RES / "summary.json").read_text(encoding="utf-8"))
hunts = json.loads((RES / "hunt_results.json").read_text(encoding="utf-8"))
fpath = BASE / "findings.json"
findings = json.loads(fpath.read_text(encoding="utf-8")) if fpath.exists() else {"case": {}, "hunts": {}}
case = findings.get("case", {})


def clean(v, default):
    return default if (not v or "FILL IN" in v) else v


def verdict(i):
    return clean(findings.get("hunts", {}).get(i, {}).get("verdict"), "Not reviewed")


def notes(i):
    return clean(findings.get("hunts", {}).get(i, {}).get("notes"), "No analyst notes yet.")


st.title("☁️ Cloud Threat Hunt: AWS CloudTrail")
st.caption(f"Analyst: {case.get('analyst', 'n/a')}  |  Data: {summary['data_source']}  |  Generated: {summary['generated_at']}")

if summary["data_source"].upper().startswith("SYNTHETIC"):
    st.error("This dashboard shows SYNTHETIC sample data, not real findings.")
if "FILL IN" in json.dumps(findings):
    st.warning("Some analyst verdicts or notes are still placeholders (FILL IN). Edit findings.json.")

tab_over, tab_hunts, tab_attack, tab_notes = st.tabs(["Overview", "Hunts", "ATT&CK coverage", "Triage notes"])

with tab_over:
    c1, c2, c3, c4 = st.columns(4)
    c1.metric("Events", f"{summary['total_events']:,}")
    c2.metric("Identities", summary["distinct_identities"])
    c3.metric("Source IPs", summary["distinct_source_ips"])
    c4.metric("Hunts with hits", sum(1 for h in hunts if h["hit_count"]))
    st.write(f"Time range: {summary['first_event']} to {summary['last_event']}")
    st.subheader("Events per day")
    st.bar_chart(pd.Series(summary["events_per_day"], name="events"))
    left, right = st.columns(2)
    with left:
        st.subheader("Top event names")
        st.bar_chart(pd.Series(summary["top_event_names"], name="count"))
    with right:
        st.subheader("Top identities")
        st.dataframe(pd.DataFrame(list(summary["top_identities"].items()), columns=["Identity", "Events"]))
    st.subheader("Top user agents")
    st.dataframe(pd.DataFrame(list(summary["top_user_agents"].items()), columns=["User agent", "Events"]))
    st.caption("Account IDs, access key IDs and the last octet of IPv4 addresses are masked.")

with tab_hunts:
    for h in hunts:
        title = f"{h['id']}: {h['name']}  |  hits: {h['hit_count']}  |  verdict: {verdict(h['id'])}"
        with st.expander(title, expanded=False):
            st.markdown(f"**Hypothesis:** {h['hypothesis']}")
            st.markdown(f"**Logic:** {h['logic']}")
            st.markdown(f"**ATT&CK:** {h['technique']} ({h['technique_name']})")
            st.markdown(f"**Analyst notes:** {notes(h['id'])}")
            if h["hit_count"]:
                st.write(f"First seen {h['first_seen']}, last seen {h['last_seen']}")
                a, b = st.columns(2)
                a.dataframe(pd.DataFrame(list(h["top_identities"].items()), columns=["Identity", "Hits"]))
                b.dataframe(pd.DataFrame(list(h["top_source_ips"].items()), columns=["Source IP", "Hits"]))
                csv = RES / f"hunt_{h['id']}.csv"
                if csv.exists():
                    st.dataframe(pd.read_csv(csv))
            else:
                st.info("No hits for this hunt.")

with tab_attack:
    table = pd.DataFrame([{"Technique": h["technique"], "Name": h["technique_name"], "Hunt": h["id"],
                           "Hits": h["hit_count"], "Verdict": verdict(h["id"])} for h in hunts])
    st.dataframe(table)

with tab_notes:
    st.write("Type triage notes. They are kept only while this page is open.")
    text = st.text_area("Notes", key="notes", height=300)
    st.download_button("Download notes", data=text, file_name="hunt_notes.md", mime="text/markdown")
