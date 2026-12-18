import pandas as pd
import streamlit as st
import json
from pathlib import Path
from exports import blocklist, pdf_report
from score import enrich
from sources import KEYS, get_key

st.set_page_config(page_title="CTI IOC Analyzer", layout="wide")
st.title("CTI Dashboard: IOC Enrichment and Analysis")
live_ok = any(get_key(k) for k in KEYS)
demo = st.sidebar.radio("Mode", ["Demo (sample data)", "Live"] if live_ok else ["Demo (sample data)"]).startswith("Demo")
if demo: st.error("DEMO MODE: sample data, no API calls.")
st.sidebar.caption("Enrichment and analysis tool, not a threat intelligence platform. Use public or sample indicators only.")

def run(lines):
    rows, bad = [], []
    for ln in lines:
        try: rows.append(enrich(ln, demo))
        except ValueError as e: bad.append((ln, str(e)))
    return rows, bad

def show(rows, bad, key):
    for ln, why in bad: st.warning(f"Rejected {ln!r}: {why}")
    if not rows: return
    st.dataframe(pd.DataFrame([{"IOC": r["value"], "Type": r["type"], "Verdict": r["score"]["verdict"],
        "Why": r["score"]["why"], "ATT&CK": ", ".join(r["attack"])} for r in rows]), width="stretch", hide_index=True)
    for r in rows:
        with st.expander(f'{r["value"]}: {r["score"]["verdict"]}'):
            st.dataframe(pd.DataFrame(r["results"]).drop(columns=["tags"]), width="stretch", hide_index=True)
    c1, c2 = st.columns(2)
    c1.download_button("Defanged blocklist", blocklist(rows), "blocklist.txt", key=key + "b")
    c2.download_button("PDF report", pdf_report(rows, demo=demo), "ioc-report.pdf", key=key + "p")

t1, t2, t3 = st.tabs(["Analyze", "Case view", "Method"])
with t1:
    txt = st.text_area("One IOC per line (defanged input is fine)", "203.0.113.10\nevil-login[.]example.com\n8.8.8.8\n10.0.0.5")
    if st.button("Enrich"):
        show(*run([x for x in txt.splitlines() if x.strip()]), "a")
with t2:
    case = json.loads(Path("data/case.json").read_text())
    st.subheader(case["name"]); st.caption(case["note"])
    show(*run(case["iocs"]), "c")
with t3:
    st.markdown(Path("README.md").read_text().split("## Scoring method")[1].split("## ")[0])
