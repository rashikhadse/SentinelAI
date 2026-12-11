"""
app.py - SentinelAI web interface (Streamlit).

Run from the SentinelAI folder:
    streamlit run app.py
It opens in your browser at http://localhost:8501
"""
import json
import sys
from pathlib import Path

import pandas as pd
import streamlit as st

sys.path.insert(0, str(Path(__file__).resolve().parent))
from agents import graph, tools  # noqa: E402
from agents.pipeline import run_investigation  # noqa: E402

st.set_page_config(page_title="SentinelAI", page_icon="🛡️", layout="wide")
st.title("🛡️ SentinelAI")
st.caption("Multi-agent security investigation · all data is simulated")

tab_inv, tab_eval, tab_data = st.tabs(["Investigate", "Evaluation", "Data explorer"])

# ------------------------------------------------------------------ Investigate
with tab_inv:
    alerts = tools.get_alerts()
    mode = st.radio("Start from", ["An alert", "A user and time window"], horizontal=True)
    if mode == "An alert":
        labels = {f"{a['alert_id']} · {a['alert_type']} · {a['severity']} · {a['user_id'] or a['source_ip']}":
                  a["alert_id"] for a in alerts}
        choice = st.selectbox("Alert", list(labels))
        request = {"alert_id": labels[choice]}
    else:
        users = [u["user_id"] for u in tools._query("SELECT user_id FROM users ORDER BY user_id")]
        c1, c2, c3 = st.columns(3)
        user = c1.selectbox("User", users, index=users.index("USR-1007"))
        start = c2.text_input("Start (UTC)", "2026-11-25T00:00:00Z")
        end = c3.text_input("End (UTC)", "2026-11-25T23:59:59Z")
        request = {"user_id": user, "start": start, "end": end}

    if st.button("Run investigation", type="primary"):
        with st.spinner("Agents are investigating..."):
            try:
                st.session_state["final"] = graph.run(request)
            except RuntimeError as e:
                st.session_state["final"] = {"error": f"Setup problem: {e}"}

    final = st.session_state.get("final")
    if final:
        if final.get("error"):
            st.error(final["error"])
        else:
            risk = final["risk"]
            st.info("**Route taken:** " + " → ".join(final["trace"]))
            m1, m2, m3, m4 = st.columns(4)
            m1.metric("Classification", risk["classification"].replace("_", " "))
            m2.metric("Severity", risk["severity"].upper())
            m3.metric("Risk score", risk["score"])
            m4.metric("Review", "PASSED" if final["review"]["passed"] else "NEEDS HUMAN",
                      f"{final['attempts']} attempt(s)")

            left, right = st.columns([3, 2])
            with left:
                st.subheader("📝 Report")
                st.markdown(final["report"])
                if final["review"]["issues"]:
                    st.warning("Reviewer issues:\n\n" + "\n".join(f"- {i}" for i in final["review"]["issues"]))
            with right:
                st.subheader("🧭 Plan")
                for n in final["plan"]["notes"]:
                    st.write("•", n)
                st.subheader("🚨 Alerts")
                st.write(final["alert_analysis"]["hypothesis"])
                if final["alert_analysis"]["alerts"]:
                    st.dataframe(pd.DataFrame(final["alert_analysis"]["alerts"])[
                        ["alert_id", "type", "severity", "mitre"]], hide_index=True)

            with st.expander("📊 Why this risk score"):
                if risk["reasons"]:
                    st.dataframe(pd.DataFrame(risk["reasons"]), hide_index=True)
                else:
                    st.write("No risk factors found.")
            with st.expander("🌐 Threat intelligence (simulated)"):
                if final["threat_intel"]:
                    st.dataframe(pd.DataFrame(final["threat_intel"]), hide_index=True)
                else:
                    st.write("Nothing to check.")
            with st.expander("🔎 Facts and open questions"):
                for f in final["log_report"]["facts"]:
                    st.write(f"- {f['finding']}  `{', '.join(f['evidence_ids'])}`")
                st.markdown("**Open questions**")
                for q in final["log_report"]["questions"] or ["None"]:
                    st.write("- " + q)
            if final.get("response"):
                with st.expander("🛠️ Recommended actions"):
                    st.dataframe(pd.DataFrame(final["response"]), hide_index=True)
            if final.get("knowledge"):
                with st.expander("📚 Knowledge used (RAG)"):
                    for k in final["knowledge"]["playbooks"] + final["knowledge"]["similar_incidents"]:
                        st.write(f"**{k['id']}** · {k['title']} · similarity {k['similarity']}")

# ------------------------------------------------------------------ Evaluation
with tab_eval:
    st.write("Runs the rule-based agents on every scenario and compares them with the answer key. "
             "No Gemini calls, so it is fast and free.")
    if st.button("Run evaluation"):
        key = json.loads((Path(__file__).parent / "evaluation" / "evaluation_ground_truth.json")
                         .read_text(encoding="utf-8"))
        rows = []
        for sc in key["scenarios"]:
            risk = run_investigation(sc["focus_user_id"], *sc["time_window_utc"])["risk"]
            rows.append({"case": sc["scenario_id"], "title": sc["title"],
                         "expected": sc["expected_classification"], "agent": risk["classification"],
                         "class_ok": risk["classification"] == sc["expected_classification"],
                         "severity": risk["severity"],
                         "severity_ok": risk["severity"] in sc["acceptable_severity"]})
        df = pd.DataFrame(rows)
        c1, c2 = st.columns(2)
        c1.metric("Classification accuracy", f"{df['class_ok'].sum()}/{len(df)}")
        c2.metric("Severity within range", f"{df['severity_ok'].sum()}/{len(df)}")
        st.dataframe(df, hide_index=True)

# ------------------------------------------------------------------ Data explorer
with tab_data:
    st.write("Ask the database anything (read-only).")
    sql = st.text_area("SQL", "SELECT alert_id, timestamp, alert_type, severity, user_id "
                              "FROM security_alerts ORDER BY timestamp")
    if st.button("Run query"):
        try:
            st.dataframe(pd.DataFrame(tools._query(sql)), hide_index=True)
        except Exception as e:
            st.error(str(e))