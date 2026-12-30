from html import escape
import streamlit as st
from faultline.evidence import build_packet
from faultline.llm_client import ask_llm, configured, fallback
from faultline.reporting import to_json, to_markdown
from ui.components import empty_state

QUESTIONS = ["What was the first unusual event?", "Which service generated the most errors?",
             "What evidence supports the leading hypothesis?", "Which code snippets are relevant?",
             "What should I investigate next?"]


def packet_for(events):
    return build_packet(events, st.session_state.get("code_index"))


def chat(events):
    st.title("AI investigator")
    if not events:
        empty_state("No events yet", "Load a log file from the sidebar.")
        return
    packet = packet_for(events)
    if st.session_state.get("chat_id") != packet["incident_id"]:
        st.session_state.chat_id, st.session_state.chat = packet["incident_id"], []
    use_ai = st.toggle("Send redacted evidence to the AI provider", value=False, disabled=not configured())
    if not configured():
        st.info("No AI provider is configured. Answers come from built-in rules.")
    picked = st.selectbox("Suggested questions", QUESTIONS, index=None)
    asked = st.button("Ask this", disabled=not picked)
    typed = st.chat_input("Ask about this incident")
    question = typed or (picked if asked else None)
    if question:
        label, answer = "Rule-based answer", None
        if use_ai:
            try:
                with st.spinner("Asking the provider"):
                    answer, label = ask_llm(question, packet), "AI-generated hypothesis, verify it"
            except (OSError, ValueError, KeyError, IndexError, TypeError) as error:
                st.error(f"The AI request failed ({type(error).__name__}). Showing the rule-based answer.")
        st.session_state.chat.append((question, label, answer or fallback(question, packet)))
    for q, label, answer in st.session_state.chat:
        st.chat_message("user").markdown(escape(q))
        with st.chat_message("assistant"):
            st.caption(label)
            st.markdown(f"<div>{escape(answer).replace(chr(10), '<br>')}</div>", unsafe_allow_html=True)


def reports(events):
    st.title("Reports")
    saved = st.session_state.setdefault("reports", [])
    if events and st.button("Generate report", type="primary"):
        saved.insert(0, packet_for(events))
    if not saved:
        empty_state("No reports yet", "Load logs, then generate a report. Reports last for this session.")
    for n, p in enumerate(saved):
        name = p["incident_id"]
        st.subheader(name)
        st.caption(f"{p['analysis_date']}, {p['stats']['events']} events")
        left, right = st.columns(2)
        left.download_button("Download Markdown", to_markdown(p), f"{name}.md", key=f"md{n}")
        right.download_button("Download JSON", to_json(p), f"{name}.json", key=f"js{n}")
