from pathlib import Path
import streamlit as st
from faultline.parser import parse_log
from ui import assistant, investigate, views
from ui.components import topbar
from ui.theme import apply_theme

st.set_page_config(page_title="FAULTLINE", page_icon="⚡", layout="wide")
apply_theme()

PAGES = {"Overview": "dashboard", "Incident investigation": "troubleshoot", "Log explorer": "list",
         "Anomaly detection": "monitoring", "Service map": "hub", "Source code search": "code",
         "AI investigator": "forum", "Reports": "description", "Settings": "settings"}
state = st.session_state


def load(name: str, content: bytes, label: str):
    try:
        state.events, state.dataset, state.error = parse_log(name, content), label, None
    except ValueError as error:
        state.events, state.dataset, state.error = [], None, str(error)


def on_upload():
    file = state.upload
    if file:
        load(file.name, file.getvalue(), file.name)


def on_demo():
    path = Path(__file__).parent / "data" / "sample_logs" / "incident.log"
    load(path.name, path.read_bytes(), "synthetic demo data")


with st.sidebar:
    page = st.radio("Navigate", list(PAGES), format_func=lambda p: f":material/{PAGES[p]}: {p}")
    st.divider()
    st.file_uploader("Upload a log file", type=["log", "txt", "csv"], key="upload", on_change=on_upload)
    st.button("Load synthetic demo", on_click=on_demo, use_container_width=True)

events = state.get("events", [])
topbar(state.get("dataset"))
if state.get("error"):
    st.error(state.error)
elif events:
    st.success(f"Loaded {len(events):,} records.")

if page == "Overview":
    views.overview(events)
elif page == "Log explorer":
    views.explorer(events)
elif page == "Anomaly detection":
    views.anomalies(events)
elif page == "Incident investigation":
    investigate.incident(events)
elif page == "Service map":
    investigate.service_map(events)
elif page == "Source code search":
    investigate.source_search(events)
elif page == "AI investigator":
    assistant.chat(events)
elif page == "Reports":
    assistant.reports(events)
elif page == "Settings":
    views.settings(events)
else:
    views.later(page)
