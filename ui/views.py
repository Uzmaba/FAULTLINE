import pandas as pd
import plotly.express as px
import streamlit as st
from faultline.anomaly import detect
from faultline.features import FEATURES
from ui.components import empty_state, metric_row
from ui.theme import COLORS

LATER = {
         "AI investigator": 5, "Reports": 5}


def frame(events):
    return pd.DataFrame([e.model_dump() for e in events])


def overview(events):
    st.title("Overview")
    if not events:
        metric_row([(n, "—") for n in ("Total events", "Anomalies detected",
                                       "Critical errors", "Services with errors")])
        empty_state("Start with a log file",
                    "Upload a .log, .txt or .csv file in the sidebar, or load the synthetic demo.")
        return
    df = frame(events)
    errors = df[df.severity.isin(["ERROR", "CRITICAL"])]
    metric_row([("Total events", f"{len(df):,}"), ("Anomalies detected", str(detect(events).table.flagged.sum())),
                ("Critical errors", str((df.severity == "CRITICAL").sum())),
                ("Services with errors", str(errors[errors.service != "unknown"].service.nunique()))])
    st.caption(f"Parsing coverage {df.parsed.mean():.0%} · {df.duplicate.sum()} duplicate(s) · "
               f"{df.timestamp.isna().sum()} without timestamp.")
    counts = df.groupby(["service", "severity"]).size().reset_index(name="events")
    fig = px.bar(counts, x="events", y="service", color="severity", orientation="h",
                 color_discrete_map=COLORS, title="Events by service and severity")
    fig.update_layout(paper_bgcolor="rgba(0,0,0,0)", plot_bgcolor="rgba(0,0,0,0)", height=340)
    st.plotly_chart(fig, use_container_width=True)


def explorer(events):
    st.title("Log explorer")
    if not events:
        empty_state("No events yet", "Load a log file from the sidebar.")
        return
    df = frame(events)
    query = st.text_input("Search messages")
    left, right = st.columns(2)
    levels = left.multiselect("Severity", sorted(df.severity.unique()))
    services = right.multiselect("Service", sorted(df.service.unique()))
    df = df.merge(detect(events).table[['event_id', 'flagged']], on='event_id')
    if st.checkbox('Only anomalies'):
        df = df[df.flagged]
    if query:
        df = df[df.message.str.contains(query, case=False, regex=False)]
    if levels:
        df = df[df.severity.isin(levels)]
    if services:
        df = df[df.service.isin(services)]
    st.dataframe(df[["event_id", "timestamp", "severity", "service", "flagged", "message"]],
                 use_container_width=True, hide_index=True)
    if len(df):
        chosen = st.selectbox("Show raw line", df.event_id)
        st.code(df.loc[df.event_id == chosen, "raw"].iloc[0], language=None)


def settings(events):
    st.title("Settings")
    st.write("Upload limit: 10 MB and 100,000 lines. Files stay on this computer; "
             "nothing goes to an AI service unless you switch it on.")


def later(name):
    st.title(name)
    empty_state("Not built yet", f"This page arrives in Phase {LATER[name]}.")


def anomalies(events):
    st.title("Anomaly detection")
    if not events:
        empty_state("No events yet", "Load a log file from the sidebar.")
        return
    result = detect(events)
    table = result.table.merge(frame(events)[["event_id", "severity", "service", "message"]], on="event_id")
    name = "Isolation Forest" if result.method == "isolation_forest" else "Rule fallback"
    metric_row([("Method", name), ("Flagged events", str(table.flagged.sum()))])
    (st.info if name == "Isolation Forest" else st.warning)(result.note)
    st.caption("Scores only rank events. They are not probabilities and do not show a root cause.")
    flagged = table[table.flagged]
    charts = st.columns(2)
    score = px.histogram(table, x="score", color="flagged", title="Score distribution",
                         color_discrete_map={True: "#FB7185", False: "#3B82F6"})
    levels = px.histogram(flagged, x="severity", color="severity", title="Flagged by severity",
                          color_discrete_map=COLORS)
    for column, fig in zip(charts, (score, levels)):
        fig.update_layout(paper_bgcolor="rgba(0,0,0,0)", plot_bgcolor="rgba(0,0,0,0)", height=300)
        column.plotly_chart(fig, use_container_width=True)
    st.subheader("Flagged events, highest score first")
    st.dataframe(flagged[["event_id", "score", "severity", "service", "message", "reason"]],
                 use_container_width=True, hide_index=True)
    with st.expander("What the features mean"):
        for feature, why in FEATURES.items():
            st.write(f"**{feature}**: {why}")
    st.caption("The reason column shows how an event differs from typical values, "
               "not the model's internal calculation.")
