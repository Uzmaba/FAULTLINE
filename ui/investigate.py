import math
import plotly.express as px
import plotly.graph_objects as go
import streamlit as st
from faultline.anomaly import detect
from faultline.code_index import CodeIndex, read_zip
from faultline.correlation import correlate
from faultline.graph_analysis import service_graph
from faultline.investigation import investigate
from ui.components import empty_state
from ui.theme import COLORS
from ui.views import frame

CLEAR = dict(paper_bgcolor="rgba(0,0,0,0)", plot_bgcolor="rgba(0,0,0,0)")


def incident(events):
    st.title("Incident investigation")
    if not events:
        empty_state("No events yet", "Load a log file from the sidebar.")
        return
    table = detect(events).table
    flagged = set(table[table.flagged].event_id)
    clusters, links = correlate(events, flagged)
    by_id = {e.event_id: e for e in events}
    first = min((by_id[i] for i in flagged if by_id[i].timestamp), key=lambda e: e.timestamp, default=None)
    if first:
        st.info(f"First observed unusual event: {first.event_id} at {first.timestamp:%H:%M:%S} UTC, "
                f"{first.service}: {first.message}")
    hypotheses(events)
    df = frame(events)
    df = df[df.timestamp.notna()].copy()
    st.caption(f"{len(events) - len(df)} event(s) without a timestamp are left off the timeline.")
    if df.empty:
        return
    left, right = st.columns(2)
    services = left.multiselect("Service", sorted(df.service.unique()))
    levels = right.multiselect("Severity", sorted(df.severity.unique()))
    low, high = df.timestamp.min().to_pydatetime(), df.timestamp.max().to_pydatetime()
    if low < high:
        start, end = st.slider("Time range (UTC)", low, high, (low, high), format="HH:mm:ss")
        df = df[df.timestamp.between(start, end)]
    if services:
        df = df[df.service.isin(services)]
    if levels:
        df = df[df.severity.isin(levels)]
    df["anomaly"] = df.event_id.isin(flagged)
    fig = px.scatter(df, x="timestamp", y="service", color="severity", symbol="anomaly",
                     symbol_map={True: "diamond", False: "circle"}, color_discrete_map=COLORS,
                     hover_data=["event_id", "message"])
    fig.update_traces(marker_size=11)
    fig.update_layout(height=360, **CLEAR)
    st.plotly_chart(fig, use_container_width=True)
    st.subheader("Related event groups")
    st.caption("Groups show association by trace, service, host or message. They do not prove cause.")
    for number, cluster in enumerate(clusters, 1):
        with st.expander(f"Group {number}: {len(cluster)} events, starting {cluster[0]}"):
            for i in cluster:
                e = by_id[i]
                st.text(f"{i}  {e.timestamp:%H:%M:%S}  {e.severity}  {e.service}: {e.message}")
            st.markdown("**Why they are connected**")
            members = set(cluster)
            for a, b, reason in links:
                if a in members:
                    st.text(f"{a} and {b}: {reason}")


def service_map(events):
    st.title("Service map")
    graph = service_graph(events)
    if not graph:
        empty_state("No services found", "Load logs that name their services.")
        return
    names = list(graph)
    pos = {n: (math.cos(2 * math.pi * i / len(names)), math.sin(2 * math.pi * i / len(names)))
           for i, n in enumerate(names)}
    fig = go.Figure()
    for a, b, data in graph.edges(data=True):
        fig.add_annotation(x=pos[b][0], y=pos[b][1], ax=pos[a][0], ay=pos[a][1], xref="x", yref="y",
                           axref="x", ayref="y", text="", showarrow=True, arrowhead=3, standoff=22,
                           startstandoff=22, arrowcolor="#22D3EE" if data["kind"].startswith("observed") else "#8E9BB5")
    fig.add_scatter(x=[pos[n][0] for n in names], y=[pos[n][1] for n in names], mode="markers+text",
                    text=[f"{n}<br>{graph.nodes[n]['errors']} errors" for n in names],
                    textposition="bottom center", hoverinfo="text",
                    marker=dict(size=34, color=["#FB7185" if graph.nodes[n]["errors"] else "#3B82F6" for n in names]))
    fig.update_xaxes(visible=False, range=[-1.6, 1.6])
    fig.update_yaxes(visible=False, range=[-1.6, 1.4])
    fig.update_layout(height=460, showlegend=False, **CLEAR)
    st.plotly_chart(fig, use_container_width=True)
    st.caption("Cyan: seen in a shared trace. Grey: inferred from a service named in a message. "
               "Red nodes logged errors.")
    for a, b, data in graph.edges(data=True):
        st.text(f"{a} -> {b}: {data['kind']} ({', '.join(data['events'][:5])})")


def hypotheses(events):
    st.subheader("Root-cause hypotheses")
    st.caption("Possible explanations from log rules, not confirmed causes. Confidence stops at Medium "
               "because logs alone cannot confirm a cause.")
    results = investigate(events, st.session_state.get("code_index"))
    if not results:
        st.warning("More evidence is required: no timestamped errors from a named service.")
    for rank, r in enumerate(results, 1):
        with st.expander(f"{rank}. {r['title']} (confidence: {r['confidence']})", expanded=rank == 1):
            for heading, items in (("Supporting evidence", r["support"]), ("Counter-evidence", r["against"])):
                if items:
                    st.markdown(f"**{heading}**")
                    for text, ids in items:
                        st.text(f"- {text}: {', '.join(ids)}")
            st.markdown("**Verify next**")
            for check in r["checks"]:
                st.text(f"- {check}")
            for c in r["code"]:
                st.text(f"Related text match: {c['path']} lines {c['start']}-{c['end']} (score {c['score']:.2f})")
                st.code(c["text"], language=None)


def source_search(events):
    st.title("Source code search")
    file = st.file_uploader("Upload a source ZIP", type=["zip"])
    if file:
        try:
            st.session_state.code_index = CodeIndex(read_zip(file.getvalue()))
        except ValueError as error:
            st.session_state.pop("code_index", None)
            st.error(str(error))
            return
    index = st.session_state.get("code_index")
    if not index:
        empty_state("No source loaded", "Upload a ZIP. Try data/sample_source.zip.")
        return
    if st.button("Remove loaded source", on_click=lambda: st.session_state.pop("code_index", None),
                 disabled=bool(file), help="To replace an upload, clear it in the uploader first."):
        return
    query = st.text_input("Search the code", "database connection timeout")
    results = index.search(query)
    if query and not results:
        st.warning("No matching snippet. Try words that appear in the code.")
    for r in results:
        st.markdown(f"**Score {r['score']:.2f}**, matched: {', '.join(r['terms'])}")
        st.text(f"{r['path']} lines {r['start']}-{r['end']}")
        st.code(r["text"], language=None)
