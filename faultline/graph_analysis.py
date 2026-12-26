"""Service relationships supported by the logs only."""
import re
from collections import defaultdict
import networkx as nx


def service_graph(events) -> nx.DiGraph:
    graph = nx.DiGraph()
    services = {e.service for e in events} - {"unknown"}
    for name in sorted(services):
        errors = sum(e.service == name and e.severity in ("ERROR", "CRITICAL") for e in events)
        graph.add_node(name, errors=errors)

    def add(a, b, kind, event_id):
        if not graph.has_edge(a, b):
            graph.add_edge(a, b, kind=kind, events=[])
        graph[a][b]["events"].append(event_id)

    traces = defaultdict(list)
    for e in events:
        if e.service == "unknown":
            continue
        if e.trace_id and e.timestamp:
            traces[e.trace_id].append(e)
        for other in services - {e.service}:
            if re.search(rf"(?<![\w-]){re.escape(other)}(?![\w-])", e.message, re.I):
                add(e.service, other, "inferred: named in message", e.event_id)
    for members in traces.values():
        members.sort(key=lambda e: e.timestamp)
        for a, b in zip(members, members[1:]):
            linked = graph.has_edge(a.service, b.service) or graph.has_edge(b.service, a.service)
            if a.service != b.service and not linked:
                add(a.service, b.service, "observed: shared trace (arrow is time order)", b.event_id)
    return graph
