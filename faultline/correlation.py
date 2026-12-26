"""Group related events with explainable rules. A link is not proof of cause."""
import re
from collections import defaultdict
import networkx as nx


def correlate(events, flagged_ids=()):
    """Return (clusters, links). Links are (id_a, id_b, reason)."""
    picked = sorted((e for e in events if e.timestamp and
                     (e.severity in ("WARN", "ERROR", "CRITICAL") or e.event_id in flagged_ids)),
                    key=lambda e: e.timestamp)
    groups = defaultdict(list)
    for e in picked:
        if e.trace_id:
            groups[("same trace ID", e.trace_id, 300)].append(e)
        if e.service != "unknown":
            groups[("same service", e.service, 60)].append(e)
        if e.host:
            groups[("same host", e.host, 60)].append(e)
        groups[("same message pattern", re.sub(r"\d+", "#", e.message.lower()), 300)].append(e)
    links = []
    for (rule, value, window), members in groups.items():
        for a, b in zip(members, members[1:]):
            gap = (b.timestamp - a.timestamp).total_seconds()
            if gap <= window:
                label = rule if rule == "same message pattern" else f"{rule} {value}"
                links.append((a.event_id, b.event_id, f"{label}, {gap:.0f}s apart"))
    graph = nx.Graph((a, b) for a, b, _ in links)
    order = {e.event_id: i for i, e in enumerate(picked)}
    clusters = [sorted(c, key=order.get) for c in nx.connected_components(graph)]
    return sorted(clusters, key=lambda c: order[c[0]]), links
