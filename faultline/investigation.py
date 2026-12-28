"""Evidence-based hypotheses from fixed, readable rules. No LLM."""
import re
from faultline.graph_analysis import service_graph

BAD = ("ERROR", "CRITICAL")
CATEGORIES = {
    "connectivity": (r"timeout|timed out|connection|refused|pool|unreachable",
                     ["Check that the service is available", "Review connection-pool metrics",
                      "Check recent network or configuration changes"]),
    "resource exhaustion": (r"out of memory|memory|disk|no space|cpu|too many",
                            ["Review memory, disk and CPU metrics", "Check for recent traffic growth"]),
    "access": (r"denied|unauthorized|forbidden|expired|certificate",
               ["Check credentials, permissions and certificate dates"]),
}


def valid_ids(ids, events) -> list[str]:
    """Drop references to events that do not exist."""
    known = {e.event_id for e in events}
    return [i for i in dict.fromkeys(ids) if i in known]


def _category(errors):
    text = " ".join(e.message.lower() for e in errors)
    counts = {name: len(re.findall(rule, text)) for name, (rule, _) in CATEGORIES.items()}
    best = max(counts, key=counts.get)
    if counts[best]:
        return best, CATEGORIES[best][1]
    return "application error", ["Read the stack traces and check recent deployments"]


def investigate(events, code_index=None) -> list[dict]:
    """Rank services as possible origins of the incident. An empty list means too little evidence."""
    errors, seen = {}, set()
    for e in sorted((e for e in events if e.timestamp), key=lambda e: e.timestamp):
        if e.severity in BAD and e.service != "unknown" and e.raw not in seen:
            errors.setdefault(e.service, []).append(e)
            seen.add(e.raw)
    if not errors:
        return []
    earliest = min(errors, key=lambda s: errors[s][0].timestamp)
    graph = service_graph(events)
    results = []
    for service, own in errors.items():
        first = own[0]
        score, support, against = 0, [], []
        if service == earliest:
            score += 2
            support.append((f"Has the earliest timestamped error ({first.event_id})", [first.event_id]))
        later = [e.event_id for s, items in errors.items() if s != service for e in items
                 if any(e.trace_id and e.trace_id == o.trace_id and e.timestamp > o.timestamp for o in own)]
        if later:
            score += 2
            support.append(("Errors in other services follow on the same trace", later))
        mentions = [i for a, b, d in graph.edges(data=True) if b == service
                    and d["kind"].startswith("inferred") for i in d["events"]]
        if mentions:
            score += 1
            support.append(("Named in messages from other services", mentions))
        if len(own) >= 3:
            score += 1
            support.append((f"Logged {len(own)} distinct errors", [e.event_id for e in own]))
        for other in graph.successors(service) if service in graph else []:
            if (other in errors and graph[service][other]["kind"].startswith("inferred")
                    and errors[other][0].timestamp < first.timestamp):
                score -= 2
                against.append((f"Its messages name {other}, which failed earlier",
                                graph[service][other]["events"]))
        if score < 3 and service != earliest:
            confidence = "Low"
        else:
            confidence = "Medium" if score >= 4 else "Low"
        kind, checks = _category(own)
        code = code_index.search(f"{service} {kind} {first.message}", 2) if code_index else []
        clean = lambda items: [(text, valid_ids(ids, events)) for text, ids in items]
        results.append(dict(title=f"Possible {kind}{'' if kind == 'application error' else ' issue'} in {service}", confidence=confidence,
                            score=score, support=clean(support), against=clean(against),
                            checks=checks, code=code))
    return sorted(results, key=lambda r: -r["score"])
