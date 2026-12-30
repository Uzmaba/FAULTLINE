"""One redacted evidence packet shared by reports and the AI investigator."""
import hashlib, re
from collections import Counter
from datetime import datetime, timezone
from faultline.anomaly import detect
from faultline.code_index import redact
from faultline.graph_analysis import service_graph
from faultline.investigation import investigate

EXTRA = [(re.compile(r"(?i)(bearer\s+)[\w.~+/=-]+"), r"\1[REDACTED]"),
         (re.compile(r"\b(?:sk-[\w-]{10,}|AKIA[0-9A-Z]{16}|eyJ[\w-]+\.[\w-]+\.[\w-]+)"), "[REDACTED]"),
         (re.compile(r"(?i)((?:api_?key|secret|password|passwd|token)=)(?!\[)[^\s,;&\"']+"), r"\1[REDACTED]"),
         (re.compile(r"[\w.+-]+@[\w-]+\.[\w.]+"), "[EMAIL]")]


def scrub(text: str) -> str:
    text = redact(text)
    for pattern, replacement in EXTRA:
        text = pattern.sub(replacement, text)
    return text


def build_packet(events, code_index=None) -> dict:
    result = detect(events)
    by_id = {e.event_id: e for e in events}

    def line(i):
        e = by_id[i]
        when = e.timestamp.isoformat() if e.timestamp else "no timestamp"
        return dict(id=i, time=when, severity=e.severity, service=scrub(e.service), message=scrub(e.message)[:300])

    flagged = result.table[result.table.flagged]
    timed = [i for i in flagged.event_id if by_id[i].timestamp]
    first = min(timed, key=lambda i: by_id[i].timestamp, default=None)
    errors = Counter(scrub(e.service) for e in events if e.severity in ("ERROR", "CRITICAL"))
    hypotheses = investigate(events, code_index)
    for h in hypotheses:
        h["code"] = [{**c, "text": scrub(c["text"])} for c in h["code"]]
    important = sorted((e for e in events if e.timestamp and (e.severity in ("WARN", "ERROR", "CRITICAL")
                        or e.event_id in set(timed))), key=lambda e: e.timestamp)
    return dict(
        incident_id="INC-" + hashlib.sha256("\n".join(e.raw for e in events).encode()).hexdigest()[:8],
        analysis_date=datetime.now(timezone.utc).isoformat(timespec="seconds"),
        files=sorted({scrub(e.source) for e in events}),
        stats=dict(events=len(events), unparsed=sum(not e.parsed for e in events),
                   duplicates=sum(e.duplicate for e in events), flagged=len(flagged), method=result.method),
        first_unusual=line(first) if first else None,
        errors_by_service=dict(errors.most_common()),
        anomalies=[line(i) for i in flagged.event_id[:20]],
        timeline=[line(e.event_id) for e in important[:100]],
        dependencies=[dict(source=scrub(a), target=scrub(b), kind=d["kind"])
                      for a, b, d in service_graph(events).edges(data=True)],
        hypotheses=hypotheses,
        limitations=["Anomaly scores are rankings, not probabilities.",
                     "Hypotheses come from fixed rules and are not confirmed causes.",
                     "Lists are capped: 20 anomalies and 100 timeline events."])
