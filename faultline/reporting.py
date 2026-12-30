import json


def to_json(packet) -> str:
    return json.dumps(packet, indent=2)


def to_markdown(p) -> str:
    def event(e):
        return f"    {e['id']}  {e['time']}  {e['severity']}  {e['service']}: {e['message']}"

    s, top = p["stats"], p["hypotheses"][:1]
    out = [f"# Incident report {p['incident_id']}", f"Analysis date: {p['analysis_date']}",
           "## Files and parsing", *[f"    {f}" for f in p["files"]],
           f"{s['events']} events, {s['unparsed']} unparsed, {s['duplicates']} duplicates.",
           "## Executive summary",
           f"{s['flagged']} events flagged ({s['method']}). " +
           (f"Leading hypothesis: {top[0]['title']} (confidence {top[0]['confidence']})." if top
            else "More evidence is required."),
           "## Affected services", *[f"    {k}: {v} errors" for k, v in p["errors_by_service"].items()],
           "## Timeline", *[event(e) for e in p["timeline"]],
           "## Anomaly findings", *[event(e) for e in p["anomalies"]], "## Root-cause hypotheses"]
    for h in p["hypotheses"]:
        out += [f"### {h['title']} (confidence {h['confidence']})"]
        out += [f"    Supports: {t}: {', '.join(i)}" for t, i in h["support"]]
        out += [f"    Against: {t}: {', '.join(i)}" for t, i in h["against"]]
        out += [f"- Verify: {c}" for c in h["checks"]]
        for c in h["code"]:
            out += [f"Related code, lines {c['start']}-{c['end']}:", f"    {c['path']}",
                    "\n".join("    " + row for row in c["text"].splitlines())]
    out += ["## Limitations and uncertainty", *[f"- {x}" for x in p["limitations"]]]
    text, indented = "", False
    for part in out:
        code = part.startswith("    ")
        text += ("\n" if code and indented else "\n\n") + part
        indented = code
    return text.strip() + "\n"
