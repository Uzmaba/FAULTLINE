"""Numeric features for anomaly detection. No row numbers or IDs."""
import re
import numpy as np
import pandas as pd

SEVERITY = {"DEBUG": 0, "INFO": 1, "UNKNOWN": 1, "WARN": 2, "ERROR": 3, "CRITICAL": 4}
KEYWORDS = re.compile(r"timeout|fail|exception|refused|exhausted|unavailable|denied|crash|retry|50\d", re.I)

# name -> why it is useful
FEATURES = {
    "severity_score": "Higher log levels usually need attention first",
    "message_length": "Unusually long or short messages can signal a new behaviour",
    "keyword_hits": "Failure words such as timeout or refused",
    "template_frequency": "How common this message shape is; rare shapes stand out",
    "service_errors": "Total errors from the same service",
    "recent_errors": "Errors across all services in the previous 60 seconds",
    "seconds_since_previous": "Silences and sudden bursts change the gap between events",
}


def build_features(events) -> pd.DataFrame:
    """One row per event, in the same order as the input."""
    templates = [re.sub(r"\d+", "#", e.message.lower()) for e in events]
    counts = pd.Series(templates).value_counts()
    bad = [e.severity in ("ERROR", "CRITICAL") for e in events]
    by_service = pd.Series([e.service for e, b in zip(events, bad) if b], dtype=object).value_counts()
    df = pd.DataFrame({
        "severity_score": [SEVERITY.get(e.severity, 1) for e in events],
        "message_length": [len(e.message) for e in events],
        "keyword_hits": [len(KEYWORDS.findall(e.message)) for e in events],
        "template_frequency": [counts[t] / len(events) for t in templates],
        "service_errors": [by_service.get(e.service, 0) for e in events],
        "recent_errors": 0.0,
        "seconds_since_previous": 0.0,
    }, dtype=float)
    # Time features use chronological order. Events without a timestamp stay at 0.
    timed = sorted((e.timestamp.timestamp(), i) for i, e in enumerate(events) if e.timestamp)
    if timed:
        times = np.array([t for t, _ in timed])
        rows = [i for _, i in timed]
        errors = np.concatenate([[0], np.cumsum([bad[i] for i in rows])])
        start = np.searchsorted(times, times - 60, side="left")
        df.loc[rows, "recent_errors"] = errors[np.arange(len(rows))] - errors[start]
        df.loc[rows, "seconds_since_previous"] = np.diff(times, prepend=times[0])
    return df
