"""Rank unusual events. Scores are relative rankings, not probabilities."""
from dataclasses import dataclass
import pandas as pd
from sklearn.ensemble import IsolationForest
from faultline.features import build_features

MIN_EVENTS = 30
SHARE = 0.05


@dataclass
class AnomalyResult:
    table: pd.DataFrame   # event_id, score, flagged, reason + features; highest score first
    method: str           # "isolation_forest" or "rules"
    note: str


def _explain(df: pd.DataFrame) -> list[str]:
    """Name the two features furthest from the typical (median) event."""
    spread = df.std(ddof=0).replace(0, 1)
    distance = ((df - df.median()) / spread).abs()
    reasons = []
    for i, row in distance.iterrows():
        top = row[row > 0.5].nlargest(2)
        reasons.append("; ".join(f"{n}={df.at[i, n]:.3g} (typical {df[n].median():.3g})"
                                 for n in top.index) or "close to typical values")
    return reasons


def detect(events) -> AnomalyResult:
    features = build_features(events)
    varying = features.loc[:, features.nunique() > 1]
    if len(events) < MIN_EVENTS or varying.empty:
        why = (f"fewer than {MIN_EVENTS} events" if len(events) < MIN_EVENTS
               else "all features are constant")
        score = features.severity_score + features.keyword_hits
        flagged = features.severity_score >= 3
        method, note = "rules", (f"Rule-based fallback ({why}): score = severity + failure words; "
                                 "ERROR and CRITICAL are flagged.")
    else:
        model = IsolationForest(n_estimators=200, contamination=SHARE, random_state=42).fit(varying)
        score = pd.Series(-model.score_samples(varying), index=features.index)
        flagged = pd.Series(model.predict(varying) == -1, index=features.index)
        method, note = "isolation_forest", (f"Isolation Forest, set to flag about the most unusual "
                                            f"{SHARE:.0%}. It will flag some events even in healthy logs.")
    table = features.assign(event_id=[e.event_id for e in events], score=score.round(3),
                            flagged=flagged, reason=_explain(features))
    return AnomalyResult(table.sort_values("score", ascending=False, kind="stable"), method, note)
