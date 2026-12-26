from faultline.anomaly import detect
from faultline.features import FEATURES, build_features
from faultline.parser import parse_log


def make(lines):
    return parse_log("t.log", "\n".join(lines).encode())


NORMAL = [f"2026-01-01T00:{i:02d}:00Z INFO [api] Request served in {20 + i % 7} ms" for i in range(50)]


def test_features_are_complete():
    df = build_features(make(NORMAL + ["ERROR no timestamp"]))
    assert list(df.columns) == list(FEATURES)
    assert len(df) == 51 and not df.isna().any().any()


def test_small_dataset_uses_rules():
    result = detect(make(["ERROR [db] timeout", "INFO [db] ok"]))
    assert result.method == "rules"
    assert result.table.flagged.sum() == 1


def test_constant_features_use_rules():
    result = detect(make(["INFO [api] ok"] * 40))
    assert result.method == "rules" and not result.table.flagged.any()


def test_forest_ranks_rare_failure_first():
    bad = "2026-01-01T00:50:00Z CRITICAL [db] Connection pool exhausted, retry failed after timeout"
    result = detect(make(NORMAL + [bad]))
    assert result.method == "isolation_forest"
    assert result.table.iloc[0].event_id == "EVT-00051"
