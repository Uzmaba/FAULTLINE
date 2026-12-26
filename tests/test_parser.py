from pathlib import Path
import pytest
from faultline.parser import parse_log

SAMPLE = Path(__file__).parents[1] / "data" / "sample_logs" / "incident.log"


def test_sample_keeps_every_line():
    events = parse_log(SAMPLE.name, SAMPLE.read_bytes())
    assert len(events) == 14
    assert sum(not e.parsed for e in events) == 1
    assert sum(e.duplicate for e in events) == 1
    assert events[5].timestamp.hour == 10      # +05:30 converted to UTC


def test_missing_timestamp_and_severity():
    events = parse_log("a.log", b"ERROR boom\n2026-01-01 00:00:00 started")
    assert events[0].timestamp is None
    assert events[1].severity == "UNKNOWN" and events[1].assumed_utc


def test_csv_and_bad_row():
    data = b"timestamp,level,service,message\n2026-01-01T00:00:00Z,warning,db,slow\nbroken"
    good, bad = parse_log("a.csv", data)
    assert (good.severity, good.service) == ("WARN", "db")
    assert not bad.parsed and bad.raw == "broken"


@pytest.mark.parametrize("name,data", [("a.exe", b"x"), ("a.log", b"\x00"), ("a.log", b"")])
def test_rejects_bad_files(name, data):
    with pytest.raises(ValueError):
        parse_log(name, data)
