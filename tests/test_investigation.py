from pathlib import Path
from faultline.investigation import investigate, valid_ids
from faultline.parser import parse_log

LOG = Path(__file__).parents[1] / "data" / "sample_logs" / "incident.log"


def test_database_ranks_first():
    results = investigate(parse_log(LOG.name, LOG.read_bytes()))
    assert results[0]["title"] == "Possible connectivity issue in database"
    assert results[0]["confidence"] == "Medium"


def test_references_exist():
    events = parse_log(LOG.name, LOG.read_bytes())
    for result in investigate(events):
        for _, ids in result["support"] + result["against"]:
            assert ids == valid_ids(ids, events)
    assert valid_ids(["EVT-99999"], events) == []


def test_insufficient_evidence():
    assert investigate(parse_log("a.log", b"2026-01-01T00:00:00Z INFO [api] ok")) == []
