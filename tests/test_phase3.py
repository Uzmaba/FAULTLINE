import io, zipfile
from pathlib import Path
import pytest
from faultline.code_index import CodeIndex, read_zip
from faultline.correlation import correlate
from faultline.graph_analysis import service_graph
from faultline.parser import parse_log

LOG = Path(__file__).parents[1] / "data" / "sample_logs" / "incident.log"


def zipped(name, text="x = 1"):
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        archive.writestr(name, text)
    return buffer.getvalue()


def test_correlation_and_graph():
    events = parse_log(LOG.name, LOG.read_bytes())
    _, links = correlate(events)
    assert any("same trace ID b201" in reason for *_, reason in links)
    graph = service_graph(events)
    assert graph.has_edge("frontend", "payment-api")
    assert graph.has_edge("payment-api", "database")


@pytest.mark.parametrize("name", ["../evil.py", "/abs.py", "C:/abs.py"])
def test_zip_rejects_unsafe_paths(name):
    with pytest.raises(ValueError):
        read_zip(zipped(name))


def test_zip_size_and_extension_limits():
    with pytest.raises(ValueError):
        read_zip(zipped("big.py", "a" * 1_000_001))
    with pytest.raises(ValueError):
        read_zip(zipped("run.exe"))


def test_search_and_redaction():
    files = read_zip(zipped("db.py", 'password = "hunter2"\ndef get_connection(): pass'))
    assert "hunter2" not in files["db.py"]
    assert CodeIndex(files).search("connection")[0]["start"] == 1
