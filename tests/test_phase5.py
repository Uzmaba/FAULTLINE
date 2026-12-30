import json
from pathlib import Path
from faultline.evidence import build_packet, scrub
from faultline.llm_client import check_references, fallback
from faultline.parser import parse_log
from faultline.reporting import to_json, to_markdown

LOG = Path(__file__).parents[1] / "data" / "sample_logs" / "incident.log"


def packet():
    return build_packet(parse_log(LOG.name, LOG.read_bytes()))


def test_secrets_are_redacted():
    text = scrub("token=abc123 Bearer xyz.987 user@example.com")
    assert not any(s in text for s in ("abc123", "xyz.987", "user@example.com"))


def test_reports():
    p = packet()
    assert p["incident_id"] in to_markdown(p)
    assert json.loads(to_json(p))["stats"]["events"] == 14


def test_fallback_and_references():
    p = packet()
    assert "database" in fallback("What was the first unusual event?", p)
    checked = check_references("See EVT-00004, EVT-99999 and ghost.py", p)
    assert "EVT-00004" in checked and "EVT-99999" not in checked and "ghost.py" not in checked
