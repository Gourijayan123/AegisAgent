
from src.agents.investigator import investigate_alert


def test_port_scan_investigation():
    alert = {
        "alert": "POSSIBLE_PORT_SCAN",
        "source_ip": "192.168.1.50",
        "severity": "HIGH",
        "description": "Multiple TCP ports contacted",
    }

    report = investigate_alert(alert)

    assert report is not None
    assert report["incident_type"] == "POSSIBLE_PORT_SCAN"
    assert report["source_ip"] == "192.168.1.50"
    assert report["severity"] == "HIGH"
    assert report["status"] == "INVESTIGATED"
    assert "recommendation" in report


def test_empty_alert():
    report = investigate_alert(None)

    assert report is None
