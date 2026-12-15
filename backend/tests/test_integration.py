
from src.detection.detector import PortScanDetector
from src.agents.investigator import investigate_alert


def test_detection_to_investigation():

    detector = PortScanDetector(
        threshold=10,
        time_window=10
    )

    alert = None

    # Simulate 10 TCP SYN packets
    for port in range(1, 11):

        features = {
            "protocol": "TCP",
            "tcp_flags": "S",
            "src_ip": "192.168.1.50",
            "dst_port": port,
            "timestamp": 1000 + port,
        }

        alert = detector.analyze(features)

    # Verify threat detection
    assert alert is not None

    # Send alert to investigator
    report = investigate_alert(alert)

    # Verify investigation report
    assert report is not None
    assert report["incident_type"] == "POSSIBLE_PORT_SCAN"
    assert report["severity"] == "HIGH"
    assert report["status"] == "INVESTIGATED"

    print("Detection and investigation successful!")
