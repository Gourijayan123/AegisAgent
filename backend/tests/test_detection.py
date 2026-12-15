
from src.detection.detector import PortScanDetector


def test_normal_traffic():
    detector = PortScanDetector(threshold=10)

    features = {
        "protocol": "TCP",
        "tcp_flags": "S",
        "src_ip": "192.168.1.10",
        "dst_port": 443,
        "timestamp": 1000,
    }

    alert = detector.analyze(features)

    assert alert is None


def test_port_scan_detection():
    detector = PortScanDetector(threshold=10)

    alert = None

    for port in range(1, 11):
        features = {
            "protocol": "TCP",
            "tcp_flags": "S",
            "src_ip": "192.168.1.50",
            "dst_port": port,
            "timestamp": 1000 + port,
        }

        alert = detector.analyze(features)

    assert alert is not None
    assert alert["alert"] == "POSSIBLE_PORT_SCAN"
    assert alert["severity"] == "HIGH"
    assert alert["unique_ports"] == 10
