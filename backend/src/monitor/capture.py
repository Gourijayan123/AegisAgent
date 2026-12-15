
from collections import deque
from threading import Lock

from scapy.all import sniff

from src.monitor.features import extract_packet_features
from src.detection.detector import PortScanDetector
from src.agents.investigator import investigate_alert


detector = PortScanDetector(
    threshold=10,
    time_window=10
)

# Store the latest 100 captured packets
captured_packets = deque(maxlen=100)

# Store detected security alerts
detected_alerts = []

# Protect shared packet data
packet_lock = Lock()


def process_packet(packet):
    features = extract_packet_features(packet)

    if features:
        print("PACKET:", features)

        with packet_lock:
            captured_packets.append(features)

        alert = detector.analyze(features)

        if alert:
            print("\n🚨 SECURITY ALERT 🚨")
            print(alert)

            report = investigate_alert(alert)

            print("\n📋 INVESTIGATION REPORT")
            print(report)

            detected_alerts.append(report)


def start_monitoring(
    interface: str,
    packet_count: int = 0,
    timeout: int | None = 30,
):
    print(f"Starting monitoring on: {interface}")

    sniff(
        iface=interface,
        prn=process_packet,
        store=False,
        count=packet_count,
        timeout=timeout,
    )

    print("Monitoring stopped.")


if __name__ == "__main__":
    start_monitoring(
        interface=r"\Device\NPF_{24990DAD-7A53-4345-AF6A-87DF93812432}",
        packet_count=0,
        timeout=30,
    )
