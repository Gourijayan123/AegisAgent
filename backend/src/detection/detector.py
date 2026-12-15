
from collections import defaultdict, deque


class PortScanDetector:
    def __init__(self, threshold=10, time_window=10):
        self.threshold = threshold
        self.time_window = time_window
        self.connections = defaultdict(deque)

    def analyze(self, features: dict):
        if features.get("protocol") != "TCP":
            return None

        # Consider only TCP SYN packets
        if features.get("tcp_flags") != "S":
            return None

        src_ip = features.get("src_ip")
        dst_port = features.get("dst_port")
        timestamp = features.get("timestamp")

        if not src_ip or dst_port is None or timestamp is None:
            return None

        attempts = self.connections[src_ip]

        # Remove old attempts outside the time window
        while attempts and timestamp - attempts[0][0] > self.time_window:
            attempts.popleft()

        attempts.append((timestamp, dst_port))

        # Count unique destination ports
        unique_ports = {port for _, port in attempts}

        if len(unique_ports) >= self.threshold:
            return {
                "alert": "POSSIBLE_PORT_SCAN",
                "source_ip": src_ip,
                "unique_ports": len(unique_ports),
                "severity": "HIGH",
                "description": (
                    f"Multiple TCP ports contacted by {src_ip}"
                ),
            }

        return None
