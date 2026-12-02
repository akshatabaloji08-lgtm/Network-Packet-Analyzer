from collections import defaultdict, deque
import time


class AnomalyDetector:

    def __init__(self):

        self.packet_history = defaultdict(deque)

        self.syn_history = defaultdict(deque)

        self.last_alert = {}

        self.packet_threshold = 50
        self.syn_port_threshold = 15

    def check_packet(self, packet_data):

        current_time = time.monotonic()

        source_ip = packet_data["source_ip"]

        if source_ip == "-":
            return []

        alerts = []

        history = self.packet_history[source_ip]

        history.append(current_time)
        while history and current_time - history[0] > 10:
            history.popleft()

        if len(history) >= self.packet_threshold:

            if self.can_alert(source_ip, "high_rate", current_time):

                alerts.append(
                    f"HIGH PACKET RATE: {source_ip} "
                    f"sent {len(history)} packets in 10 seconds."
                )

        if packet_data["tcp_syn"]:

            port_history = self.syn_history[source_ip]

            destination_port = packet_data["destination_port"]

            port_history.append(
                (current_time, destination_port)
            )

            while (
                port_history
                and current_time - port_history[0][0] > 30
            ):
                port_history.popleft()

            unique_ports = {
                port for timestamp, port in port_history
            }

            if len(unique_ports) >= self.syn_port_threshold:

                if self.can_alert(source_ip, "port_scan", current_time):

                    alerts.append(
                        f"POSSIBLE PORT SCAN: {source_ip} "
                        f"sent SYN requests to "
                        f"{len(unique_ports)} different ports."
                    )

        return alerts

    def can_alert(self, source_ip, alert_type, current_time):

        key = (source_ip, alert_type)

        previous_alert = self.last_alert.get(key, 0)

        if current_time - previous_alert >= 30:

            self.last_alert[key] = current_time

            return True

        return False
