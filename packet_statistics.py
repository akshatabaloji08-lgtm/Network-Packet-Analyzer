
from collections import Counter


class PacketStatistics:

    def __init__(self):

        self.total_packets = 0

        self.total_bytes = 0

        self.protocols = Counter()

        self.source_ips = Counter()

        self.destination_ips = Counter()

    def update(self, packet_data):

        self.total_packets += 1

        self.total_bytes += packet_data["size"]

        self.protocols[packet_data["protocol"]] += 1

        if packet_data["source_ip"] != "-":
            self.source_ips[packet_data["source_ip"]] += 1

        if packet_data["destination_ip"] != "-":
            self.destination_ips[packet_data["destination_ip"]] += 1

    def display_report(self):

        print("\n")
        print("=" * 50)
        print("          NETWORK TRAFFIC REPORT")
        print("=" * 50)

        print(f"\nTotal Packets: {self.total_packets}")

        print(f"Total Traffic: {self.total_bytes:,} bytes")

        print("\n--- PROTOCOL DISTRIBUTION ---")

        for protocol, count in self.protocols.most_common():

            percentage = (count / self.total_packets) * 100

            print(
                f"{protocol}: {count} packets ({percentage:.2f}%)"
            )

        print("\n--- TOP SOURCE IP ADDRESSES ---")

        for ip, count in self.source_ips.most_common(5):

            print(f"{ip}: {count} packets")

        print("\n--- TOP DESTINATION IP ADDRESSES ---")

        for ip, count in self.destination_ips.most_common(5):

            print(f"{ip}: {count} packets")

        print("\n" + "=" * 50)
