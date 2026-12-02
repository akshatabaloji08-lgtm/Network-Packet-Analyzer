from scapy.all import sniff
from packet_parser import analyze_packet
from packet_statistics import PacketStatistics
from anomaly_detector import AnomalyDetector
from packet_exporter import export_to_csv

stats = PacketStatistics()
detector = AnomalyDetector()
captured_packets = []


def packet_callback(packet):

    data = analyze_packet(packet)
    captured_packets.append(data)

    stats.update(data)

    alerts = detector.check_packet(data)

    print("\n[+] PACKET CAPTURED")

    print(f"Source IP: {data['source_ip']}")
    print(f"Destination IP: {data['destination_ip']}")
    print(f"Protocol: {data['protocol']}")
    print(f"Source Port: {data['source_port']}")
    print(f"Destination Port: {data['destination_port']}")
    print(f"Packet Size: {data['size']} bytes")

    for alert in alerts:

        print("\n[!] SECURITY ALERT!")
        print(alert)


print("=" * 50)
print("       NETWORK PACKET ANALYZER")
print("=" * 50)

print("\nSelect a capture filter:")

print("1. All traffic")
print("2. TCP")
print("3. UDP")
print("4. ICMP")
print("5. DNS")
print("6. HTTPS")

choice = input("\nEnter your choice (1-6): ")

filters = {
    "1": None,
    "2": "tcp",
    "3": "udp",
    "4": "icmp",
    "5": "port 53",
    "6": "tcp port 443"
}

if choice not in filters:

    print("Invalid choice!")
    raise SystemExit


selected_filter = filters[choice]

print("\nStarting packet capture...")
print("Monitoring for 60 seconds.")

try:

    sniff(
        count=0,
        timeout=60,
        prn=packet_callback,
        store=False,
        filter=selected_filter
    )

except KeyboardInterrupt:

    print("\nCapture stopped by user.")

except Exception as error:

    print(f"\nCapture error: {error}")

finally:
    stats.display_report()

    if captured_packets:
        export_to_csv(captured_packets)
    else:
        print("\n[!] No packets captured. Nothing to export.")
