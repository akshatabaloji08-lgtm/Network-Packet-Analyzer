from anomaly_detector import AnomalyDetector

detector = AnomalyDetector()

print("=" * 50)
print("       ANOMALY DETECTOR TEST")
print("=" * 50)


print("\n[TEST 1] Testing high packet rate...")

for i in range(50):

    packet = {
        "source_ip": "192.168.1.100",
        "destination_ip": "192.168.1.1",
        "destination_port": 80,
        "tcp_syn": False
    }

    alerts = detector.check_packet(packet)

    for alert in alerts:
        print("[ALERT]", alert)


print("\n[TEST 2] Testing possible port scan...")

for port in range(1, 16):

    packet = {
        "source_ip": "192.168.1.200",
        "destination_ip": "192.168.1.1",
        "destination_port": port,
        "tcp_syn": True
    }

    alerts = detector.check_packet(packet)

    for alert in alerts:
        print("[ALERT]", alert)


print("\n" + "=" * 50)
print("             TEST COMPLETED")
print("=" * 50)
