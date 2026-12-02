
import csv
from datetime import datetime


def export_to_csv(packets, filename=None):
    if not filename:
        filename = f"capture_{datetime.now().strftime('%Y%m%d_%H%M%S')}.csv"

    fields = [
        "id",
        "timestamp",
        "source_ip",
        "destination_ip",
        "protocol",
        "source_port",
        "destination_port",
        "size",
        "tcp_syn",
        "flags_str",
        "info"
    ]

    with open(filename, "w", newline="", encoding="utf-8") as file:
        writer = csv.DictWriter(file, fieldnames=fields, extrasaction="ignore")
        writer.writeheader()
        writer.writerows(packets)

    print(f"\n[+] Packets exported successfully: {filename}")
    return filename
