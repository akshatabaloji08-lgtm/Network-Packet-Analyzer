
from scapy.all import IP, IPv6, TCP, UDP, ICMP, DNS, DNSQR, Raw
from datetime import datetime


def analyze_packet(packet, packet_id=1):
    timestamp = datetime.fromtimestamp(
        float(packet.time)
    ).strftime("%H:%M:%S")

    source_ip = "-"
    destination_ip = "-"
    ttl = "-"
    ip_version = "-"

    if packet.haslayer(IP):
        source_ip = packet[IP].src
        destination_ip = packet[IP].dst
        ttl = packet[IP].ttl
        ip_version = "IPv4"
    elif packet.haslayer(IPv6):
        source_ip = packet[IPv6].src
        destination_ip = packet[IPv6].dst
        ttl = packet[IPv6].hlim
        ip_version = "IPv6"

    protocol = "OTHER"
    source_port = "-"
    destination_port = "-"
    tcp_syn = False
    flags_list = []
    info = ""

    if packet.haslayer(DNS):
        protocol = "DNS"
        if packet.haslayer(UDP):
            source_port = packet[UDP].sport
            destination_port = packet[UDP].dport
        elif packet.haslayer(TCP):
            source_port = packet[TCP].sport
            destination_port = packet[TCP].dport
        
        if packet.haslayer(DNSQR):
            qname = packet[DNSQR].qname
            if isinstance(qname, bytes):
                qname = qname.decode('utf-8', errors='ignore')
            info = f"Query: {qname}"
        else:
            info = "DNS Response"

    elif packet.haslayer(TCP):
        protocol = "TCP"
        source_port = packet[TCP].sport
        destination_port = packet[TCP].dport
        flags = int(packet[TCP].flags)

        flag_map = {
            0x01: "FIN",
            0x02: "SYN",
            0x04: "RST",
            0x08: "PSH",
            0x10: "ACK",
            0x20: "URG"
        }
        for bit, name in flag_map.items():
            if flags & bit:
                flags_list.append(name)

        tcp_syn = bool(flags & 0x02 and not flags & 0x10)
        flags_str = ",".join(flags_list) if flags_list else "NONE"
        info = f"Seq={packet[TCP].seq} Ack={packet[TCP].ack} Win={packet[TCP].window} [{flags_str}]"

    elif packet.haslayer(UDP):
        protocol = "UDP"
        source_port = packet[UDP].sport
        destination_port = packet[UDP].dport
        info = f"Len={packet[UDP].len}"

    elif packet.haslayer(ICMP):
        protocol = "ICMP"
        icmp_type = packet[ICMP].type
        icmp_code = packet[ICMP].code
        icmp_types = {0: "Echo Reply", 3: "Dest Unreachable", 8: "Echo Request", 11: "Time Exceeded"}
        info = f"{icmp_types.get(icmp_type, f'Type {icmp_type}')} (Code {icmp_code})"

    packet_size = len(packet)

    # Generate payload preview / hex representation
    raw_payload = bytes(packet)
    hex_preview = " ".join(f"{b:02X}" for b in raw_payload[:64])
    if len(raw_payload) > 64:
        hex_preview += " ..."

    ascii_preview = "".join(chr(b) if 32 <= b <= 126 else "." for b in raw_payload[:64])
    if len(raw_payload) > 64:
        ascii_preview += "..."

    return {
        "id": packet_id,
        "timestamp": timestamp,
        "source_ip": source_ip,
        "destination_ip": destination_ip,
        "protocol": protocol,
        "source_port": source_port,
        "destination_port": destination_port,
        "size": packet_size,
        "tcp_syn": tcp_syn,
        "flags": flags_list,
        "flags_str": ",".join(flags_list) if flags_list else "-",
        "info": info or packet.summary(),
        "summary": packet.summary(),
        "ip_version": ip_version,
        "ttl": ttl,
        "hex_preview": hex_preview,
        "ascii_preview": ascii_preview
    }
