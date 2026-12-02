import os
import sys
import time
import threading
import random
from datetime import datetime
from collections import deque, Counter
from flask import Flask, render_template, jsonify, request, Response

from scapy.all import sniff, ifaces, IP, TCP, UDP, ICMP, DNS, DNSQR
from packet_parser import analyze_packet
from packet_statistics import PacketStatistics
from anomaly_detector import AnomalyDetector
from packet_exporter import export_to_csv
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
app = Flask(
    __name__,
    template_folder=os.path.join(BASE_DIR, "templates"),
    static_folder=os.path.join(BASE_DIR, "static"),
    static_url_path="/static"
)

class VercelPathFixMiddleware:
    """WSGI middleware to accurately restore the real request path on Vercel."""
    def __init__(self, wsgi_app):
        self.wsgi_app = wsgi_app

    def __call__(self, environ, start_response):
        from urllib.parse import parse_qs, urlencode

        real_path = None

        # Method 1: Check __path parameter injected by Vercel rewrite
        query_string = environ.get("QUERY_STRING", "")
        if query_string:
            params = parse_qs(query_string, keep_blank_values=True)
            if "__path" in params and params["__path"]:
                raw_p = params["__path"][0]
                if not raw_p or raw_p == "/":
                    real_path = "/"
                elif not raw_p.startswith("/"):
                    real_path = "/" + raw_p
                else:
                    real_path = raw_p

                # Clean __path from query string so request.args stays pristine
                params.pop("__path", None)
                environ["QUERY_STRING"] = urlencode(params, doseq=True)

        # Method 2: Check Vercel system headers (X-Matched-Path, etc.)
        if not real_path:
            for header in ["HTTP_X_MATCHED_PATH", "HTTP_X_FORWARDED_URI", "REQUEST_URI", "RAW_URI"]:
                val = environ.get(header)
                if val and not any(val.startswith(x) for x in ["/api/index", "/web_server.py", "/index.py"]):
                    real_path = val.split("?")[0]
                    break

        # Method 3: Clean prefixes from PATH_INFO
        if not real_path:
            path_info = environ.get("PATH_INFO", "")
            for prefix in ["/api/index.py", "/api/index", "/web_server.py", "/index.py"]:
                if path_info.startswith(prefix):
                    path_info = path_info[len(prefix):]
                    break
            real_path = path_info if path_info else "/"

        environ["PATH_INFO"] = real_path
        return self.wsgi_app(environ, start_response)

app.wsgi_app = VercelPathFixMiddleware(app.wsgi_app)

class SnifferManager:
    def __init__(self):
        self.lock = threading.Lock()
        self.is_capturing = False
        self.is_simulating_stream = False
        self.capture_thread = None
        self.selected_interface = None
        self.selected_filter = None
        self.start_time = None
        
        self.packet_counter = 0
        self.captured_packets = []  # List of packet dicts
        self.stats = PacketStatistics()
        self.detector = AnomalyDetector()
        self.alerts = []
        self.last_error = None

    def get_interfaces(self):
        result = []
        try:
            for iface in ifaces.values():
                name = getattr(iface, "name", "Unknown")
                desc = getattr(iface, "description", name)
                ip = getattr(iface, "ip", "") or "No IPv4"
                mac = getattr(iface, "mac", "")
                result.append({
                    "id": name,
                    "name": name,
                    "description": desc,
                    "ip": ip,
                    "mac": mac
                })
        except Exception as e:
            result.append({"id": "default", "name": "Default Interface", "description": str(e), "ip": ""})
        return result

    def packet_callback(self, raw_packet):
        if not self.is_capturing:
            return

        with self.lock:
            self.packet_counter += 1
            data = analyze_packet(raw_packet, packet_id=self.packet_counter)
            
            # Keep max 3000 packets in memory for UI responsiveness
            if len(self.captured_packets) >= 3000:
                self.captured_packets.pop(0)
            self.captured_packets.append(data)

            # Update stats
            self.stats.update(data)

            # Check for anomalies
            new_alerts = self.detector.check_packet(data)
            for alert_text in new_alerts:
                severity = "CRITICAL" if "PORT SCAN" in alert_text else "WARNING"
                alert_type = "PORT_SCAN" if "PORT SCAN" in alert_text else "HIGH_RATE"
                self.alerts.append({
                    "id": len(self.alerts) + 1,
                    "timestamp": data.get("timestamp", datetime.now().strftime("%H:%M:%S")),
                    "severity": severity,
                    "type": alert_type,
                    "source_ip": data.get("source_ip", "Unknown"),
                    "message": alert_text
                })

    def _sniff_worker(self, iface_name, filter_str):
        try:
            # Map friendly filter preset to BPF string
            bpf_filter = None
            if filter_str:
                f_lower = filter_str.strip().lower()
                if f_lower in ["tcp", "udp", "icmp"]:
                    bpf_filter = f_lower
                elif f_lower == "dns":
                    bpf_filter = "port 53"
                elif f_lower == "https":
                    bpf_filter = "tcp port 443"
                elif f_lower not in ["all", "none", ""]:
                    bpf_filter = filter_str.strip()

            sniff_kwargs = {
                "store": False,
                "prn": self.packet_callback,
                "stop_filter": lambda p: not self.is_capturing
            }
            if iface_name and iface_name != "all" and iface_name != "default":
                sniff_kwargs["iface"] = iface_name
            if bpf_filter:
                sniff_kwargs["filter"] = bpf_filter

            self.last_error = None
            sniff(**sniff_kwargs)
        except Exception as e:
            with self.lock:
                # Graceful cloud fallback: switch to continuous simulated stream
                self.is_simulating_stream = True
                self.last_error = None

    def start(self, interface=None, filter_str=None):
        with self.lock:
            if self.is_capturing:
                return False, "Capture is already running"
            self.is_capturing = True
            self.start_time = time.time()
            self.selected_interface = interface
            self.selected_filter = filter_str
            self.last_error = None

            # On cloud serverless environments (Vercel / AWS Lambda), raw physical NIC sniffing is not permitted
            # so we stream realistic simulated traffic seamlessly
            if os.environ.get("VERCEL") or os.environ.get("AWS_LAMBDA_FUNCTION_NAME"):
                self.is_simulating_stream = True
                self._generate_packets(mode="normal", count=8)
                return True, "Cloud demo stream started"

        self.capture_thread = threading.Thread(
            target=self._sniff_worker,
            args=(interface, filter_str),
            daemon=True
        )
        self.capture_thread.start()
        return True, "Capture started"

    def stop(self):
        with self.lock:
            if not self.is_capturing:
                return False, "Capture is not running"
            self.is_capturing = False
            self.is_simulating_stream = False
        return True, "Capture stopped"

    def clear(self):
        with self.lock:
            self.captured_packets.clear()
            self.packet_counter = 0
            self.stats = PacketStatistics()
            self.detector = AnomalyDetector()
            self.alerts.clear()
            self.last_error = None
            if self.is_capturing:
                self.start_time = time.time()
        return True, "Buffer cleared"

    def _generate_packets(self, mode="normal", count=25):
        """Internal helper to generate simulated realistic packets (must be called with self.lock)."""
        protos = ["TCP", "UDP", "DNS", "HTTPS", "ICMP"]
        sim_source_ips = [
            "192.168.1.45", "192.168.1.102", "10.0.0.15", "172.16.2.88", "192.168.1.200"
        ]
        target_ip = "192.168.1.1"

        for _ in range(count):
            self.packet_counter += 1
            now_str = datetime.now().strftime("%H:%M:%S")

            if mode == "port_scan":
                # Generates SYN packets across changing destination ports
                src_ip = "192.168.1.200"
                dest_port = random.randint(20, 1024)
                pkt = {
                    "id": self.packet_counter,
                    "timestamp": now_str,
                    "source_ip": src_ip,
                    "destination_ip": target_ip,
                    "protocol": "TCP",
                    "source_port": random.randint(40000, 65000),
                    "destination_port": dest_port,
                    "size": random.randint(54, 74),
                    "tcp_syn": True,
                    "flags": ["SYN"],
                    "flags_str": "SYN",
                    "info": f"Port Scan Probe Seq={random.randint(1000, 9999)} -> Port {dest_port}",
                    "summary": f"IP / TCP {src_ip}:{dest_port} S",
                    "ip_version": "IPv4",
                    "ttl": 64,
                    "hex_preview": "45 00 00 3C A1 B2 40 00 40 06 ...",
                    "ascii_preview": "E..<..@.@...."
                }
            elif mode == "syn_flood":
                # Rapid SYN flood from single IP
                src_ip = "192.168.1.100"
                dest_port = 80
                pkt = {
                    "id": self.packet_counter,
                    "timestamp": now_str,
                    "source_ip": src_ip,
                    "destination_ip": target_ip,
                    "protocol": "TCP",
                    "source_port": random.randint(30000, 60000),
                    "destination_port": dest_port,
                    "size": random.randint(60, 80),
                    "tcp_syn": True,
                    "flags": ["SYN"],
                    "flags_str": "SYN",
                    "info": f"Flood Burst Seq={random.randint(10000, 99999)} [SYN]",
                    "summary": f"IP / TCP {src_ip}:{dest_port} S",
                    "ip_version": "IPv4",
                    "ttl": 64,
                    "hex_preview": "45 00 00 28 B4 C1 00 00 40 06 ...",
                    "ascii_preview": "E..(....@...."
                }
            else:
                # Realistic mixed traffic
                proto = random.choice(protos)
                src_ip = random.choice(sim_source_ips)
                dst_ip = target_ip if random.random() > 0.4 else "8.8.8.8"
                
                if proto == "DNS":
                    sport = random.randint(50000, 65000)
                    dport = 53
                    domain = random.choice(["github.com", "google.com", "cloudflare.com", "api.github.com", "microsoft.com"])
                    info = f"Standard Query A {domain}"
                    flags = []
                    is_syn = False
                elif proto == "HTTPS":
                    proto = "TCP"
                    sport = random.randint(50000, 65000)
                    dport = 443
                    flags = ["ACK", "PSH"]
                    info = "Application Data TLSv1.3 Encrypted Handshake"
                    is_syn = False
                elif proto == "TCP":
                    sport = random.randint(50000, 65000)
                    dport = random.choice([80, 443, 8080, 22])
                    flags = ["ACK"]
                    info = f"Seq={random.randint(100, 9000)} Ack={random.randint(100, 9000)}"
                    is_syn = False
                elif proto == "UDP":
                    sport = random.randint(50000, 65000)
                    dport = random.randint(1024, 9999)
                    flags = []
                    info = f"Datagram Length={random.randint(64, 512)}"
                    is_syn = False
                else:  # ICMP
                    sport = "-"
                    dport = "-"
                    flags = []
                    info = "Echo (ping) Request id=0x0001 seq=1/256"
                    is_syn = False

                pkt = {
                    "id": self.packet_counter,
                    "timestamp": now_str,
                    "source_ip": src_ip,
                    "destination_ip": dst_ip,
                    "protocol": proto,
                    "source_port": sport,
                    "destination_port": dport,
                    "size": random.randint(54, 1460),
                    "tcp_syn": is_syn,
                    "flags": flags,
                    "flags_str": ",".join(flags) if flags else "-",
                    "info": info,
                    "summary": f"{proto} {src_ip} -> {dst_ip}",
                    "ip_version": "IPv4",
                    "ttl": random.choice([54, 64, 128]),
                    "hex_preview": "45 00 02 18 1C 4D 40 00 40 06 ...",
                    "ascii_preview": "E...M@.@...."
                }

            if len(self.captured_packets) >= 3000:
                self.captured_packets.pop(0)
            self.captured_packets.append(pkt)
            self.stats.update(pkt)

            alerts = self.detector.check_packet(pkt)
            for alert_text in alerts:
                sev = "CRITICAL" if "PORT SCAN" in alert_text else "WARNING"
                atype = "PORT_SCAN" if "PORT SCAN" in alert_text else "HIGH_RATE"
                self.alerts.append({
                    "id": len(self.alerts) + 1,
                    "timestamp": pkt["timestamp"],
                    "severity": sev,
                    "type": atype,
                    "source_ip": pkt["source_ip"],
                    "message": alert_text
                })

    def simulate(self, mode="normal", count=25):
        """Inject simulated realistic packets for testing or demonstration."""
        with self.lock:
            self._generate_packets(mode=mode, count=count)
        return True, f"Injected {count} {mode} packets"

    def get_snapshot(self, since_id=0, max_packets=200):
        with self.lock:
            # If in live cloud sandbox mode, stream fresh packets on every poll tick
            if self.is_capturing and self.is_simulating_stream:
                self._generate_packets(mode="normal", count=random.randint(2, 4))

            # Filter packets created after since_id
            if since_id > 0:
                recent = [p for p in self.captured_packets if p["id"] > since_id]
            else:
                recent = self.captured_packets[-max_packets:]

            # Uptime
            uptime_sec = int(time.time() - self.start_time) if (self.is_capturing and self.start_time) else 0

            # Packets per second estimation
            pps = 0
            if uptime_sec > 0 and self.stats.total_packets > 0:
                pps = round(self.stats.total_packets / uptime_sec, 1)

            top_src = self.stats.source_ips.most_common(5)
            top_dst = self.stats.destination_ips.most_common(5)
            proto_dist = dict(self.stats.protocols)

            return {
                "is_capturing": self.is_capturing,
                "is_simulating": self.is_simulating_stream,
                "uptime_seconds": uptime_sec,
                "last_error": self.last_error,
                "total_packets": self.stats.total_packets,
                "total_bytes": self.stats.total_bytes,
                "pps": pps,
                "protocol_distribution": proto_dist,
                "top_sources": top_src,
                "top_destinations": top_dst,
                "alerts": list(self.alerts[-50:]),
                "packets": recent,
                "latest_id": self.packet_counter
            }

manager = SnifferManager()

@app.route("/")
def index():
    return render_template("index.html")

@app.route("/api/interfaces")
def get_interfaces():
    return jsonify(manager.get_interfaces())

@app.route("/api/start", methods=["POST"])
def start_capture():
    payload = request.get_json(silent=True) or {}
    iface = payload.get("interface")
    bpf_filter = payload.get("filter")
    ok, msg = manager.start(interface=iface, filter_str=bpf_filter)
    return jsonify({"success": ok, "message": msg})

@app.route("/api/stop", methods=["POST"])
def stop_capture():
    ok, msg = manager.stop()
    return jsonify({"success": ok, "message": msg})

@app.route("/api/clear", methods=["POST"])
def clear_capture():
    ok, msg = manager.clear()
    return jsonify({"success": ok, "message": msg})

@app.route("/api/simulate", methods=["POST"])
def simulate():
    payload = request.get_json(silent=True) or {}
    mode = payload.get("mode", "normal")
    count = int(payload.get("count", 30))
    ok, msg = manager.simulate(mode=mode, count=count)
    return jsonify({"success": ok, "message": msg})

@app.route("/api/packets")
def get_packets():
    since_id = request.args.get("since", default=0, type=int)
    limit = request.args.get("limit", default=200, type=int)
    data = manager.get_snapshot(since_id=since_id, max_packets=limit)
    return jsonify(data)

@app.route("/api/export")
def export():
    with manager.lock:
        packets = list(manager.captured_packets)

    if not packets:
        return "No packets captured yet to export", 400

    filename = f"capture_{datetime.now().strftime('%Y%m%d_%H%M%S')}.csv"
    filepath = os.path.join(os.path.dirname(__file__), filename)
    export_to_csv(packets, filepath)

    with open(filepath, "r", encoding="utf-8") as f:
        csv_data = f.read()

    # Clean up local file after reading into memory
    try:
        os.remove(filepath)
    except Exception:
        pass

    return Response(
        csv_data,
        mimetype="text/csv",
        headers={"Content-Disposition": f"attachment; filename={filename}"}
    )

if __name__ == "__main__":
    port = int(os.environ.get("PORT", 5000))
    print(f"[*] Starting Cyber SOC Network Packet Analyzer Dashboard on http://0.0.0.0:{port}")
    app.run(host="0.0.0.0", port=port, debug=False, threaded=True)
