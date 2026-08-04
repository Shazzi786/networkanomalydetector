import pyshark
import asyncio
import logging
import json
import time
from datetime import datetime
from collections import defaultdict


class AnomalyDetector:
    def __init__(self, interface_name, log_file="alerts.log"):
        self.interface = interface_name
        self.log_file = log_file

        # Thresholds are instance variables
        self.flood_threshold = 10
        self.port_scan_threshold = 5

        # State trackers are isolated to this specific detector
        self.icmp_counts = defaultdict(int)
        self.port_scans = defaultdict(set)

        #logging setup
        self.logger = logging.getLogger('AnomalyDetector')
        self.logger.setLevel(logging.INFO)

        #File handler
        file_handler = logging.FileHandler(log_file)
        file_handler.setLevel(logging.INFO)

        if not self.logger.handlers:
            self.logger.addHandler(file_handler)

    def alert_log(self, alert_type, src_ip, details):
        # Formats alerts as a json log and writes it to a file
        alert_date = {
            "timestamp": datetime.now().isoformat(),
            "alert_type": alert_type,
            "Source_IP": src_ip,
            "Details": details
        }

        with open(self.log_file, "a") as f:
            f.write(json.dumps(alert_date) + "\n")
            f.flush()

        print(f"\n Security Alert: {alert_type} detected from {src_ip} ({details}) \n")

    def analyze_packet(self, packet):
        """Processes a single packet and updates state."""
        if 'IP' not in packet:
            return

        src_ip = packet.ip.src
        dst_ip = packet.ip.dst
        protocol = packet.transport_layer if packet.transport_layer else packet.highest_layer
        size = packet.length

        # --- PORT SCAN DETECTION ---
        if protocol in ['TCP', 'UDP']:
            try:
                src_port = packet[protocol].srcport
                dst_port = packet[protocol].dstport
                print(f"[{protocol}] {src_ip}:{src_port} --> {dst_ip}:{dst_port} | Size: {size} bytes")

                self.port_scans[src_ip].add(dst_port)

                if len(self.port_scans[src_ip]) >= self.port_scan_threshold:
                    # CHANGED: Now we use the alert_log function instead of print!
                    self.alert_log("Port Scan", src_ip, f"Hit {self.port_scan_threshold} or more unique ports")
                    self.port_scans[src_ip].clear()
            except AttributeError:
                # Catch edge cases where port attributes might be missing
                pass

        else:
            # Fallback print for ICMP and other non-port protocols
            print(f"[{protocol}] {src_ip} --> {dst_ip} | Size: {size} bytes")

        # --- ICMP FLOOD DETECTION ---
        if protocol == 'ICMP':
            self.icmp_counts[src_ip] += 1
            if self.icmp_counts[src_ip] >= self.flood_threshold:
                # CHANGED: Now we use the alert_log function instead of print!
                self.alert_log("ICMP Flood", src_ip, f"Exceeded {self.flood_threshold} packets")
                self.icmp_counts[src_ip] = 0

    def capture_start(self):
        """Starts the capture loop."""
        print(f"Starting capture on {self.interface}...")

        self.alert_log("SYSTEM_AUDIT", "localhost", f"AnomalyDetector started on interface: {self.interface}")

        loop = asyncio.new_event_loop()
        asyncio.set_event_loop(loop)
        capture = pyshark.LiveCapture(interface=self.interface, eventloop=loop)

        print("Listening for traffic... Press Ctrl+C to stop.")
        try:
            for packet in capture.sniff_continuously():
                self.analyze_packet(packet)
        except (KeyboardInterrupt, PermissionError):
            print("\nCapture gracefully stopped.")
            self.alert_log("SYSTEM_AUDIT", "localhost", f"AnomalyDetector stopped by user.")

if __name__ == "__main__":
    # This matches the execution guard we talked about!
    lo_detector = AnomalyDetector('wlp0s20f3')
    lo_detector.capture_start()