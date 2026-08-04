import pyshark
import asyncio
import logging
import json
import time
import argparse
from datetime import datetime
from collections import defaultdict


class AnomalyDetector:
    def __init__(self, interface_name, log_file="alerts.log"):
        self.interface = interface_name
        self.log_file = log_file

        # Thresholds are instance variables
        self.flood_threshold = 10
        self.port_scan_threshold = 5
        self.time_window = 10

        # State trackers are isolated to this specific detector
        self.icmp_tracker = defaultdict(list)
        self.port_scan_tracker = defaultdict(list)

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
        self.logger.info(json.dumps(alert_date))

        for handler in self.logger.handlers:
            handler.flush()


        print(f"\n Security Alert: {alert_type} detected from {src_ip} ({details}) \n")

    def analyze_packet(self, packet):
        """Processes a single packet and updates state."""
        if 'IP' not in packet:
            return

        src_ip = packet.ip.src
        dst_ip = packet.ip.dst
        protocol = packet.transport_layer if packet.transport_layer else packet.highest_layer
        size = packet.length

        current_time = time.time()

        # --- PORT SCAN DETECTION ---
        if protocol in ['TCP', 'UDP']:
            try:
                src_port = packet[protocol].srcport
                dst_port = packet[protocol].dstport
                print(f"[{protocol}] {src_ip}:{src_port} --> {dst_ip}:{dst_port} | Size: {size} bytes")

                # trackers the timestamp and port
                self.port_scan_tracker[src_ip].append((current_time, dst_port))

                self.port_scan_tracker[src_ip] = [
                    (t, p) for t, p in self.port_scan_tracker[src_ip]
                    if current_time -t <= self.time_window
                ]

                unique_ports = set(p for t, p in self.port_scan_tracker[src_ip])

                if len(unique_ports) >= self.port_scan_threshold:
                    # CHANGED: Now we use the alert_log function instead of print!
                    self.alert_log("Port Scan", src_ip, f"Hit {len(unique_ports)} unique ports in {self.time_window}s")
                    self.port_scan_tracker[src_ip].clear()
            except AttributeError:
                # Catch edge cases where port attributes might be missing
                pass

        else:
            # Fallback print for ICMP and other non-port protocols
            print(f"[{protocol}] {src_ip} --> {dst_ip} | Size: {size} bytes")

        # --- ICMP FLOOD DETECTION ---
        if protocol == 'ICMP':
            self.icmp_tracker[src_ip].append(current_time)

            self.icmp_tracker[src_ip] = [
                t for t in self.icmp_tracker[src_ip]
                if current_time - t <= self.time_window
            ]
            if len(self.icmp_tracker[src_ip]) >= self.flood_threshold:
                # CHANGED: Now we use the alert_log function instead of print!
                self.alert_log("ICMP Flood", src_ip, f"Exceeded {self.flood_threshold} packets")
                self.icmp_tracker[src_ip].clear()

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
    if __name__ == "__main__":
        # command line interface setup
        parser = argparse.ArgumentParser(description="Network Anomaly Detector - Blue Team Security Tool")

        # Require the user to provide an interface flag (-i or --interface)
        parser.add_argument("-i", "--interface", required=True, help="Interface to sniff (e.g., 'lo', or 'wlp0sf3')")

        # Optional flag for a custom log file location (-l or --log)
        parser.add_argument("-l", "--log", default="alerts.log", help="Path to save the JSON log file")

        # parse the commands typed in the terminal
        args = parser.parse_args()

        # Now args.log exists and this will work perfectly!
        detector = AnomalyDetector(interface_name=args.interface, log_file=args.log)
        detector.capture_start()