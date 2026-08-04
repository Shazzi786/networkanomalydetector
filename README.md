# Network Anomaly Detector (Blue Team Tool)

A lightweight, object-oriented Python network traffic analyzer designed for Blue Team operations. This tool captures live network packets, tracks state using sliding time windows, and detects suspicious network behaviors like Port Scans and ICMP Floods. 

Alerts are output in a SIEM-ready JSON format for easy ingestion into enterprise security dashboards like Splunk, Elastic Security, or Wazuh.

## Features
* **Live Packet Sniffing:** Utilizes `pyshark` and `asyncio` to capture and analyze traffic in real-time.
* **Sliding Time Windows:** Implements a 10-second rolling window to differentiate between slow, normal traffic and rapid, malicious attacks (preventing false positives).
* **Port Scan Detection:** Alerts when a single source IP connects to multiple unique destination ports within the time window.
* **ICMP Flood Detection:** Detects DoS attempts by tracking ping frequencies.
* **Structured JSON Logging:** Writes events to disk instantly using `.flush()` to ensure logs are captured even if the script is terminated abruptly.
* **Command-Line Interface:** Fully configurable via terminal flags using `argparse`.

## Prerequisites
* Python 3.8+
* `tshark` (Wireshark command-line tool) must be installed on your system.
* Linux environment (requires `sudo` privileges to sniff interfaces).

## Installation

1. Clone the repository:
   ```bash
   git clone [https://github.com/yourusername/networkanomalydetector.git](https://github.com/yourusername/networkanomalydetector.git)
   cd networkanomalydetector
   
2. Create and activate a virtual environment
    ```bash
   python3 -m venv .venv
   source .venv/bin/activate

3. Install dependencies:
    ```bash
   pip install pyshark


## Usage
The tool sniffs a live network for traffic, it must use sudo

1. Basic Run
    ```bash
   sudo .venv/bin/python detection.py -i lo
   
2. Custom Log File and Wi-Fi Interface:
    ```bash
   sudo .venv/bin/python -i wlan0 -l /path/to/custom_alert.log

3. View Help Menu
    ```bash
   sudo .venv/bin/python detection.py --help

### How to find your Network Interface Name
1. If you are new to packet sniffing, you might not know the name of your network interface. 
An interface is simply the hardware (like a Wi-Fi card or Ethernet port) your computer uses to talk to the network.
Since this tool uses `tshark`, you can list all available interfaces on your machine by running:
    ```bash
    tshark -D

2. Alternatively, you can use Linux commands to view your network connection. Look for eth0 or enp... for Ethernet connections or wlan0 or wlp... for Wi-Fi connections
    ```bash
    ip a

## Testing 
You can test the detection algorithms locally using two terminal windows or tabs 
1. Start the detector in the First Terminal on the Loopback interface (-i lo)

2. In the Second Terminal trigger the attacks:
### Trigger ICMP Flood
    ping -i 0.2 127.0.0.1

### Trigger Port Scan
    nc -zv 127.0.0.1 80-90

## Sample Log Output
{"timestamp": "2026-08-03T13:37:26.357644", "alert_type": "SYSTEM_AUDIT", "Source_IP": "localhost", "Details": "AnomalyDetector started on interface: lo"}
{"timestamp": "2026-08-03T13:42:15.112234", "alert_type": "Port Scan", "Source_IP": "127.0.0.1", "Details": "Hit 5 unique ports in 10s"}
{"timestamp": "2026-08-03T13:45:30.998122", "alert_type": "ICMP Flood", "Source_IP": "127.0.0.1", "Details": "Exceeded 10 packets in 10s"}
