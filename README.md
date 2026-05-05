# Packet Analyzer

This project is a small real-time packet sniffer built with Python and Scapy.
It watches live network traffic, prints readable packet summaries, and warns when it sees a possible ARP spoofing attack.

## What The Tool Does

- Captures live TCP, UDP, and ARP packets.
- Prints the source IP, destination IP, and protocol type for each packet.
- Remembers which MAC address belongs to each IP address.
- Raises a red warning when an IP suddenly appears with a new MAC address.
- Saves every warning to `threat_log.txt` with a timestamp.

## Example Output

```text
[*] Starting Sniffer... Press Ctrl+C to stop.

[PACKET] IP: 192.168.1.15 -> 192.168.1.1 | Protocol: TCP
[PACKET] IP: 192.168.1.1 -> 192.168.1.15 | Protocol: UDP
[PACKET] IP: 192.168.1.20 -> 192.168.1.1 | Protocol: ARP

[!] WARNING: ARP Spoofing Detected!

    IP: 192.168.1.1

    Old MAC: aa:bb:cc:11:22:33

    New MAC: ff:ee:dd:44:55:66

    Alert saved to threat_log.txt
```

## Install

1. Make sure you are using the project virtual environment.
2. Install Scapy if it is missing:

```bash
./.venv/bin/python -m pip install scapy
```

## Run

Live packet sniffing usually needs administrator or root privileges.

```bash
sudo ./.venv/bin/python sniffer.py
```

If you run it without the needed privileges, the script will clearly tell you to rerun it with admin/root access.

## Notes

The first time a new warning appears, the script creates `threat_log.txt` automatically if it is missing.
That makes the tool safer for beginners because it does not depend on a log file already being present.