# Testing Guide

This file explains how to test the packet analyzer in a safe, beginner-friendly way.

## 1. Install dependencies

Use the project virtual environment and install everything listed in `requirements.txt`:

```bash
./.venv/bin/python -m pip install -r requirements.txt
```

If `scapy` is already installed, this command will simply confirm it.

## 2. Check for syntax errors

Run a compile check before trying the sniffer on a real network:

```bash
./.venv/bin/python -m py_compile sniffer.py
```

If this command finishes with no output, the file has no syntax errors.

## 3. Smoke test the packet handlers

This test checks the logic without needing live network traffic.

```bash
./.venv/bin/python - <<'PY'
from pathlib import Path
import tempfile
from scapy.all import Ether, ARP, IP, TCP, UDP
import sniffer

with tempfile.TemporaryDirectory() as tmpdir:
    sniffer.LOG_FILE = Path(tmpdir) / "threat_log.txt"
    sniffer.ip_to_mac.clear()
    sniffer.connection_attempts.clear()

    sniffer.handle_packet(Ether()/IP(src="192.168.1.15", dst="192.168.1.1")/TCP())
    sniffer.handle_packet(Ether()/IP(src="192.168.1.1", dst="192.168.1.15")/UDP())
    sniffer.handle_packet(Ether()/ARP(psrc="192.168.1.20", pdst="192.168.1.1", hwsrc="aa:bb:cc:11:22:33"))
    sniffer.handle_packet(Ether()/ARP(psrc="192.168.1.20", pdst="192.168.1.1", hwsrc="ff:ee:dd:44:55:66"))

    print(sniffer.LOG_FILE.read_text())
PY
```

What you should see:

- Packet lines that look like `[PACKET] IP: ... | Protocol: ...`
- A red ARP spoofing warning when the MAC address changes
- A saved warning inside `threat_log.txt`

## 4. Test live sniffing

Live packet capture usually needs administrator or root privileges.

```bash
sudo ./.venv/bin/python sniffer.py
```

If you run it without the right privileges, the script should print a permission warning and tell you to rerun it with admin/root access.

## 5. Expected behavior checklist

- TCP packets print the source IP, destination IP, and `TCP`.
- UDP packets print the source IP, destination IP, and `UDP`.
- ARP packets print the source IP, destination IP, and `ARP`.
- If an IP suddenly maps to a new MAC address, a warning appears in red.
- Every warning is appended to `threat_log.txt` with a timestamp.