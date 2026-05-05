"""Real-time packet sniffer with basic ARP spoofing detection."""

from __future__ import annotations

import errno
from collections import defaultdict
from datetime import datetime
from pathlib import Path
from typing import Dict, Optional

from scapy.all import ARP, IP, TCP, UDP, sniff


LOG_FILE = Path(__file__).with_name("threat_log.txt")
ip_to_mac: Dict[str, str] = {}
connection_attempts = defaultdict(list)


def ensure_log_file() -> None:
	"""Create the alert log if it does not already exist."""

	LOG_FILE.touch(exist_ok=True)


def timestamp() -> str:
	"""Return the current date and time in a readable format."""

	return datetime.now().strftime("%Y-%m-%d %H:%M:%S")


def log_warning(message: str) -> None:
	"""Save a warning message to the alert log with a timestamp."""

	ensure_log_file()
	with LOG_FILE.open("a", encoding="utf-8") as log_file:
		log_file.write(f"[{timestamp()}] {message}\n")


def print_warning(message: str) -> None:
	"""Print a red warning message to the terminal."""

	red = "\033[31m"
	reset = "\033[0m"
	print(f"{red}{message}{reset}")


def print_packet_summary(source_ip: str, destination_ip: str, protocol: str) -> None:
	"""Print one captured packet in a simple beginner-friendly format."""

	print(f"[PACKET] IP: {source_ip} -> {destination_ip} | Protocol: {protocol}")


def detect_arp_spoofing(ip_address: str, mac_address: str) -> None:
	"""Store a new mapping or warn if a known IP changes MAC addresses."""

	old_mac = ip_to_mac.get(ip_address)
	if old_mac is None:
		ip_to_mac[ip_address] = mac_address
		return

	if old_mac.lower() != mac_address.lower():
		warning_message = (
			"[!] WARNING: ARP Spoofing Detected!\n\n"
			f"    IP: {ip_address}\n\n"
			f"    Old MAC: {old_mac}\n\n"
			f"    New MAC: {mac_address}\n\n"
			"    Alert saved to threat_log.txt"
		)
		print_warning(warning_message)
		log_warning(
			f"WARNING: ARP spoofing detected for IP {ip_address} | "
			f"old_mac={old_mac} | new_mac={mac_address}"
		)
		ip_to_mac[ip_address] = mac_address


def track_connection_attempt(source_ip: str) -> None:
	"""Watch for many connection attempts from one IP in a short time window."""

	current_time = datetime.now().timestamp()
	attempts = connection_attempts[source_ip]
	attempts.append(current_time)
	connection_attempts[source_ip] = [
		attempt_time for attempt_time in attempts if current_time - attempt_time <= 5
	]

	if len(connection_attempts[source_ip]) > 10:
		message = f"[!] WARNING: Possible port scan detected from {source_ip}"
		print_warning(message)
		log_warning(message)
		connection_attempts[source_ip].clear()


def handle_arp_packet(packet) -> None:
	"""Inspect ARP packets for IP-to-MAC changes."""

	sender_ip = packet[ARP].psrc
	sender_mac = packet[ARP].hwsrc

	if sender_ip and sender_mac:
		detect_arp_spoofing(sender_ip, sender_mac)


def handle_ip_packet(packet) -> None:
	"""Print TCP and UDP packets and keep a small burst detector running."""

	if IP not in packet:
		return

	source_ip = packet[IP].src
	destination_ip = packet[IP].dst

	if TCP in packet:
		print_packet_summary(source_ip, destination_ip, "TCP")
		track_connection_attempt(source_ip)
	elif UDP in packet:
		print_packet_summary(source_ip, destination_ip, "UDP")
	else:
		return


def handle_packet(packet) -> None:
	"""Dispatch each packet to the right analyzer."""

	if ARP in packet:
		sender_ip: Optional[str] = packet[ARP].psrc
		sender_mac: Optional[str] = packet[ARP].hwsrc

		if sender_ip and sender_mac:
			detect_arp_spoofing(sender_ip, sender_mac)
		print_packet_summary(sender_ip or "unknown", packet[ARP].pdst or "unknown", "ARP")
		return

	handle_ip_packet(packet)


def start_sniffing() -> None:
	"""Start live packet capture."""

	print("[*] Starting Sniffer... Press Ctrl+C to stop.\n")
	try:
		sniff(prn=handle_packet, store=False, filter="arp or tcp or udp")
	except PermissionError:
		print_warning("[!] WARNING: Permission denied while starting packet capture.")
		print("Run this script with administrative/root privileges.")
	except OSError as error:
		if error.errno in {errno.EACCES, errno.EPERM}:
			print_warning("[!] WARNING: Permission denied while starting packet capture.")
			print("Run this script with administrative/root privileges.")
		else:
			raise
	except KeyboardInterrupt:
		print("\n[*] Sniffer stopped.")


def main() -> None:
	"""Program entry point."""

	ensure_log_file()
	start_sniffing()


if __name__ == "__main__":
	main()
