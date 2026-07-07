"""
src/red_audit/scanners/network.py - Stealth Network Discovery & Port Scanning
Optimized for: Raspberry Pi 5 | 16GB RAM
"""

__version__ = "1.0.0"

import contextlib
import ipaddress
import os
import socket
import ssl
from collections.abc import Generator
from typing import Any, cast

import scapy.all as scapy
from scapy.layers.inet import IP, TCP

from red_audit.utils.helpers import stealth_chunker
from red_audit.utils.logger import log


class NetworkScanner:
    """
    Worker Class: Network Scanner
    """

    def __init__(self, config: dict[str, Any] | None = None) -> None:
        config = config or {}
        self.default_timeout = config.get("default_timeout", 1.0)
        self.tls_ports = config.get("tls_ports", [443, 8443, 636, 993, 995, 5986])
        self.legacy_tls = config.get("legacy_tls_protocols", ["TLSv1.0", "TLSv1.1", "SSLv3"])
        self.admin_ports = config.get("admin_ports", [22, 23, 3389, 5900, 5985, 5986])

        scapy.conf.verb = config.get("scapy_verb", 0)

    def _grab_ssl_cert(self, ip: str, port: int) -> dict[str, Any]:
        """
        Extracts X.509 metadata and protocol versions.
        """

        cert_info: dict[str, Any] = {}

        try:
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE

            with contextlib.suppress(AttributeError):
                ctx.minimum_version = ssl.TLSVersion.MINIMUM_SUPPORTED

            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
                sock.settimeout(self.default_timeout)
                with ctx.wrap_socket(sock, server_hostname=ip) as ssock:
                    ssock.connect((ip, port))
                    cert_info['Negotiated_Protocol'] = ssock.version()
                    cert = ssock.getpeercert(binary_form=False)

                    if not cert or not isinstance(cert, dict):
                        return cert_info

                    # 1. Parse Common Name (CN) - Used for Domain Leak detection
                    subject_raw: Any = cert.get('subject', [])
                    subject = dict(
                        x[0] for x in cast(
                            list[tuple[tuple[str, str], ...]], subject_raw
                        )
                    )
                    if 'commonName' in subject:
                        cert_info['CN'] = subject['commonName']

                    # 2. Parse Issuer
                    issuer_raw: Any = cert.get('issuer', [])
                    issuer = dict(
                        x[0] for x in cast(
                            list[tuple[tuple[str, str], ...]], issuer_raw
                        )
                    )
                    if 'organizationName' in issuer:
                        cert_info['Issuer'] = issuer['organizationName']
                    elif 'commonName' in issuer:
                        cert_info['Issuer'] = issuer['commonName']

                    # 3. Parse Subject Alternative Names (SANs)
                    sans: list[tuple[str, str]] = cast(
                        list[tuple[str, str]], cert.get('subjectAltName', [])
                    )
                    if sans:
                        cert_info['SANs'] = [x[1] for x in sans]

        except Exception as e:
            log.debug(f"SSL certificate extraction failed on {ip}:{port} - {e}")

        return cert_info

    def _grab_banner(self, ip: str, port: int) -> str:
        """
        Attempts to grab a plaintext service banner via HTTP HEAD.
        """

        try:
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
                s.settimeout(self.default_timeout)
                s.connect((ip, port))
                s.sendall(b"HEAD / HTTP/1.0\r\n\r\n")
                banner = s.recv(1024).decode('utf-8', errors='ignore').strip()
                return banner if banner else "Unknown Service"
        except Exception:
            return "No Banner"

    def _syn_scan_host(
        self, ip: str, ports: list[int], packet_delay: float
    ) -> Generator[dict[str, Any], None, None]:
        """
        Executes a throttled TCP SYN scan (Half-Open scan).
        """

        for port in ports:
            try:
                log.debug(f"Sending packet to IP:{ip} | Port: {port}...")

                # Craft the raw SYN packet for stealth discovery
                packet = IP(dst=ip)/TCP(dport=port, flags="S")
                response = scapy.sr1(
                    packet, timeout=packet_delay, verbose=scapy.conf.verb
                )

                # Send and wait for a single response
                if response and response.haslayer(TCP):
                    tcp_layer = response.getlayer(TCP)

                    # Check if it's a SYN-ACK (0x12)
                    if tcp_layer and tcp_layer.flags == 0x12:

                        # Immediately send RST to close the half-connection
                        rst_pkt = IP(dst=ip)/TCP(dport=port, flags="R")
                        scapy.send(rst_pkt, verbose=scapy.conf.verb)

                        banner = self._grab_banner(ip, port)

                        finding: dict[str, Any] = {
                            "title": f"Open Port: {port}/TCP",
                            "description": (
                                f"Discovered open TCP port {port}. "
                                f"Banner: {banner}"
                            ),
                            "severity": "Info",
                            "module": "network",
                            "category": "Discovery",
                            "affected_object": ip,
                            "evidence": banner,
                            "mitre_attack_id": "T1046",
                            "mitre_attack_name": "Network Service Discovery",
                            "raw_data": {
                                "port": port,
                                "protocol": "TCP",
                                "state": "open",
                                "banner": banner
                            }
                        }

                        # Cryptographic Intelligence Gathering (TLS/SSL)
                        if port in self.tls_ports:
                            cert_data = self._grab_ssl_cert(ip, port)
                            if cert_data:
                                neg_proto = cert_data.get(
                                    'Negotiated_Protocol', 'Unknown'
                                )
                                finding["description"] = (
                                    f"Discovered TLS service on {port}/TCP. "
                                    f"Protocol: {neg_proto}"
                                )
                                finding["evidence"] = (
                                    f"SSL Certificate Data:\n{cert_data}"
                                )
                                finding["raw_data"]["ssl_cert"] = cert_data

                                # FLAG 1: Deprecated Protocol Check
                                if neg_proto in self.legacy_tls:
                                    finding["severity"] = "Medium"
                                    finding["title"] = (
                                        f"Deprecated Crypto: {neg_proto} Enabled"
                                    )
                                    finding["category"] = "Vulnerability"

                                # FLAG 2: Internal Domain Leak Check
                                cn = cert_data.get("CN", "")
                                if cn and ".local" in cn.lower():
                                    finding["severity"] = "Low"
                                    finding["title"] = (
                                        f"Internal Domain Name Leak: {cn}"
                                    )
                            else:
                                finding["description"] = (
                                    f"Discovered open TCP port {port} "
                                    "(TLS Handshake Failed)."
                                )

                        # Standard Plaintext Intelligence Gathering
                        else:
                            finding["description"] = (
                                f"Discovered open TCP port {port}. "
                                f"Banner: {banner}"
                            )
                            finding["evidence"] = banner
                            finding["raw_data"]["banner"] = banner

                        # Administrative Port Elevation
                        if port in self.admin_ports and finding["severity"] == "Info":
                            finding["severity"] = "Low"
                            finding["title"] = (
                                f"Administrative Port Exposed: {port}/TCP"
                            )

                        yield finding

            except Exception as e:
                log.debug(f"Error scanning {ip}:{port} - {e}")

    def execute(self, dynamic_payload: dict[str, Any]) -> list[dict[str, Any]]:
        """
        Main entrypoint for network discovery.
        """

        raw_targets = dynamic_payload.get("targets", [])
        ports = dynamic_payload.get("ports", [])
        packet_delay = dynamic_payload.get("packet_delay", 0.1)
        chunk_size = dynamic_payload.get("chunk_size", 5)
        batch_delay = dynamic_payload.get("batch_delay", 2.0)

        targets = []
        for t in raw_targets:
            try:
                if ipaddress.ip_address(t).is_private:
                    targets.append(t)
            except ValueError:
                pass

        if not targets or not ports:
            log.error(
                "[!] NetworkScanner: Missing or invalid (public) targets/ports in payload."
            )
            return []

        if os.geteuid() != 0:
            log.error("[!] Network scan requires root/sudo privileges.")
            return []

        all_findings: list[dict[str, Any]] = []
        log.info(f"[*] Initiating stealth SYN scan against {len(targets)} targets...")

        for chunk in stealth_chunker(targets, chunk_size, batch_delay):
            for ip in chunk:
                log.debug(f"Scanning {ip}...")
                all_findings.extend(list(self._syn_scan_host(ip, ports, packet_delay)))

        log.info(f"[+] Network scan complete. Discovered {len(all_findings)} open ports.")

        return all_findings

# --- Factory Function for Worker Creation ---

def create_network_scanner(
    config: dict[str, Any] | None = None
) -> NetworkScanner:
    """
    Factory function for creating NetworkScanner worker.
    """

    return NetworkScanner(config=config)
