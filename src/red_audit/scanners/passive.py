"""
src/red_audit/scanners/passive.py - Stealthy Network Reconnaissance (Ghost Mode)
Optimized for: Raspberry Pi 5 | 16GB RAM
"""

__version__ = "1.0.0"

import ipaddress
import socket
from typing import Any

import scapy.all as scapy
from scapy.layers.dhcp import DHCP
from scapy.layers.dns import DNSQR
from scapy.layers.inet import IP, TCP, UDP
from scapy.layers.l2 import ARP, Dot1Q, Ether

from red_audit.registry import registry
from red_audit.utils.logger import log

scapy.conf.verb = 0

class GhostMode:
    """
    Passive network listener to identify targets without active probing.
    """

    def __init__(self, config: dict[str, Any] | None = None, interface: str | None = None) -> None:
        """
        No hardcoded limits; all constraints are injected from the Hub.
        """

        config = config or {}
        self.interface = interface or registry.hw.primary_iface
        self.max_hosts = config.get("max_hosts", 1000)
        self.scapy_verb = config.get("scapy_verb", 0)

        self.discovered_hosts: dict[str, dict[str, Any]] = {}
        self.gateways: set[str] = set()
        self.discovered_vlans: set[int] = set()
        socket.setdefaulttimeout(0.5)

    def _fingerprint_os(self, ttl: int) -> str:
        """
        Passive OS Fingerprinting based on TTL values.
        """

        if ttl <= 64:
            return "Linux/IoT/Android"
        elif ttl <= 128:
            return "Windows"
        elif ttl <= 255:
            return "Solaris/Cisco"
        return "Unknown"

    def _resolve_hostname(self, ip: str) -> str:
        """
        Attempts a fast reverse DNS lookup for missing hostnames.
        """

        try:
            host, _, _ = socket.gethostbyaddr(ip)
            return host
        except Exception:
            return "Unknown"

    def _packet_handler(self, pkt: Any) -> None:
        """
        Analyzes captured packets to extract host metadata.
        """

        ip_src = None
        mac_src = None
        hostname = None
        ttl = 0

        # 0. Detect 802.1Q VLAN Tags (Trunk Port Check)
        if pkt.haslayer(Dot1Q):
            vlan_id = pkt.getlayer(Dot1Q).vlan
            if vlan_id not in self.discovered_vlans:
                self.discovered_vlans.add(vlan_id)

        # 1. ARP Parsing (Local Subnet Discovery)
        if pkt.haslayer(ARP) and pkt[ARP].op in (1, 2):
            ip_src = pkt[ARP].psrc
            mac_src = pkt[ARP].hwsrc

        # 2. IP Parsing (General Traffic & OS Fingerprinting)
        elif pkt.haslayer(IP):
            ip_src = pkt[IP].src
            ttl = pkt[IP].ttl
            if pkt.haslayer(Ether):
                mac_src = pkt[Ether].src

        # 3. DHCP Parsing (Hostname & Gateway Leaks)
        if pkt.haslayer(DHCP):
            for opt in pkt[DHCP].options:
                if isinstance(opt, tuple):
                    if opt[0] == "hostname":
                        hostname = opt[1].decode('utf-8', errors='ignore')
                    elif opt[0] == "router":
                        routers = opt[1] if isinstance(opt[1], list) else [opt[1]]
                        for r in routers:
                            try:
                                r_obj = ipaddress.ip_address(r)
                                if (
                                    r_obj.version == 4
                                    and r_obj.is_private
                                    and not r_obj.is_loopback
                                    and not r_obj.is_link_local
                                ):
                                    self.gateways.add(r)
                            except ValueError:
                                pass

        # 4. MDNS/LLMNR/NBNS (Local Name Resolution Leaks)
        if pkt.haslayer(UDP) and pkt.haslayer(DNSQR) and pkt[UDP].dport in [5353, 5355, 137]:
            qname = pkt[DNSQR].qname.decode('utf-8', errors='ignore').strip('.')
            if ip_src:
                hostname = qname

        # --- Strict RFC 1918 Filtering (IPv4 Only) ---
        is_targetable = False
        if ip_src:
            try:
                ip_obj = ipaddress.ip_address(ip_src)
                is_targetable = (
                    ip_obj.version == 4
                    and ip_obj.is_private
                    and not ip_obj.is_loopback
                    and not ip_obj.is_link_local
                )
            except ValueError:
                is_targetable = False

        if is_targetable and ip_src:
            if ip_src.endswith(".1") or ip_src.endswith(".254"):
                self.gateways.add(ip_src)

            if ip_src not in self.discovered_hosts and len(self.discovered_hosts) < self.max_hosts:
                self.discovered_hosts[ip_src] = {
                    "mac": mac_src or "Unknown",
                    "hostname": hostname,
                    "os_guess": self._fingerprint_os(ttl) if pkt.haslayer(IP) else "Unknown",
                    "protocols": set()
                }
            elif ip_src in self.discovered_hosts:
                if mac_src and self.discovered_hosts[ip_src]["mac"] == "Unknown":
                    self.discovered_hosts[ip_src]["mac"] = mac_src
                if hostname and not self.discovered_hosts[ip_src]["hostname"]:
                    self.discovered_hosts[ip_src]["hostname"] = hostname

                # Passively track standard services while ignoring ephemeral ports
                common_ports = {8080, 8443, 3389, 5900}
                if pkt.haslayer(TCP):
                    sport = pkt[TCP].sport
                    if sport <= 1024 or sport in common_ports:
                        self.discovered_hosts[ip_src]["protocols"].add(f"TCP:{sport}")
                elif pkt.haslayer(UDP):
                    sport = pkt[UDP].sport
                    if sport <= 1024 or sport in common_ports:
                        self.discovered_hosts[ip_src]["protocols"].add(f"UDP:{sport}")

    def _lookup_vendor(self, mac: str) -> str:
        """
        Resolves MAC OUI to manufacturer name using Scapy's built-in Wireshark database.
        """
        if not mac or mac == "Unknown":
            return "Unknown"
        try:
            result = scapy.conf.manufdb.lookup(mac)
            if result and result[0]:
                return str(result[0])
        except Exception:
            pass
        return "Unknown"

    def get_subnet(self, ip: str) -> str:
        """
        Extracts the /24 subnet securely using the ipaddress library.
        """

        try:
            network = ipaddress.IPv4Interface(f"{ip}/24").network
            return str(network.with_prefixlen)
        except ValueError:
            return "Unknown"

    def execute(self, duration: int) -> list[dict[str, Any]]:
        """
        Entrypoint for passive sniffing.
        """

        log.info(
            f"[*] Starting Passive Mode on {self.interface} for {duration} seconds..."
        )

        try:
            scapy.sniff(
                iface=self.interface,
                prn=self._packet_handler,
                timeout=duration,
                store=0
            )
        except Exception as e:
            log.error(f"[-] Sniffing failed on {self.interface}: {e}")

        all_findings = []
        subnets_found: dict[str, int] = {}

        for ip, data in self.discovered_hosts.items():
            mac = data["mac"]
            host = data["hostname"]
            os_guess = data.get("os_guess", "Unknown")

            subnet = self.get_subnet(ip)
            if subnet != "Unknown":
                subnets_found[subnet] = subnets_found.get(subnet, 0) + 1

            if not host:
                host = self._resolve_hostname(ip)

            observed_protos = list(data["protocols"])
            is_gateway = ip in self.gateways
            vendor = self._lookup_vendor(mac)

            title = "Passive Discovery: Network Gateway" if is_gateway else "Passive Host Discovery"
            category = "Infrastructure" if is_gateway else "Reconnaissance"

            evidence = (
                f"MAC Address: {mac} ({vendor})\n"
                f"OS Guess: {os_guess}\n"
                f"Observed Protocols: {', '.join(observed_protos[:5])}"
            )

            finding = {
                "title": title,
                "description": f"Passively observed host {ip} ({host}) communicating.",
                "severity": "Info",
                "module": "passive",
                "category": category,
                "affected_object": ip,
                "evidence": evidence,
                "mitre_attack_id": "T1046",
                "mitre_attack_name": "Network Service Discovery",
                "raw_data": {
                    "ip": ip,
                    "mac": mac,
                    "vendor": vendor,
                    "hostname": host,
                    "os": os_guess,
                    "protocols": observed_protos
                }
            }
            all_findings.append(finding)

        if len(subnets_found) > 1:
            all_findings.append({
                "title": "Network Segmentation Identified",
                "description": f"Detected traffic across {len(subnets_found)} subnets.",
                "severity": "Low",
                "module": "passive",
                "category": "Infrastructure",
                "affected_object": ", ".join(subnets_found.keys()),
                "evidence": f"Subnet distribution: {subnets_found}",
                "mitre_attack_id": "T1046"
            })

        if self.discovered_vlans:
            all_findings.append({
                "title": "802.1Q Trunk Port Identified",
                "description": f"Interface {self.interface} is receiving tagged traffic.",
                "severity": "High",
                "module": "passive",
                "category": "Infrastructure",
                "affected_object": self.interface,
                "evidence": f"VLAN IDs detected: {list(self.discovered_vlans)}",
                "raw_data": {"vlans": list(self.discovered_vlans)}
            })

        log.info(
            f"[+] Passive Mode complete. "
            f"Discovered {len(self.discovered_hosts)} unique internal hosts."
        )
        return all_findings

# --- Factory Function for Worker Creation ---

def create_ghost_mode(config: dict[str, Any] | None = None) -> GhostMode:
    """
    Factory function for creating GhostMode worker.
    """

    return GhostMode(config=config)
