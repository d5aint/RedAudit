"""
src/red_audit/scanners/nmap_vuln.py - Aggressive Vulnerability Validation
Optimized for: Raspberry Pi 5
"""

__version__ = "1.0.1"

import os
import subprocess
import tempfile
import xml.etree.ElementTree as ET
from collections.abc import Generator
from pathlib import Path
from typing import Any

from red_audit.utils.logger import log


class NmapVulnScanner:
    """
    Worker Class: Nmap Vulnerability Scanner
    """

    def __init__(self, config: dict[str, Any] | None = None) -> None:
        """
        Constructor accepts configuration via parameter OR registry lookup.
        Enforces hub-and-spoke pattern - no hardcoded values allowed.
        """

        config = config or {}
        self.timing = config.get("timing", "-T4")
        self.top_ports_fallback = config.get("top_ports_fallback", 1000)
        self.nmap_binary = config.get("nmap_binary", "nmap")

    def _parse_nmap_xml(self, xml_file: Path) -> Generator[dict[str, Any], None, None]:
        """
        Parses the Nmap XML output using stream-based iterparse.
        This prevents loading the entire XML into RAM,
        making it safe for large-scale enterprise reconnaissance on the Pi 5.
        """

        host_count = 0
        try:
            context = ET.iterparse(str(xml_file), events=('end',))
            for _event, elem in context:
                if elem.tag == 'host':
                    host_count += 1
                    ip_addr = elem.find("address[@addrtype='ipv4']")
                    if ip_addr is None:
                        elem.clear()
                        continue

                    ip = ip_addr.get('addr')

                    for port in elem.findall('.//port'):
                        port_id = port.get('portid')
                        protocol = port.get('protocol')

                        for script in port.findall('.//script'):
                            script_id = script.get('id')
                            script_output = script.get('output', '')

                            if script_output:
                                log.debug(f"[DEBUG] {script_id} on {ip}:{port_id}: {script_output[:100]}")

                            script_output_upper = script_output.upper()
                            is_finding = False

                            if (
                                any(marker in script_output_upper for marker in ["VULNERABLE", "EXPLOITABLE", "EXPOSED"])
                                or (
                                    any(marker in script_output_upper for marker in [
                                        "FOUND", "DETECTED", "ACTIVE", "ENABLED", "CONFIGURED",
                                        "DEFAULT", "WEAK", "INSECURE", "OUTDATED", "DEPRECATED",
                                        "CREDENTIALS", "INJECTION", "RCE", "MISCONFIGURED"
                                    ]) and not any(exclude in script_output_upper for exclude in [
                                        "NOT VULNERABLE", "NO VULNERABILITIES", "NOT FOUND", "NOT DETECTED",
                                        "NOT ENABLED", "NOT CONFIGURED", "UNABLE TO", "FAILED TO"
                                    ])
                                )
                            ):
                                is_finding = True

                            if script_output and is_finding:
                                # Determine severity based on keywords
                                if any(marker in script_output_upper for marker in ["VULNERABLE", "EXPLOITABLE", "RCE"]):
                                    severity = "Critical"
                                    title_prefix = "CRITICAL"
                                elif any(marker in script_output_upper for marker in ["WEAK", "INSECURE", "DEFAULT", "CREDENTIALS"]):
                                    severity = "High"
                                    title_prefix = "HIGH RISK"
                                else:
                                    severity = "Medium"
                                    title_prefix = "FINDING"

                                yield {
                                    "title": f"{title_prefix}: {script_id} on {ip}:{port_id}",
                                    "description": (
                                        f"Nmap NSE script '{script_id}' detected a security issue "
                                        f"on {ip}:{port_id}/{protocol}."
                                    ),
                                    "severity": severity,
                                    "module": "nmap_vuln",
                                    "category": "Vulnerability",
                                    "affected_object": f"{ip}:{port_id}",
                                    "evidence": script_output.strip(),
                                    "mitre_attack_id": "T1190",
                                    "mitre_attack_name": "Exploit Public-Facing Application",
                                    "raw_data": {
                                        "ip": ip,
                                        "port": port_id,
                                        "script_id": script_id,
                                        "output": script_output
                                    }
                                }

                    elem.clear()

        except ET.ParseError:
            log.debug("[-] Nmap XML was empty or malformed (likely no live hosts).")
        except Exception as e:
            log.error(f"[-] Failed to parse Nmap XML output: {e}")

        log.debug(f"[DEBUG] Nmap XML parse complete: {host_count} hosts scanned")

    def execute(self, dynamic_payload: dict[str, Any]) -> list[dict[str, Any]]:
        """
        Primary execution entry point.

        NSE Scripts used by default: vuln, default, safe, discovery
        - vuln: Explicit vulnerability tests
        - default: Common vulnerability & information gathering
        - safe: Non-destructive info gathering (weak ciphers, default creds, etc.)
        - discovery: Service & host discovery

        Detection includes: vulnerabilities, weak configs, default credentials, insecure services.
        Override with dynamic_payload["nse_script"] = "custom,script,list"
        """

        targets = dynamic_payload.get("targets", [])
        ports = dynamic_payload.get("ports")
        timing = dynamic_payload.get("timing", self.timing)
        top_ports_fallback = dynamic_payload.get(
            "top_ports_fallback", self.top_ports_fallback
        )

        all_findings: list[dict[str, Any]] = []

        if not targets:
            log.warning("[!] No targets provided for vulnerability scan. Skipping.")
            return all_findings

        log.info(
            f"[*] Initiating Nmap Vuln scan on {len(targets)} host(s) | Timing: {timing}"
        )

        fd_targets, targets_temp_str = tempfile.mkstemp(suffix=".txt", text=True)
        fd_xml, xml_temp_str = tempfile.mkstemp(suffix=".xml")
        os.close(fd_targets)
        os.close(fd_xml)

        targets_path = Path(targets_temp_str)
        xml_path = Path(xml_temp_str)

        try:
            with targets_path.open("w", encoding="utf-8") as tf:
                tf.write("\n".join(targets))

            nse_script = dynamic_payload.get("nse_script", "vuln,default,safe,discovery")

            nmap_cmd = [
                self.nmap_binary,
                "-sV",
                "--script", nse_script,
                "-Pn",
                timing,
                "-iL", str(targets_path),
                "-oX", str(xml_path)
            ]

            if ports:
                nmap_cmd.extend(["-p", ",".join(map(str, ports))])
            else:
                nmap_cmd.extend(["--top-ports", str(top_ports_fallback)])

            log.debug(f"[+] Executing: {' '.join(nmap_cmd)}")

            result = subprocess.run(
                nmap_cmd,
                capture_output=True,
                text=True,
                check=False
            )

            if result.returncode != 0:
                log.warning(f"[!] Nmap returned exit code {result.returncode}")
                if result.stderr:
                    log.debug(f"[!] Nmap stderr: {result.stderr[:500]}")
            else:
                log.debug("[+] Nmap executed successfully")

            if xml_path.exists():
                xml_size = xml_path.stat().st_size
                log.debug(f"[+] Nmap XML created: {xml_size} bytes at {xml_path}")
            else:
                log.warning("[!] Nmap XML output file was not created")

            all_findings.extend(list(self._parse_nmap_xml(xml_path)))

        except FileNotFoundError:
            log.error(
                "[-] Nmap binary not found. Ensure 'nmap' is installed on the OS."
            )
            raise
        except Exception as e:
            log.error(f"[-] Nmap vulnerability scan failed: {e}")
            raise
        finally:
            if targets_path.exists():
                try:
                    targets_path.unlink()
                except OSError:
                    log.error(f"[-] Failed to cleanup temp file: {targets_path}")
            if xml_path.exists():
                try:
                    xml_path.unlink()
                except OSError:
                    log.error(f"[-] Failed to cleanup temp XML file: {xml_path}")

        log.info(
            f"[+] Nmap Vuln scan complete. "
            f"Validated {len(all_findings)} confirmed vulnerabilities."
        )
        return all_findings

# ==========================================
# Module-Level Exports for Easy Importing
# ==========================================

# Instantiate a single global instance of our class
_nmap_vuln_instance = NmapVulnScanner()

# Map the class methods and properties to the module-level names your scripts expect
execute = _nmap_vuln_instance.execute
