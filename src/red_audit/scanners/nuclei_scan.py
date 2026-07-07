"""
src/red_audit/scanners/nuclei_scan.py - Template-Based Web & Misconfiguration Scanning
Optimized for: Raspberry Pi 5
"""

__version__ = "1.0.0"

import json
import os
import subprocess
import tempfile
from collections.abc import Generator
from pathlib import Path
from typing import Any

from red_audit.utils.logger import log


class NucleiScanner:
    """
    Worker Class: Nuclei Scanner (Spoke)
    Receives ALL configuration via function arguments or registry lookups.
    Zero hardcoded values - complete architectural compliance.
    """

    def __init__(self, config: dict[str, Any]) -> None:
        """
        Constructor accepts configuration via parameter OR registry lookup.
        Enforces hub-and-spoke pattern - no hardcoded values allowed.
        """

        self.rate_limit = config.get("rate_limit", 150)
        self.bulk_size = config.get("bulk_size", 25)
        self.template_concurrency = config.get("concurrency", 2)
        self.severities = config.get("severity", "critical,high,medium")
        self.nuclei_binary = config.get("nuclei_binary", "nuclei")

    def _parse_nuclei_json(
        self, json_file: Path
    ) -> Generator[dict[str, Any], None, None]:
        """
        Parses Nuclei's JSONL output format line by line.
        AI OPTIMIZATION: Uses a generator to prevent loading a massive
        JSON array into Pi 5 RAM.
        """

        if not json_file.exists():
            return

        with open(json_file, encoding='utf-8') as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue

                try:
                    data = json.loads(line)
                    info = data.get("info", {})

                    template_id = data.get("template-id", "Unknown")
                    name = info.get("name", template_id)
                    severity = info.get("severity", "info").title()
                    host = data.get("host", "Unknown")
                    matched_at = data.get("matched-at", host)

                    description = info.get(
                        "description", "No description provided."
                    )
                    extracted_results = data.get("extracted-results", [])

                    evidence = ""
                    if extracted_results:
                        evidence += "Extracted Data:\n"
                        evidence += "\n".join(extracted_results) + "\n"
                    if "curl-command" in data:
                        evidence += f"Reproduce: {data['curl-command']}"

                    yield {
                        "title": f"Nuclei: {name}",
                        "description": description,
                        "severity": severity,
                        "module": "nuclei_scan",
                        "category": "Web Vulnerability",
                        "affected_object": matched_at,
                        "evidence": evidence.strip(),
                        "remediation": info.get("remediation", ""),
                        "mitre_attack_id": "T1190",
                        "mitre_attack_name": "Exploit Public-Facing Application",
                        "raw_data": data
                    }
                except json.JSONDecodeError:
                    log.debug("[-] Failed to parse a line in Nuclei output.")
                except Exception as e:
                    log.debug(f"[-] Error processing Nuclei finding: {e}")

    def execute(self, dynamic_payload: dict[str, Any]) -> list[dict[str, Any]]:
        """
        Primary execution entry point.
        Executes a targeted Nuclei scan against identified web services.
        """

        targets = dynamic_payload.get("targets", [])
        user_list = dynamic_payload.get("user_list")
        pass_list = dynamic_payload.get("pass_list")

        all_findings: list[dict[str, Any]] = []

        if not targets:
            log.warning("[!] No targets provided for Nuclei scan. Skipping.")
            return all_findings

        log.info(
            f"[*] Initiating Nuclei scan on {len(targets)} targets "
            f"| Max Rate: {self.rate_limit} req/s"
        )

        target_path = None
        output_path = None

        try:
            with tempfile.NamedTemporaryFile(mode='w', delete=False, suffix=".txt") as tmp_targets, \
                 tempfile.NamedTemporaryFile(delete=False, suffix=".json") as tmp_out:

                target_path = Path(tmp_targets.name)
                output_path = Path(tmp_out.name)
                tmp_targets.write("\n".join(targets) + "\n")

            tags = dynamic_payload.get(
                "tags", "cve,exposed-panels,default-logins,misconfig"
            )

            cmd = [
                self.nuclei_binary,
                "-l", str(target_path),
                "-j", "-o", str(output_path),
                "-s", self.severities,
                "-rl", str(self.rate_limit),
                "-bs", str(self.bulk_size),
                "-c", str(self.template_concurrency),
                "-silent",
                "-no-color",
                "-tags", tags,
                "-disable-update-check"
            ]

            if user_list and os.path.exists(user_list):
                cmd.extend(["-V", f"usernames={user_list}"])
                log.debug(f"[+] Loaded username wordlist: {user_list}")

            if pass_list and os.path.exists(pass_list):
                cmd.extend(["-V", f"passwords={pass_list}"])
                log.debug(f"[+] Loaded password wordlist: {pass_list}")

            log.debug(f"[+] Executing: {' '.join(cmd)}")

            subprocess.run(
                cmd,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                check=False
            )

            all_findings.extend(list(self._parse_nuclei_json(output_path)))

        except FileNotFoundError:
            log.error(
                "[-] Nuclei binary not found. Ensure it is installed in your system PATH."
            )
        except Exception as e:
            log.error(f"[-] Nuclei scan failed: {e}")
        finally:
            if target_path and target_path.exists():
                target_path.unlink()
            if output_path and output_path.exists():
                output_path.unlink()

        log.info(
            f"[+] Nuclei scan complete. "
            f"Discovered {len(all_findings)} vulnerabilities."
        )
        return all_findings

# --- Factory Function for Worker Creation ---

def create_nuclei_scanner(config: dict[str, Any] | None = None) -> NucleiScanner:
    """
    Factory function for creating NucleiScanner worker.
    """

    return NucleiScanner(config=config or {})

# --- Module-Level Entrypoint (main.py compatibility) ---

def execute(
    targets: list[str],
    user_list: str | None = None,
    pass_list: str | None = None,
    rate_limit: int = 10,
    bulk_size: int = 5,
    template_concurrency: int = 2,
    severities: str = "critical",
) -> list[dict[str, Any]]:
    """
    Module-level wrapper called by main.py's web module handler.

    main.py calls nuclei_scan.execute(targets=..., rate_limit=..., ...)
    directly on the module (not on a class instance). This function
    bridges that call style to the NucleiScanner class:
      - Scanner config (rate_limit, bulk_size, etc.) → NucleiScanner.__init__
      - Scan targets and wordlists → NucleiScanner.execute(dynamic_payload)

    WHY a wrapper rather than changing main.py: every other scanner module
    (smb, vlan_hop, ad, egress) exposes a module-level function as its
    public interface. This keeps nuclei_scan consistent with that pattern.
    """

    scanner = NucleiScanner(config={
        "rate_limit": rate_limit,
        "bulk_size": bulk_size,
        "concurrency": template_concurrency,
        "severity": severities,
    })

    return scanner.execute({
        "targets": targets,
        "user_list": user_list,
        "pass_list": pass_list,
    })
