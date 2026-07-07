"""
src/red_audit/main.py - Core CLI Orchestrator for Red Audit
Optimized for: Raspberry Pi 5 | 16GB RAM
"""

__version__ = "1.0.1"

import argparse
import ipaddress
import os
import subprocess
import sys
import traceback
from collections.abc import Generator
from pathlib import Path
from typing import Any

from rich.console import Console

from red_audit.registry import registry
from red_audit.reporting.ai import IntelligenceEngine
from red_audit.reporting.engine import ReportEngine
from red_audit.scanners import ad, egress, network, nmap_vuln, nuclei_scan, passive, smb, vlan_hop
from red_audit.utils.data_miner import DataMiner
from red_audit.utils.helpers import parse_targets, stealth_chunker
from red_audit.utils.logger import flush_logs, log, setup_logger
from red_audit.utils.vulnrich import create_vulnrich_db

console = Console()

def parse_args() -> argparse.Namespace:
    """
    Defines the CLI arguments for all Orchestrator modules using subcommands.
    """

    parser = argparse.ArgumentParser(description="🔴 Red Audit - OPSEC-Safe Hardware Implant")
    parser.add_argument("--debug", action="store_true", help="Enable verbose debug logging")
    parser.add_argument("--json", action="store_true", help="Enable JSON report export at end of run")
    parser.add_argument("--manage-hosts-file", action="store_true", help="Manage master_live_hosts.txt (list, clear, reset)")

    subparsers = parser.add_subparsers(dest="module", help="Orchestrator Modules", required=True)

    # --- System Handlers ---
    subparsers.add_parser("recover", help="Recover interrupted session")

    # --- Ghost Mode / Recon ---
    passive_parser = subparsers.add_parser("passive", help="Zero-packet passive network mapping")
    passive_parser.add_argument("-i", "--interface", default=registry.hw.primary_iface, help="Listening interface (default: eth0)")
    passive_parser.add_argument("--timeout", type=int, default=registry.stealth_config.get("ghost_duration"), help="Listening time in seconds")
    passive_parser.add_argument("--scan-ports", action="store_true", help="Auto-SYN scan discovered IPs")
    passive_parser.add_argument("--auto-nmap", action="store_true", help="Pass live hosts to Nmap")

    # --- Layer 2 / VLAN Hopping ---
    vlan_parser = subparsers.add_parser("vlan", help="Test DTP Spoofing/Double Tagging")
    vlan_parser.add_argument("-i", "--interface", default=registry.hw.primary_iface, help="Outgoing interface")
    vlan_parser.add_argument("-t", "--target", help="Target IP on an isolated VLAN", default="")
    vlan_parser.add_argument("--vlans", help="Comma-separated inner VLAN IDs (e.g., 10,20,99)", default="")

    # --- Network Module ---
    net_parser = subparsers.add_parser("network", help="Stealth SYN scanning")
    net_parser.add_argument("-t", "--target", help="IP, CIDR, 'auto', or file path", required=True)
    net_parser.add_argument("--auto-nmap", action="store_true", help="Pass live hosts to Nmap")

    # --- Nmap Vulnerability Scanner ---
    nmap_parser = subparsers.add_parser("nmap", help="NSE vulnerability scanning")
    nmap_parser.add_argument("-t", "--target", help="IP, CIDR, 'auto', or file path", required=True)
    nmap_parser.add_argument("-p", "--ports", help="Specific ports (comma-separated, e.g., 80,443)", default="")

    # --- Web Scanner Module ---
    web_parser = subparsers.add_parser("web", help="Hunt for exposed web panels")
    web_parser.add_argument("-t", "--target", help="Target URL or IP", required=True)
    web_parser.add_argument("-U", "--user-list", help="Custom usernames file", default="")
    web_parser.add_argument("-P", "--pass-list", help="Custom passwords file", default="")

    # --- SMB Harvesting ---
    smb_parser = subparsers.add_parser("smb", help="Enumerate SMB shares/extract files")
    smb_parser.add_argument("-t", "--target", help="IP, CIDR, 'auto', or file path", required=True)
    smb_parser.add_argument("-d", "--domain", help="AD Domain", default="")
    smb_parser.add_argument("-u", "--user", help="Username", default="")
    smb_parser.add_argument("-p", "--password", help="Password", default="")
    smb_parser.add_argument("-H", "--hash", help="NTLM Hash (LM:NT)", default="")

    # --- Active Directory Module ---
    ad_parser = subparsers.add_parser("ad", help="AD enumeration & BloodHound extraction")
    ad_parser.add_argument("-t", "--target", help="Domain Controller IP", required=True)
    ad_parser.add_argument("-d", "--domain", help="Target AD Domain", required=True)
    ad_parser.add_argument("-u", "--user", help="Username", default="")
    ad_parser.add_argument("-p", "--password", help="Password", default="")
    ad_parser.add_argument("-H", "--hash", help="NTLM Hash", default="")

    # --- Egress / DLP Testing ---
    egress_parser = subparsers.add_parser("egress", help="Test DLP via chunked HTTPS")
    egress_parser.add_argument("-u", "--url", help="C2 / Webhook URL", default="")

    return parser.parse_args()

def _manage_master_live_hosts(args: argparse.Namespace) -> None:
    """
    Manages master_live_hosts.txt based on user-provided arguments.
    """

    master_file = registry.output_dir / "master_live_hosts.txt"

    if args.list:
        log.info("[*] Listing live IPs from master_live_hosts.txt:")
        try:
            with open(master_file, encoding='utf-8') as f:
                for line in f:
                    print(line.strip())
        except OSError as e:
            log.warning(f"[!] Failed to read master_live_hosts.txt: {e}")

    elif args.clear or args.reset:
        if not confirm_action("Clear/Reset", "master_live_hosts.txt"):
            return

        try:
            with open(master_file, 'w', encoding='utf-8') as f:
                pass  # Truncate the file
            log.info("[*] master_live_hosts.txt cleared/reset.")
        except OSError as e:
            log.warning(f"[!] Failed to clear/master_live_hosts.txt: {e}")

def _fix_output_permissions() -> None:
    """
    Ensures created loot/logs are accessible by the Pi user.
    """

    output_dir = registry.output_dir
    if output_dir.exists():
        log.debug("[*] Adjusting permissions on output directory...")
        try:
            sudo_user = os.environ.get("SUDO_USER") or "pi"
            subprocess.run(["chown", "-R", f"{sudo_user}:{sudo_user}", str(output_dir)], check=True, capture_output=True, timeout=30)
            subprocess.run(["chmod", "-R", "755", str(output_dir)], check=True, capture_output=True, timeout=10)
        except subprocess.TimeoutExpired:
            log.warning(f"[!] chown timed out on {output_dir}; continuing anyway")
        except subprocess.CalledProcessError as e:
            log.debug(f"Could not adjust permissions: {e}")

def _resolve_target_name(args: argparse.Namespace) -> str:
    """
    Normalizes target name for file outputs to prevent path injection and filesystem errors.
    """

    raw_val = (
        getattr(args, 'target', None)
        or getattr(args, 'interface', None)
        or getattr(args, 'url', None)
    )
    if not raw_val:
        return "general"

    if raw_val == "auto":
        return "auto_recon"

    clean_name = str(raw_val).replace('/', '_').replace('\\', '_')
    clean_name = clean_name.replace(':', '_').replace('.', '_')

    tp = Path(clean_name)
    return tp.stem if tp.is_file() else clean_name

def _resolve_auto_targets() -> list[str]:
    """
    Resolves the 'auto' keyword to a list of live IPs from master_live_hosts.txt.
    """

    master_file = registry.output_dir / "master_live_hosts.txt"
    if not master_file.exists():
        log.warning("[!] No auto targets found or master_live_hosts.txt is missing.")
        return []

    try:
        with open(master_file, encoding='utf-8') as f:
            return [line.strip() for line in f if line.strip()]
    except OSError as e:
        log.warning(f"[!] Failed to read master_live_hosts.txt: {e}")
        return []

def _live_ip_generator(findings: list[dict[str, Any]]) -> Generator[str, None, None]:
    """
    Generator for live IPs from findings. Prevents loading all findings into memory.
    """

    for res in findings:
        if isinstance(res, dict) and "affected_object" in res:
            ip = res.get("affected_object")
            if isinstance(ip, str) and ip:
                yield ip

def _get_credential(cli_value: str = "", registry_key: str = "") -> str:
    """
    Retrieves credential strictly from CLI arg or registry configuration.
    """

    return cli_value or registry_key or ""

def confirm_action(title: str, filename: str) -> bool:
    console.print(f"[yellow][?] Confirm {title} on {filename}? (y/n)")
    return console.input().lower() == 'y'

def main() -> None:
    """
    Main orchestrator loop. Initializes system state, routes to modules, and ensures
    graceful cleanup on all code paths (success, error, or interrupt).
    """

    if os.geteuid() != 0:
        console.print("[bold red][!] ERROR: Red Audit must be run as root (sudo).[/bold red]")
        sys.exit(1)

    registry.ensure_directories()
    args = parse_args()
    safe_target = _resolve_target_name(args)
    current_module = getattr(args, 'module', 'audit')

    output_dir = registry.output_dir
    target_ports = list(registry.common_ports.keys())
    db_path = registry.db_path

    # --- Setup Logging ---
    setup_logger(
        output_dir=output_dir,
        debug=args.debug,
        module_name=current_module,
        max_bytes=int(registry.log_config.get("max_bytes", 10485760)),
        backup_count=int(registry.log_config.get("backup_count", 5))
    )
    log.info("[*] Red Audit Orchestrator Active.")

    # --- Instantiate Spokes ---
    report_engine = ReportEngine(
        target_name=safe_target,
        module_name=current_module,
        db_path=db_path,
        output_dir=output_dir
    )

    data_miner = DataMiner(
        output_dir=output_dir,
        loot_dir=registry.loot_dir
    )

    vulnrich_db = create_vulnrich_db()

    ai_engine = IntelligenceEngine(
        ai_host=str(registry.ai_config.get("ai_host", "")),
        module_configs=registry.module_configs,
        ai_config=registry.ai_config
    )

    # --- Extract Configs ---
    batch_size = int(registry.stealth_config.get("batch_size", 10))
    batch_delay = int(registry.stealth_config.get("batch_delay", 5))
    throttle_delay = float(registry.stealth_config.get("throttle_delay", 0.05))

    # --- Handle Credentials ---
    run_domain = getattr(args, 'domain', "") or registry.smb_config.get("domain", "")
    run_user = getattr(args, 'user', "") or registry.smb_config.get("username", "")

    run_pass = _get_credential(
        cli_value=getattr(args, 'password', ""),
        registry_key=registry.smb_config.get("password", "")
    )

    run_hash = getattr(args, 'hash', "") or registry.smb_config.get("hash", "")

    try:
        # --------------------------------------------------------------------
        # MODULE EXECUTION ROUTING
        # --------------------------------------------------------------------

        if args.manage_hosts_file:
            _manage_master_live_hosts(args)

        elif args.module == "recover":
            log.info("[*] Initiating database recovery sequence...")
            recovered_findings = report_engine.load_previous_session()
            log.info(f"[*] Recovered {len(recovered_findings)} records.")

        elif args.module == "passive":
            log.info(f"[*] Dispatching tasks for module: {current_module}...")
            log.debug(f"[*] Initiating Ghost Mode on {args.interface} for {args.timeout}s...")
            master_file = output_dir / "master_live_hosts.txt"
            try:
                master_file.write_text("", encoding="utf-8")
                log.info("[*] master_live_hosts.txt reset for fresh passive capture.")
            except OSError as e:
                log.warning("[!] Could not reset master_live_hosts.txt: %s", e)
            scanner = passive.GhostMode(config=registry.network_config, interface=args.interface)
            results = scanner.execute(duration=args.timeout)

            if results:
                report_engine.ingest_findings(results, "passive")
                tactical_hosts = []
                for f in results:
                    ip = f.get("affected_object")
                    if isinstance(ip, str) and ip not in (".1", ".254"):
                        pass

                def _is_tactical_ip(val: str) -> bool:
                    try:
                        ip = ipaddress.ip_address(val)
                        return ip.version == 4 and not val.endswith(".1") and not val.endswith(".254")
                    except ValueError:
                        return False
                all_ips = [f["affected_object"] for f in results if isinstance(f.get("affected_object"), str)]
                tactical_hosts = [ip for ip in all_ips if _is_tactical_ip(ip)]

                if tactical_hosts:
                    master_file = output_dir / "master_live_hosts.txt"
                    try:
                        existing_hosts = set()
                        if master_file.exists():
                            with open(master_file, encoding="utf-8") as f:
                                existing_hosts = {line.strip() for line in f if line.strip()}

                        new_hosts = [h for h in tactical_hosts if str(h).strip() and h not in existing_hosts]

                        if new_hosts:
                            with open(master_file, "a", encoding="utf-8") as f:
                                for host in sorted(set(new_hosts), key=lambda x: ipaddress.ip_address(x)):
                                    f.write(str(host).strip() + "\n")
                        else:
                            log.debug("No new tactical hosts to add; all targets already registered.")

                    except OSError as e:
                        log.warning(f"[!] Failed to write master_live_hosts.txt: {e}")

                if args.scan_ports and tactical_hosts:
                    log.info("[*] PIPELINE TRIGGERED: Launching active SYN scan...")
                    log.info(f"[*] Filtered gateways. {len(tactical_hosts)} tactical targets remain.")
                    net_scanner = network.NetworkScanner(registry.network_config)
                    for chunk in stealth_chunker(tactical_hosts, chunk_size=batch_size, batch_delay=batch_delay):
                        payload = {
                            "targets": chunk,
                            "ports": target_ports,
                            "packet_delay": throttle_delay,
                            "chunk_size": batch_size,
                            "batch_delay": batch_delay
                        }
                        raw_results = net_scanner.execute(payload)
                        report_engine.ingest_findings(raw_results, "network")

                if args.auto_nmap and raw_results:
                    log.info("[*] PIPELINE TRIGGERED: Passing live hosts to Nmap...")
                    for chunk in stealth_chunker(_live_ip_generator(raw_results), chunk_size=batch_size, batch_delay=batch_delay):
                        try:
                            nmap_results = nmap_vuln.execute({
                                "targets": list(chunk),
                                "ports": target_ports,
                                "timing": str(registry.stealth_config.get("timing_template")),
                                "top_ports_fallback": int(registry.stealth_config.get("vuln_top_ports", 10))
                            })
                            report_engine.ingest_findings(nmap_results, "nmap_vuln")
                        except Exception as e:
                            log.warning(f"[!] Nmap chunk failed in passive pipeline: {e}")

        elif args.module == "network":
            log.info(f"[*] Dispatching tasks for module: {current_module}...")
            log.info("[*] Initiating network scan...")
            targets = list(
                _resolve_auto_targets() if args.target == "auto"
                else parse_targets(args.target, output_dir)
            )
            total_targets = len(targets)
            if not targets:
                log.error("[-] No targets found to scan.")
            else:
                log.debug(f"[*] Starting Stealth SYN Scan against {total_targets} total targets...")
                net_scanner = network.NetworkScanner(registry.network_config)
                completed = 0
                all_raw_results: list[dict[str, Any]] = []
                for chunk in stealth_chunker(targets, chunk_size=batch_size, batch_delay=batch_delay):
                    completed += len(chunk)
                    log.info(f"[*] Scanning batch: {completed}/{total_targets} hosts processed...")
                    payload = {
                        "targets": chunk,
                        "ports": target_ports,
                        "packet_delay": throttle_delay,
                        "chunk_size": batch_size,
                        "batch_delay": batch_delay
                    }
                    raw_results = net_scanner.execute(payload)
                    report_engine.ingest_findings(raw_results, "network")
                    all_raw_results.extend(raw_results)

                live_ips = {
                    f["affected_object"]
                    for f in all_raw_results
                    if isinstance(f.get("affected_object"), str)
                }
                if live_ips:
                    master_file = output_dir / "master_live_hosts.txt"
                    try:
                        existing: set[str] = set()
                        if master_file.exists():
                            with open(master_file, encoding="utf-8") as mf:
                                existing = {line.strip() for line in mf if line.strip()}
                        new_hosts = sorted(live_ips - existing, key=lambda x: ipaddress.ip_address(x))
                        if new_hosts:
                            with open(master_file, "a", encoding="utf-8") as mf:
                                for host in new_hosts:
                                    mf.write(host + "\n")
                            log.info(f"[+] {len(new_hosts)} live host(s) appended to master_live_hosts.txt.")
                        else:
                            log.debug("[*] All responding hosts already in master_live_hosts.txt.")
                    except OSError as e:
                        log.warning(f"[!] Failed to write master_live_hosts.txt: {e}")

                raw_results = all_raw_results
                if getattr(args, 'auto_nmap', False) and raw_results:
                    log.info("[*] PIPELINE TRIGGERED: Passing discovered hosts to Nmap...")
                    for chunk in stealth_chunker(_live_ip_generator(raw_results), chunk_size=batch_size, batch_delay=batch_delay):
                        try:
                            nmap_results = nmap_vuln.execute({
                                "targets": list(chunk),
                                "ports": target_ports,
                                "timing": str(registry.stealth_config.get("timing_template")),
                                "top_ports_fallback": int(registry.stealth_config.get("vuln_top_ports", 10))
                            })
                            report_engine.ingest_findings(nmap_results, "nmap_vuln")
                        except Exception as e:
                            log.warning(f"[!] Nmap chunk failed in network pipeline: {e}")

        elif args.module == "nmap":
            log.info(f"[*] Dispatching tasks for module: {current_module}...")
            log.info(f"[*] Initiating Nmap Scanner against {args.target}...")
            targets = list(
                _resolve_auto_targets() if args.target == "auto"
                else parse_targets(args.target, output_dir)
            )
            if not targets:
                log.error("[!] No targets available.")
            else:
                parsed_ports = [int(p.strip()) for p in args.ports.split(",") if p.strip()] if args.ports else None
                if not parsed_ports and "/" not in args.target:
                    discovered_ports = report_engine.get_open_ports_from_db()
                    if discovered_ports:
                        log.info(f"[*] Targeting {len(discovered_ports)} port(s) from prior network scan: {','.join(map(str, discovered_ports))}")
                        parsed_ports = discovered_ports
                for chunk in stealth_chunker(targets, chunk_size=batch_size, batch_delay=batch_delay):
                    try:
                        nmap_results = nmap_vuln.execute({
                            "targets": list(chunk),
                            "ports": parsed_ports,
                            "timing": str(registry.stealth_config.get("timing_template")),
                            "top_ports_fallback": int(registry.stealth_config.get("vuln_top_ports", 10))
                        })
                        report_engine.ingest_findings(nmap_results, "nmap_vuln")
                    except Exception as e:
                        log.warning(f"[!] Nmap chunk failed: {e}")

        elif args.module == "smb":
            log.info(f"[*] Dispatching tasks for module: {current_module}...")
            log.info(f"[*] Initiating SMB Scanner against {args.target}...")
            targets = list(
                _resolve_auto_targets() if args.target == "auto"
                else parse_targets(args.target, output_dir)
            )
            for chunk in stealth_chunker(targets, chunk_size=batch_size, batch_delay=batch_delay):
                for ip in chunk:
                    try:
                        smb_config = {
                            **registry.smb_config,
                            "username": run_user,
                            "password": run_pass,
                            "domain": run_domain,
                            "hash": run_hash,
                        }
                        scanner = smb.create_smb_scanner(
                            target=ip,
                            username=run_user,
                            password=run_pass,
                            domain=run_domain,
                            ntlm_hash=run_hash,
                            config=smb_config
                        )
                        raw_results = scanner.run(config=smb_config, dynamic_data=ip)
                        if raw_results:
                            report_engine.ingest_findings(raw_results, "smb")
                    except Exception as e:
                        log.warning(f"[!] SMB scan failed for {ip}: {e}")

        elif args.module == "vlan":
            log.info(f"[*] Dispatching tasks for module: {current_module}...")
            log.info("[*] Initiating vlan scan...")
            vlan_list = [
                int(v.strip()) for v in args.vlans.split(",")
            ] if getattr(args, 'vlans', None) else []
            try:
                raw_results = vlan_hop.run_vlan_scan(
                    interface=args.interface,
                    target_ip=args.target,
                    target_vlans=vlan_list
                )
                report_engine.ingest_findings(raw_results, "vlan_hop")
            except Exception as e:
                log.error(f"[!] VLAN scan failed: {e}")

        elif args.module == "web":
            log.info(f"[*] Dispatching tasks for module: {current_module}...")
            log.info(f"[*] Initiating Nuclei scan on {args.target}...")
            targets = list(
                _resolve_auto_targets() if args.target == "auto"
                else parse_targets(args.target, output_dir)
            )
            if targets:
                try:
                    raw_results = nuclei_scan.execute(
                        targets=targets,
                        user_list=args.user_list,
                        pass_list=args.pass_list,
                        rate_limit=int(registry.stealth_config.get("rate_limit", 10)),
                        bulk_size=int(registry.stealth_config.get("bulk_size", 5)),
                        template_concurrency=int(registry.stealth_config.get("concurrency", 2)),
                        severities=str(registry.stealth_config.get("severity", "critical"))
                    )
                    report_engine.ingest_findings(raw_results, "nuclei_scan")
                except Exception as e:
                    log.error(f"[!] Nuclei scan failed: {e}")

        elif args.module == "ad":
            log.info(f"[*] Dispatching tasks for module: {current_module}...")
            log.info("[*] Initiating AD scan...")
            try:
                raw_results = ad.run_ad_scan(
                    target_dc=args.target,
                    domain=run_domain,
                    username=run_user,
                    password=run_pass,
                    ntlm_hash=run_hash,
                    page_size=int(registry.smb_config.get("page_size", 1000)),
                    use_ssl=bool(registry.smb_config.get("use_ldaps", False))
                )
                report_engine.ingest_findings(raw_results, "ad")
            except Exception as e:
                log.error(f"[!] AD scan failed: {e}")

        elif args.module == "egress":
            log.info(f"[*] Dispatching tasks for module: {current_module}...")
            log.info("[*] Initiating egress...")
            run_url = args.url if args.url else str(
                registry.egress_config.get("target_url", "")
            )
            try:
                raw_results = egress.run_https_exfil(
                    target_url=run_url,
                    output_dir=output_dir,
                    chunk_size_kb=int(registry.egress_config.get("chunk_size_kb", 1024)),
                    jitter_percent=float(registry.egress_config.get("jitter_percent", 0.1)),
                    min_delay=float(registry.egress_config.get("min_delay", 1.0)),
                    max_delay=float(registry.egress_config.get("max_delay", 5.0))
                )
                report_engine.ingest_findings(raw_results, "egress")
            except Exception as e:
                log.error(f"[!] Egress test failed: {e}")

    except KeyboardInterrupt:
        log.warning("[!] Operator aborted sequence. Safely halting operations...")
    except Exception as e:
        log.error(f"Critical execution error in module {current_module}: {e}")
        log.debug(traceback.format_exc())

    finally:
        # ========================================================================
        # FINALIZATION & REPORTING (The Safety Net)
        # ========================================================================

        try:
            log.info("[*] Passive Pipeline complete; consolidating findings...")

            report_engine.enrich_with_vulnrich(vulnrich_db)
            findings = report_engine.get_findings()
            if findings:
                try:
                    data_miner.aggregate_network_scans(findings)

                    log.info(f"[*] Compiling {len(findings)} findings and executing AI inference...")

                    ai_payload = {
                        "findings": findings,           # list[Finding] objects are compatible with ai.py logic
                        "module_name": current_module,  # Determines prompt prefix in registry.py
                        "target_name": safe_target,     # Used for single_host vs network detection
                        "loot_context": "",             # Can be expanded to include data_miner results
                        "is_strategic": True            # Ensures high-value findings are included in summary
                    }

                    ai_result = ai_engine.execute(ai_payload)

                    if ai_result["status"] == "completed":
                        summary = ai_result["summary"]
                        log.info("[+] Intelligence Engine successfully generated executive summary.")
                    else:
                        summary = f"⚠️ *AI Analysis unavailable*: {ai_result['summary']}"
                        log.warning("[!] Falling back to manual report generation due to AI error.")

                    report_engine.generate_intelligence_report(
                        findings=findings,
                        ai_summary=summary,
                        save_json=args.json or registry.reporting_config.get("save_json_report", False)
                    )
                    log.info("[SUCCESS] Final intelligence reports exported.")

                except Exception as e:
                    log.error(f"[-] Critical failure during final report generation: {type(e).__name__} - {str(e)}")
            else:
                log.warning("[!] No findings were ingested; skipping AI inference and report generation.")
        finally:
            _fix_output_permissions()
            log.info("[+] Audit phase complete. Flushing logs.")
            flush_logs()

if __name__ == "__main__":
    main()
