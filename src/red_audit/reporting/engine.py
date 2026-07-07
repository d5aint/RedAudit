"""
src/red_audit/reporting/engine.py - Centralized Reporting & Data Ingestion
Optimized for: Raspberry Pi 5 | 16GB RAM
"""

__version__ = "1.0.0"

import contextlib
import hashlib
import json
import os
import re
import sqlite3
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from red_audit.reporting import html_report
from red_audit.reporting.finding import Finding
from red_audit.utils.logger import log
from red_audit.utils.notifications import send_c2_alert
from red_audit.utils.vulnrich import VulnrichDB, escalate_severity

NON_PRINTABLE_RE = re.compile(r'[^\x20-\x7E\n\t]')

class ReportEngine:
    """
    Core engine for deduplicating, storing, and exporting engagement findings.
    Optimized for SQLite writes to ensure data persistence on hardware implants.
    """

    def __init__(self, target_name: str, module_name: str, db_path: Path, output_dir: Path) -> None:
        """
        Initialize ReportEngine with registry-derived parameters.
        """

        self.output_dir = Path(output_dir)
        self.db_path = db_path
        self.target_name = target_name
        self.module_name = module_name
        self.findings: list[Finding] = []
        self.session_hashes: set[str] = set()
        self.in_memory_hashes: set[str] = set()
        self._save_thread_active: bool = False
        self._init_db()

    def _init_db(self):
        """
        Initializes the SQLite database.
        SQLite ensures that every finding is committed to the disk immediately,
        preventing data loss if the Pi 5 is pulled from the wall.
        """

        try:
            with sqlite3.connect(self.db_path) as conn:
                cursor = conn.cursor()
                cursor.execute('''
                    CREATE TABLE IF NOT EXISTS findings (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        hash TEXT UNIQUE,
                        timestamp TEXT,
                        title TEXT,
                        description TEXT,
                        severity TEXT,
                        module TEXT,
                        category TEXT,
                        affected_object TEXT,
                        evidence TEXT,
                        remediation TEXT,
                        mitre_attack_id TEXT,
                        raw_data TEXT
                    )
                ''')
        except sqlite3.Error as e:
            log.error(f"[!] Critical Database Error during initialization: {e}")

    def _sanitize(self, value: Any) -> Any:
        """
        Removes non-printable characters and binary artifacts from strings.
        Prevents JSON serialization errors or terminal corruption when handling raw exploit data.
        """

        if not isinstance(value, str):
            return value

        return NON_PRINTABLE_RE.sub('', value)

    def _strip_markdown_fences(self, text: str) -> str:
        """
        Removes markdown code fences (```) from the beginning and end of text.
        Cleans up AI-generated summaries that wrap output in code blocks.
        """

        if not isinstance(text, str):
            return text

        text = text.strip()
        if text.startswith("```"):
            text = text[3:].lstrip("\n").lstrip("markdown").lstrip("\n")
        if text.endswith("```"):
            text = text[:-3].rstrip()

        return text

    def _to_db_str(self, value: Any) -> str | None:
        """
        Coerce any scanner output type to a SQLite-safe string.
        """

        if value is None:
            return None

        if isinstance(value, str):
            return value

        if isinstance(value, (list, tuple, dict)):
            return json.dumps(value)

        return str(value)

    def _set_category(self, module_name: str) -> str:
        """
        Sets the category based on the module that generated the finding.
        """

        categories = {
            "passive": "Reconnaissance",
            "network": "Discovery",
            "nmap_vuln": "Vulnerability",
            "smb": "Credential Access",
            "vlan_hop": "Initial Access",
            "nuclei_scan": "Web Vulnerability",
            "ad": "Privilege Escalation",
            "egress": "Exfiltration"
        }
        return categories.get(module_name, "Uncategorized")

    def _create_finding_object(self, data: dict[str, Any]) -> Finding:
        """
        Factory method to create and sanitize a Finding object from a dictionary.
        Centralizes sanitization logic to ensure all findings meet the same schema requirements.
        """

        module_name = self._sanitize(data.get("module", "unknown"))

        return Finding(
            title=self._sanitize(data.get("title", "Unknown")),
            description=self._sanitize(data.get("description", "No description provided.")),
            severity=self._sanitize(data.get("severity", "Info")),
            module=module_name,
            affected_object=self._sanitize(data.get("affected_object", "Unknown Target")),
            category=self._set_category(module_name),
            evidence=self._sanitize(data.get("evidence", "")),
            remediation=self._sanitize(data.get("remediation", "")),
            mitre_attack_id=str(data.get("mitre_attack_id", "")) if data.get("mitre_attack_id") else None,
            mitre_attack_name=self._sanitize(data.get("mitre_attack_name", "")),
            raw_data=data.get("raw_data") if isinstance(data.get("raw_data"), dict) else None
        )

    def _get_report_filename(self, module: str, target: str) -> Path:
        """
        Generates a standardized filename for machine-readable JSON logs.
        Standardized naming allows for easier automated ingestion by downstream SIEM/SOAR tools.
        """

        timestamp = datetime.now(UTC).strftime("%Y%m%d_%H%M%S")
        safe_target = re.sub(r'[^a-zA-Z0-9_.-]', '_', str(target))

        return self.output_dir / f"report_{module}_{safe_target}_{timestamp}.json"

    def _generate_finding_hash(self, finding: Finding) -> str:
        """
        Creates a unique SHA-256 hash based on core attributes.
        Prevents 'log bloat'. If multiple scan cycles hit the same
        vulnerability on the same host, we only want to report it once.
        """

        unique_string = f"{finding.title}_{finding.affected_object}_{finding.module}"
        return hashlib.sha256(unique_string.encode("utf-8")).hexdigest()

    def _add_finding(self, finding: Finding):
        """
        Processes a new Finding, checks for duplicates, and writes to SQLite.
        """

        if not finding:
            return

        if finding.severity == "Critical" or finding.severity == "High":
            log.warning(f"🚨 HIGH SEVERITY FINDING: {finding.title} on {finding.affected_object}")
            send_c2_alert(finding)

        finding_hash = self._generate_finding_hash(finding)
        db_timestamp = datetime.now().isoformat()

        try:
            with sqlite3.connect(self.db_path) as conn:
                cursor = conn.cursor()
                cursor.execute("""
                    INSERT OR IGNORE INTO findings (
                        hash, timestamp, title, description, severity,
                        module, category, affected_object, evidence,
                        remediation, mitre_attack_id, raw_data
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """, (
                    finding_hash, db_timestamp, finding.title, finding.description,
                    finding.severity, finding.module, finding.category,
                    finding.affected_object, self._to_db_str(finding.evidence),
                    self._to_db_str(finding.remediation), finding.mitre_attack_id,
                    json.dumps(finding.raw_data) if finding.raw_data else None
                ))
        except sqlite3.IntegrityError:
            pass
        except sqlite3.Error as e:
            log.error(f"[!] Failed to write finding '{finding.title}' to database: {e}")

    def _save_json_report(self, report_data: dict[str, Any] | list[dict[str, Any]], target: str) -> Path:
        """
        Saves the final intelligence report to a JSON file.
        Provides an immutable snapshot of findings for specific targets at point-in-time.
        """

        report_file = self._get_report_filename(self.module_name, target)

        temp_file = report_file.with_suffix('.tmp')
        try:
            with open(temp_file, 'w', encoding='utf-8') as f:
                json.dump(report_data, f, indent=2)
            os.replace(temp_file, report_file)
        except Exception as e:
            log.error(f"[-] Failed to save final report: {e}")

        return report_file

    def ingest_findings(self, raw_results: list[dict[str, Any]], module_label: str = 'UNKNOWN'):
        """
        Universal mapper to translate scanner dictionaries into Finding objects.
        Unified ingestion point for all standardized scanner outputs.
        """

        log.info(f"[*] Ingesting {len(raw_results)} findings from: {module_label}")

        if not isinstance(raw_results, list):
            log.error(f"[-] Expected list[dict] for {module_label}, got {type(raw_results)}")
            return []

        ingested = []
        for finding_data in raw_results:
            try:
                if isinstance(finding_data, Finding):
                    finding = finding_data
                elif isinstance(finding_data, dict):
                    finding = self._create_finding_object(finding_data)
                else:
                    log.warning(f"[-] Skipping unexpected finding type {type(finding_data)} from {module_label}")
                    continue

            except Exception as e:
                log.error(f"[-] Failed to parse raw finding from {module_label}: {e}")
                continue

            finding_hash = self._generate_finding_hash(finding)
            if finding_hash not in self.session_hashes:
                self.session_hashes.add(finding_hash)
                self.findings.append(finding)
                ingested.append(finding)
                self._add_finding(finding)

        return ingested

    def load_previous_session(self) -> list[Finding]:
        """
        Extracts all findings from the SQLite database back into RAM.
        Reconstructs the session safely without re-triggering C2 webhook
        alerts or duplicate writes. Prepares the data for AI HTML reporting.
        """

        log.info(f"[*] Accessing storage to recover database: {self.db_path.name}")

        if not self.db_path.exists():
            log.warning("[-] Database file not found. No session to recover.")
            return []

        try:
            with sqlite3.connect(self.db_path) as conn:
                conn.row_factory = sqlite3.Row
                cursor = conn.cursor()
                cursor.execute("SELECT * FROM findings")
                rows = cursor.fetchall()

                for row in rows:
                    finding_hash = row['hash']

                    if finding_hash not in self.session_hashes:
                        raw_data_parsed = None
                        if row['raw_data']:
                            with contextlib.suppress(json.JSONDecodeError):
                                raw_data_parsed = json.loads(row['raw_data'])

                        recovered_finding = Finding(
                            title=row['title'],
                            description=row['description'],
                            severity=row['severity'],
                            module=row['module'],
                            category=row['category'],
                            affected_object=row['affected_object'],
                            evidence=row['evidence'],
                            remediation=row['remediation'],
                            mitre_attack_id=row['mitre_attack_id'],
                            mitre_attack_name="", # Names aren't stored in schema, default to empty
                            raw_data=raw_data_parsed
                        )

                        self.session_hashes.add(finding_hash)
                        self.findings.append(recovered_finding)

                log.info(f"[+] Successfully recovered {len(self.findings)} unique findings from storage.")

        except sqlite3.Error as e:
            log.error(f"[!] Critical error reading from database: {e}")
        except Exception as e:
            log.error(f"[-] Critical failure loading session from {self.db_path}: {e}")
            return []

        return self.findings

    def enrich_with_vulnrich(self, db: VulnrichDB) -> int:
        """
        Scans each finding for CVE IDs and enriches with CISA vulnrichment data.
        Escalates severity on KEV hits or active exploitation — never downgrades.
        Returns the number of findings that were enriched.
        """
        if not db.available:
            return 0

        enriched_count = 0
        for finding in self.findings:
            search_text = " ".join(filter(None, [
                finding.title, finding.description, finding.evidence
            ]))
            cve_ids = db.extract_cve_ids(search_text)
            if not cve_ids:
                continue

            badges: list[str] = []
            new_severity = finding.severity

            for cve_id in cve_ids:
                info = db.lookup(cve_id)
                if not info:
                    continue

                enriched_count += 1

                # Severity escalation rules (never downgrade)
                if info["kev"]:
                    new_severity = "Critical"
                    badges.append(f"{cve_id}: ⚠ KEV (Known Exploited)")
                elif info["exploitation"] == "active":
                    new_severity = escalate_severity(new_severity, "Critical")
                    badges.append(f"{cve_id}: Active Exploitation")
                elif info["exploitation"] == "poc":
                    new_severity = escalate_severity(new_severity, "High")
                    badges.append(f"{cve_id}: PoC Available")
                else:
                    badges.append(f"{cve_id}")

                if info["cvss_score"] is not None:
                    badges[-1] += f" | CVSS {info['cvss_score']}"
                    if info["cvss_severity"]:
                        badges[-1] += f" ({info['cvss_severity']})"
                    # Also escalate from CVSS if no exploitation tag
                    if not info["kev"] and info["exploitation"] not in ("active", "poc"):
                        score = float(info["cvss_score"])
                        if score >= 9.0:
                            new_severity = escalate_severity(new_severity, "Critical")
                        elif score >= 7.0:
                            new_severity = escalate_severity(new_severity, "High")

                if info["cwe"]:
                    badges[-1] += f" | {', '.join(info['cwe'])}"

            if badges:
                enrichment_block = "\n--- Vulnrichment ---\n" + "\n".join(badges)
                finding.evidence = (finding.evidence or "") + enrichment_block
                if new_severity != finding.severity:
                    log.warning(
                        f"🚨 Severity escalated: {finding.title} on {finding.affected_object} "
                        f"{finding.severity} → {new_severity} ({badges[0]})"
                    )
                    finding.severity = new_severity

        log.info(f"[+] Vulnrichment: enriched {enriched_count} finding(s) across {len(self.findings)} total.")
        return enriched_count

    def generate_intelligence_report(self, findings: list[Finding], ai_summary: str = "", severity_colors: dict[str, str] | None = None, save_json: bool = True) -> None:
        """
        Compiles the findings and the AI summary into a dual-format report.
        1. Exports a flat JSON file for external integrations/data persistence.
        2. Compiles the standalone HTML dashboard using html_report logic.
        """

        log.info(f"[*] FINALIZING REPORT FOR TARGET: {self.target_name}")

        if not findings and not ai_summary:
            log.warning("No findings or AI context detected. Report will be empty.")
            return

        self.output_dir.mkdir(parents=True, exist_ok=True)

        # 1. JSON Export (Raw Data Persistence)
        # Using a list comprehension to convert Dataclasses to dicts for JSON serialization
        finding_dicts = [f.to_dict() if hasattr(f, 'to_dict') else f for f in findings]
        if save_json:
            json_report = self._save_json_report(finding_dicts, self.target_name)
            log.debug(f"[SUCCESS] Raw JSON exported to '{json_report}'")
        else:
            log.debug("[*] JSON report export skipped (disabled via flag or registry).")

        date_str = datetime.now(UTC).strftime("%Y%m%d_%H%M%S")
        base_filename = f"report_{self.module_name}_{self.target_name}"

        # 2. HTML Generation (Visual for human operators)
        html_filename = f"{base_filename}_{date_str}.html"
        html_path = self.output_dir / html_filename

        try:
            html_report.generate_html_report(
                findings=findings if findings else self.findings,
                output_path=str(html_path),
                ai_summary=self._sanitize(ai_summary)
            )
            log.debug(f"[SUCCESS] HTML Report generated at: {html_path}")
        except Exception as e:
            log.error(f"[-] Failed to write HTML report: {type(e).__name__} - {str(e)}")

    def get_findings(self) -> list[Finding]:
        """
        Returns only findings ingested during this run.
        Historical DB data is never loaded automatically — use load_previous_session()
        explicitly via the 'recover' module to avoid cross-run contamination.
        """

        return self.findings

    def get_open_ports_from_db(self) -> list[int]:
        """
        Returns the unique open TCP ports discovered by the network scanner in this engagement.
        Allows the nmap module to target only confirmed open ports rather than top-N guesses.
        """

        if not self.db_path.exists():
            return []

        ports: set[int] = set()
        try:
            with sqlite3.connect(self.db_path) as conn:
                cursor = conn.cursor()
                cursor.execute("SELECT raw_data FROM findings WHERE module = 'network'")
                for (raw_data,) in cursor.fetchall():
                    if not raw_data:
                        continue
                    with contextlib.suppress(json.JSONDecodeError, KeyError, TypeError, ValueError):
                        data = json.loads(raw_data)
                        if isinstance(data, dict) and data.get("port"):
                            ports.add(int(data["port"]))
        except sqlite3.Error as e:
            log.warning(f"[!] Could not query open ports from database: {e}")

        return sorted(ports)
