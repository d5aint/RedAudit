"""
src/red_audit/utils/vulnrich.py - CISA Vulnrichment Local CVE Lookup
Optimized for: Raspberry Pi 5 | 16GB RAM

Reads enriched CVE JSON files from a local clone of:
  https://github.com/cisagov/vulnrichment
cloned to /opt/vulnrichment by setup.sh.

File layout: {db_path}/{year}/{num//1000}xxx/CVE-{year}-{num}.json
"""

__version__ = "1.0.0"

import json
import re
from pathlib import Path
from typing import Any

from red_audit.utils.logger import log

CVE_RE = re.compile(r"CVE-(\d{4})-(\d+)", re.IGNORECASE)

_SEVERITY_ORDER = ["Info", "Low", "Medium", "High", "Critical"]


def escalate_severity(current: str, candidate: str) -> str:
    """Returns the higher of two severity strings — never downgrades."""
    try:
        return candidate if _SEVERITY_ORDER.index(candidate) > _SEVERITY_ORDER.index(current) else current
    except ValueError:
        return current


class VulnrichDB:
    """
    Thin wrapper around the local CISA vulnrichment clone.
    Each CVE is a separate JSON file — lookups are lazy and cached in RAM.
    """

    def __init__(self, db_path: str = "/opt/vulnrichment") -> None:
        self.db_path = Path(db_path)
        self._cache: dict[str, dict[str, Any] | None] = {}
        self._available = self.db_path.is_dir()
        if not self._available:
            log.warning(f"[!] Vulnrichment DB not found at {db_path}. Run setup.sh to clone it.")

    @property
    def available(self) -> bool:
        return self._available

    def _cve_path(self, year: str, num: str) -> Path:
        prefix = str(int(num) // 1000) + "xxx"
        cve_id = f"CVE-{year}-{num}"
        return self.db_path / year / prefix / f"{cve_id}.json"

    def lookup(self, cve_id: str) -> dict[str, Any] | None:
        """
        Returns enrichment data for a CVE ID, or None if not found.

        Return dict keys:
          kev           bool   — on CISA Known Exploited Vulnerabilities list
          cvss_score    float  — CVSS base score (or None)
          cvss_severity str    — Critical/High/Medium/Low (or None)
          exploitation  str    — "none" | "poc" | "active" (or None)
          automatable   str    — "yes" | "no" (or None)
          cwe           list   — e.g. ["CWE-78"]
        """
        key = cve_id.upper()
        if key in self._cache:
            return self._cache[key]

        m = CVE_RE.fullmatch(key)
        if not m:
            self._cache[key] = None
            return None

        year, num = m.group(1), m.group(2)
        file_path = self._cve_path(year, num)

        if not file_path.exists():
            self._cache[key] = None
            return None

        try:
            with open(file_path, encoding="utf-8") as f:
                data = json.load(f)
            result = self._parse(data)
            self._cache[key] = result
            return result
        except Exception as e:
            log.debug(f"[!] Vulnrichment parse error for {key}: {e}")
            self._cache[key] = None
            return None

    def _parse(self, data: dict[str, Any]) -> dict[str, Any]:
        result: dict[str, Any] = {
            "kev": False,
            "cvss_score": None,
            "cvss_severity": None,
            "exploitation": None,
            "automatable": None,
            "cwe": [],
        }

        for container in data.get("containers", {}).get("adp", []):
            # KEV flag — CISA tags confirmed exploited CVEs
            if "exploited" in container.get("tags", []):
                result["kev"] = True

            for metric in container.get("metrics", []):
                # SSVC v2 decision points
                ssvc = metric.get("other", {})
                if ssvc.get("type") == "ssvc":
                    for opt in ssvc.get("content", {}).get("options", []):
                        if not isinstance(opt, dict):
                            continue
                        e = opt.get("Exploitation")
                        a = opt.get("Automatable")
                        t = opt.get("Technical Impact")
                        if e:
                            result["exploitation"] = e.lower()
                        if a:
                            result["automatable"] = a.lower()
                        if t:
                            result["technical_impact"] = t.lower()

                # CVSS v3.1
                cvss = metric.get("cvssV3_1", {})
                if cvss and result["cvss_score"] is None:
                    result["cvss_score"] = cvss.get("baseScore")
                    result["cvss_severity"] = cvss.get("baseSeverity", "").capitalize()

                # CVSS v3.0 fallback
                cvss30 = metric.get("cvssV3_0", {})
                if cvss30 and result["cvss_score"] is None:
                    result["cvss_score"] = cvss30.get("baseScore")
                    result["cvss_severity"] = cvss30.get("baseSeverity", "").capitalize()

            # CWE identifiers
            for prob in container.get("problemTypes", []):
                for desc in prob.get("descriptions", []):
                    cwe_id = desc.get("cweId", "")
                    if cwe_id and cwe_id not in result["cwe"]:
                        result["cwe"].append(cwe_id)

        return result

    def extract_cve_ids(self, text: str) -> list[str]:
        """Extracts all CVE IDs from a string."""
        return [m.group(0).upper() for m in CVE_RE.finditer(text or "")]


def create_vulnrich_db(db_path: str = "/opt/vulnrichment") -> VulnrichDB:
    return VulnrichDB(db_path=db_path)
