"""
src/red_audit/utils/loot_parser.py - High-Speed Secret Extraction Utility
Optimized for: Raspberry Pi 5
"""

__version__ = "1.0.0"

import re
from pathlib import Path
from re import Pattern

import pandas as pd

from red_audit.utils.logger import log

# Define fallback patterns cleanly at the module level
DEFAULT_PATTERNS = {
    "password": r"(?:password|passwd|pwd)\s*[=:]\s*['\"]?([^\s'\"]+)['\"]?",
    "api_key": r"(?:api[_-]?key|apikey)\s*[=:]\s*['\"]?([^\s'\"]+)['\"]?",
    "secret": r"(?:secret|secret[_-]?key)\s*[=:]\s*['\"]?([^\s'\"]+)['\"]?",
    "token": r"(?:token|auth[_-]?token)\s*[=:]\s*['\"]?([^\s'\"]+)['\"]?",
    "private_key": r"(?:private[_-]?key|id_rsa)\s*[=:]\s*['\"]?([^\s'\"]+)['\"]?",
}

class LootMiner:
    """
    Worker Class: Loot Miner (Spoke)
    Accepts all state configurations directly from the Orchestrator.
    """

    def __init__(
        self,
        loot_dir: Path,
        output_dir: Path,
        patterns: dict[str, str] | None = None
    ) -> None:
        """
        Accepting paths and patterns as arguments strictly enforces Hub-and-Spoke
        routing, ensuring this module remains completely decoupled from the registry.
        """

        self.loot_dir = loot_dir
        self.base_output = output_dir
        self.found_secrets: list[dict] = []

        raw_patterns = patterns if patterns else DEFAULT_PATTERNS
        self.compiled_patterns: dict[str, Pattern] = {
            label: re.compile(pat, re.IGNORECASE)
            for label, pat in raw_patterns.items()
        }

    def mine(self) -> pd.DataFrame:
        """
        Scans the loot directory for sensitive patterns using buffer-based reading.
        Optimized for streaming to avoid memory exhaustion on large directories.
        """

        log.info(f"[*] Starting deep mine on {self.loot_dir}...")
        self.found_secrets = []

        if not self.loot_dir.exists():
            log.warning(f"[-] Loot directory does not exist: {self.loot_dir}")
            return pd.DataFrame()

        # Walk through all files in the loot directory (recursive)
        for file_path in self.loot_dir.rglob("*"):
            if not file_path.is_file():
                continue

            try:
                with open(file_path, encoding='utf-8', errors='ignore') as f:
                    for line_num, line_content in enumerate(f, start=1):
                        for label, pattern in self.compiled_patterns.items():
                            for match in pattern.finditer(line_content):
                                self.found_secrets.append({
                                    "type": label,
                                    "match": match.group(),
                                    "file": str(file_path),
                                    "line": line_num
                                })

            except Exception as e:
                log.debug(f"[-] Could not read {file_path}: {e}")

        if self.found_secrets:
            return pd.DataFrame(self.found_secrets)
        else:
            return pd.DataFrame(columns=["type", "match", "file", "line"])

    def generate_ai_context(self, df: pd.DataFrame) -> str:
        """
        Converts discovered secrets into a structured string for the AI Model.
        """

        context_blocks = []
        for _, row in df.iterrows():
            block = (
                f"CRITICAL LOOT FOUND: Type={row['type']} | "
                f"Content='{row['match']}' | Source={row['file']}:{row['line']}"
            )
            context_blocks.append(block)

        return "\n".join(context_blocks)
