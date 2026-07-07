"""
src/red_audit/utils/data_miner.py - In-Memory Subnet Aggregation & Loot Intelligence Engine
Optimized for: Raspberry Pi 5 | 16GB RAM
"""

__version__ = "1.0.0"

import dataclasses
from pathlib import Path

import pandas as pd
from rich.console import Console
from rich.table import Table

from red_audit.reporting.finding import Finding
from red_audit.utils.logger import log

console = Console()

class DataMiner:
    """
    Worker Class: Data Miner (Spoke)
    Uses Pandas vectorization for massive datasets. Configuration is injected by main.py.
    """

    def __init__(self, output_dir: Path, loot_dir: Path) -> None:
        """
        Removing the registry import and injecting paths ensures perfect
        isolation and compliance with the Hub-and-Spoke architecture.
        """

        self.output_dir = output_dir
        self.loot_dir = loot_dir

    def aggregate_network_scans(self, findings: list[Finding]) -> pd.DataFrame:
        """
        Accepts dynamic finding data from main.py, converts it to a DataFrame,
        saves a consolidated summary, and returns the structured DataFrame back.
        """

        empty_summary = pd.DataFrame(columns=['severity', 'module', 'count'])

        if not findings:
            log.info("No findings to aggregate.")
            return empty_summary

        data = []
        for f in findings:
            if hasattr(f, 'to_dict') and callable(f.to_dict):
                data.append(f.to_dict())
            elif dataclasses.is_dataclass(f) and not isinstance(f, type):
                data.append(dataclasses.asdict(f))
            else:
                data.append(getattr(f, '__dict__', f))

        df = pd.DataFrame(data)

        if 'severity' not in df.columns or 'module' not in df.columns:
            log.warning("Required columns missing for aggregation. Check Finding class.")
            return empty_summary

        summary = df.groupby(['severity', 'module']).size().reset_index(name='count')
        return summary

    def prepare_ai_report_context(self, findings: list[Finding], loot_context: str) -> str:
        """
        Constructs the final prompt for the LLM based on data routed by main.py.
        """

        critical_findings = [
            f for f in findings
            if getattr(f, 'severity', '') in ["Critical", "High"]
        ]

        if not critical_findings and not loot_context:
            return ""

        prompt_header = "### RED AUDIT INTELLIGENCE SUMMARY\n"
        prompt_header += "The following high-priority assets/vulnerabilities were discovered:\n"

        finding_details = ""
        for f in critical_findings:
            title = getattr(f, 'title', 'Unknown Title')
            target = getattr(f, 'affected_object', 'Unknown Target')
            finding_details += f"- [!] {title} | Target: {target}\n"

        full_prompt = f"{prompt_header}{finding_details}"

        if loot_context:
            full_prompt += "\n### CORRELATED EXFILTRATED DATA:\n"
            full_prompt += loot_context
            full_prompt += "\n\nGenerate a weaponized Executive Summary based on this data."

        return full_prompt

    def display_dashboard(self, summary_df: pd.DataFrame) -> None:
        """
        Displays a formatted terminal dashboard for the operator.
        """

        table = Table(title="[bold cyan]Massive Subnet Scan Summary[/]", show_header=True)
        table.add_column("Severity", style="bold")
        table.add_column("Module", style="dim")
        table.add_column("Count", justify="right")

        for _, row in summary_df.iterrows():
            severity = row.get('severity', 'Unknown')

            if severity == "Critical":
                color = "red"
            elif severity == "High":
                color = "yellow"
            else:
                color = "white"

            table.add_row(
                f"[{color}]{severity}[/{color}]",
                str(row.get('module', 'Unknown')),
                str(row.get('count', 0))
            )

        console.print(table)
