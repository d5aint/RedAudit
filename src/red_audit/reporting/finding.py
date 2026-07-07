"""
src/red_audit/reporting/finding.py - Standardized Vulnerability Dataclass
Optimized for: Raspberry Pi 5 | 16GB RAM
"""

__version__ = "1.0.0"

from dataclasses import asdict, dataclass
from typing import Any

SEVERITY_WEIGHTS: dict[str, int] = {
    "Critical": 10,
    "High": 8,
    "Medium": 5,
    "Low": 2,
    "Info": 0
}

@dataclass(slots=True)
class Finding:
    """
    A standardized representation of a discovered vulnerability or asset.
    """

    title: str
    description: str
    severity: str           # 'Critical', 'High', 'Medium', 'Low', or 'Info'
    module: str             # Which scanner found this (e.g., smb, network, ad)
    affected_object: str    # The specific IP, URL, or File Path
    category: str           # High-level category (e.g., 'Exfiltration', 'Discovery', 'Credential Access')

    # Optional fields for deeper context
    evidence: str | None = None
    remediation: str | None = None
    mitre_attack_id: str | None = None
    mitre_attack_name: str | None = None
    raw_data: dict[str, Any] | None = None

    @property
    def severity_weight(self) -> int:
        """
        Dynamically calculates the mathematical weight of the finding.
        Used by the HTML reporting engine to generate the overall Risk Score.
        """

        clean_severity = self.severity.strip().capitalize()
        return SEVERITY_WEIGHTS.get(clean_severity, 0)

    def to_dict(self) -> dict:
        """
        Converts the dataclass instance into a standard Python dictionary.
        """

        return asdict(self)

    def get_ai_prompt_context(self) -> str:
        """
        Formats the finding specifically for the strict AI prompt.
        Strips out unnecessary metadata to save valuable LLM context window tokens.
        """

        return (
            f"[{self.severity}] {self.title} on {self.affected_object}\n"
            f"Details: {self.description}\n"
            f"Evidence: {self.evidence or 'None'}\n"
        )
