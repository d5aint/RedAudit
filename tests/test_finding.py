#!/usr/bin/env python3
"""
tests/test_finding.py - Unit tests for the Finding Dataclass
Target: Local Execution
"""

import pytest
from pathlib import Path

from red_audit.reporting.finding import Finding

def test_finding_initialization():
    """Verify standard initialization and attribute access."""
    f = Finding(
        title="Test Vuln",
        description="A test vulnerability.",
        severity="Critical",
        module="network",
        affected_object="192.168.1.50",
        category="Discovery"
    )
    assert f.title == "Test Vuln"
    assert f.severity == "Critical"
    assert f.evidence is None

def test_severity_weight_calculation():
    """Verify dynamic weighting for the risk score algorithm."""
    f_crit = Finding("T", "D", "Critical", "M", "A", "C")
    f_low = Finding("T", "D", "Low", "M", "A", "C")
    f_unk = Finding("T", "D", "Unknown", "M", "A", "C")

    assert f_crit.severity_weight == 10
    assert f_low.severity_weight == 2
    assert f_unk.severity_weight == 0  # Fallback gracefully

def test_to_dict():
    """Verify dataclass serialization."""
    f = Finding("T", "D", "Info", "M", "A", "C")
    d = f.to_dict()
    assert isinstance(d, dict)
    assert d["title"] == "T"
    assert d["severity"] == "Info"

def test_get_ai_prompt_context():
    """Verify LLM formatting logic strips metadata properly."""
    f = Finding("SQLi", "Injection found.", "High", "web", "http://target", "Web", evidence="' OR 1=1--")
    context = f.get_ai_prompt_context()

    assert "[High] SQLi on http://target" in context
    assert "Evidence: ' OR 1=1--" in context
