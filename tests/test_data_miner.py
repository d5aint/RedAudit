#!/usr/bin/env python3
"""
tests/test_data_miner.py - Unit tests for In-Memory Aggregation Engine
Target: Local Execution (Pandas File Writes Mocked)
"""

import pandas as pd
import pytest
from dataclasses import dataclass, asdict
from pathlib import Path

from red_audit.utils.data_miner import DataMiner

# Mock Finding class for structural compatibility
@dataclass
class MockFinding:
    severity: str
    module: str
    title: str = "Test Vuln"
    affected_object: str = "10.0.0.1"

    def to_dict(self):
        return asdict(self)

@pytest.fixture
def miner():
    return DataMiner(output_dir=Path("/tmp/output"), loot_dir=Path("/tmp/loot"))

# ==========================================
# UNIT TESTS: AGGREGATION & PANDAS
# ==========================================
def test_aggregate_network_scans(miner):
    """Verify that Findings are correctly vectorized into Pandas DataFrames."""
    findings = [
        MockFinding(severity="Critical", module="smb"),
        MockFinding(severity="Critical", module="smb"),
        MockFinding(severity="High", module="nmap"),
    ]

    # WHY: The real DataMiner leverages Pandas to handle arrays of 100,000+ IPs
    # instantly. We test that the grouping logic (size/count) works properly.
    summary_df = miner.aggregate_network_scans(findings)

    assert not summary_df.empty

    # Verify the counts are grouped properly
    smb_row = summary_df[(summary_df['severity'] == 'Critical') & (summary_df['module'] == 'smb')]
    nmap_row = summary_df[(summary_df['severity'] == 'High') & (summary_df['module'] == 'nmap')]

    assert smb_row.iloc[0]['count'] == 2
    assert nmap_row.iloc[0]['count'] == 1

def test_aggregate_empty_findings(miner):
    """Verify engine handles empty finding lists without throwing exceptions."""
    df = miner.aggregate_network_scans([])
    assert df.empty
    assert 'severity' in df.columns

# ==========================================
# UNIT TESTS: PROMPT ENGINEERING
# ==========================================
def test_prepare_ai_report_context(miner):
    """Verify string construction for LLM payloads."""
    findings = [
        MockFinding(severity="Critical", module="smb", title="SMB Signing Disabled", affected_object="DC01"),
        MockFinding(severity="Low", module="nmap", title="Port 80 Open", affected_object="WEB01") # Should be filtered out
    ]
    loot_context = "Found 12 hashes in NTDS.dit"

    prompt = miner.prepare_ai_report_context(findings, loot_context)

    # Verify High/Critical were included
    assert "SMB Signing Disabled" in prompt
    assert "DC01" in prompt

    # Verify Low severity was dropped (to save LLM Context Window)
    assert "Port 80 Open" not in prompt

    # Verify loot was attached
    assert "Found 12 hashes" in prompt
