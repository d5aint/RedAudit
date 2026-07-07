#!/usr/bin/env python3
"""
tests/test_helpers.py - Unit tests for IP Parsing & Stealth Execution
Target: Local Execution (Network & Timing Mocked)
"""

import pytest
from pathlib import Path
from unittest.mock import patch, MagicMock, mock_open

from red_audit.utils.helpers import parse_targets, stealth_chunker

# ==========================================
# UNIT TESTS: PARSE TARGETS
# ==========================================
def test_parse_targets_single_ip():
    """Verify parsing a single private IP."""
    # WHY: Generators are used in the original code to preserve memory on the Pi 5.
    # We cast to a list here just to validate the output in the test.
    result = list(parse_targets("192.168.1.50", Path("/tmp")))
    assert result == ["192.168.1.50"]

def test_parse_targets_cidr():
    """Verify parsing a subnet CIDR."""
    result = list(parse_targets("10.0.0.0/29", Path("/tmp")))
    # WHY: A /29 subnet has 8 total IPs, but ipaddress.hosts() correctly
    # filters out the Network and Broadcast addresses, leaving 6 usable IPs.
    assert len(result) == 6
    assert "10.0.0.1" in result

@patch('pathlib.Path.is_file', return_value=True)
@patch('pathlib.Path.open', new_callable=mock_open, read_data="192.168.1.10\n10.10.10.10\n# comment\ninvalid_ip")
def test_parse_targets_file(mock_file, mock_is_file):
    """Verify file parsing handles valid IPs, skips comments, and ignores bad data."""
    result = list(parse_targets("targets.txt", Path("/tmp")))

    assert len(result) == 2
    assert "192.168.1.10" in result
    assert "10.10.10.10" in result

# ==========================================
# UNIT TESTS: STEALTH CHUNKER
# ==========================================
@patch('red_audit.utils.helpers.time.sleep')
def test_stealth_chunker(mock_sleep):
    """Verify OPSEC delays and array batching work correctly."""
    # WHY: Mocking time.sleep ensures our test runs in milliseconds instead
    # of actually waiting for the jitter delays between chunks.
    targets = [f"10.0.0.{i}" for i in range(1, 26)] # 25 IPs

    chunks = list(stealth_chunker(targets, chunk_size=10, batch_delay=1.0))

    assert len(chunks) == 3
    assert len(chunks[0]) == 10
    assert len(chunks[1]) == 10
    assert len(chunks[2]) == 5

    # 3 chunks means it slept exactly 2 times (between chunks 1-2, and 2-3)
    assert mock_sleep.call_count == 2
