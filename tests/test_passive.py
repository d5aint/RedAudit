#!/usr/bin/env python3
"""
tests/test_passive.py - Unit tests for Stealthy Network Reconnaissance
Target: Local Execution (Scapy and Sockets Mocked)
"""

import pytest
from pathlib import Path
from unittest.mock import patch, MagicMock

# WHY: We removed the sys.modules override that was poisoning the test suite.
# passive.py will now safely import the real registry.py, which falls back
# gracefully thanks to your try/except blocks in hardware detection.
from red_audit.scanners.passive import GhostMode

@pytest.fixture
def ghost():
    return GhostMode(config={"max_hosts": 10, "scapy_verb": 0})

def test_fingerprint_os(ghost):
    """Verify TTL-based OS fingerprinting."""
    assert ghost._fingerprint_os(64) == "Linux/IoT/Android"
    assert ghost._fingerprint_os(128) == "Windows"
    assert ghost._fingerprint_os(255) == "Solaris/Cisco"
    assert ghost._fingerprint_os(300) == "Unknown"

@patch('socket.gethostbyaddr')
def test_resolve_hostname(mock_gethostbyaddr, ghost):
    """Verify reverse DNS lookups are handled safely."""
    # Simulate a successful lookup
    mock_gethostbyaddr.return_value = ("test-server.local", [], [])
    assert ghost._resolve_hostname("192.168.1.50") == "test-server.local"

    # Simulate a failed lookup
    mock_gethostbyaddr.side_effect = Exception("Host not found")
    assert ghost._resolve_hostname("192.168.1.99") == "Unknown"

def test_get_subnet(ghost):
    """Verify accurate /24 subnet calculation."""
    assert ghost.get_subnet("192.168.1.55") == "192.168.1.0/24"
    assert ghost.get_subnet("10.0.0.123") == "10.0.0.0/24"
    assert ghost.get_subnet("invalid_ip") == "Unknown"

def test_lookup_vendor_known(ghost):
    """Verify OUI lookup returns vendor name for a known MAC."""
    with patch('red_audit.scanners.passive.scapy.conf') as mock_conf:
        mock_conf.manufdb.lookup.return_value = ("Raspberry Pi Foundation", "Raspberry Pi Foundation", "")
        assert ghost._lookup_vendor("b8:27:eb:00:00:01") == "Raspberry Pi Foundation"

def test_lookup_vendor_unknown(ghost):
    """Verify OUI lookup returns 'Unknown' for unrecognised or sentinel MACs."""
    with patch('red_audit.scanners.passive.scapy.conf') as mock_conf:
        mock_conf.manufdb.lookup.return_value = (None, None, None)
        assert ghost._lookup_vendor("AA:BB:CC:DD:EE:FF") == "Unknown"
    assert ghost._lookup_vendor("Unknown") == "Unknown"
    assert ghost._lookup_vendor("") == "Unknown"

def test_lookup_vendor_exception(ghost):
    """Verify OUI lookup degrades gracefully on error."""
    with patch('red_audit.scanners.passive.scapy.conf') as mock_conf:
        mock_conf.manufdb.lookup.side_effect = Exception("db error")
        assert ghost._lookup_vendor("AA:BB:CC:DD:EE:FF") == "Unknown"

@patch('red_audit.scanners.passive.scapy.sniff')
def test_execute_safe_exit(mock_sniff, ghost):
    """Verify the execute loop runs without triggering live network captures."""
    ghost.discovered_hosts = {
        "192.168.1.50": {
            "mac": "b8:27:eb:00:00:01",
            "hostname": "Fake-PC",
            "os_guess": "Windows",
            "protocols": {"TCP:445", "TCP:3389"}
        }
    }

    with patch('red_audit.scanners.passive.scapy.conf') as mock_conf:
        mock_conf.manufdb.lookup.return_value = ("Raspberry Pi Foundation", "Raspberry Pi Foundation", "")
        findings = ghost.execute(duration=0)

    mock_sniff.assert_called_once()
    assert len(findings) == 1
    assert findings[0]["affected_object"] == "192.168.1.50"
    assert findings[0]["severity"] == "Info"
    assert "Windows" in findings[0]["evidence"]
    assert "Raspberry Pi Foundation" in findings[0]["evidence"]
    assert findings[0]["raw_data"]["vendor"] == "Raspberry Pi Foundation"
