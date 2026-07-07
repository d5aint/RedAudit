#!/usr/bin/env python3
"""
tests/test_vlan_hop.py - Unit tests for VLAN Hopping Attack Module
Target: Local Execution (Scapy and OS Mocked)
"""

import sys
import os
import pytest
from unittest.mock import MagicMock, patch
from typing import List, Dict, Any

# ==========================================
# PROTOCOL LIBRARY MOCK INJECTION
# ==========================================
sys.modules.setdefault('scapy', MagicMock())
sys.modules.setdefault('scapy.all', MagicMock())
sys.modules.setdefault('scapy.contrib', MagicMock())
sys.modules.setdefault('scapy.contrib.dtp', MagicMock())

from red_audit.scanners.vlan_hop import VlanHopper, PermissionException, HardwareException

@pytest.fixture
def default_config() -> Dict[str, Any]:
    """Standard configuration for VLAN Hopping tests."""
    return {
        "dtp_mac": "01:02:03:04:05:06",
        "scapy_verb": 0
    }

@pytest.fixture
def hopper(default_config):
    """Provides a VlanHopper instance for testing."""
    return VlanHopper(
        interface="eth0",
        target_ip="192.168.1.50",
        target_vlans=[10, 20],
        config=default_config
    )

class TestVlanHopper:

    def test_initialization(self, default_config):
        """Verify that the hopper correctly merges registry defaults and provided configs."""
        mock_registry = MagicMock()
        mock_registry.vlan_hop_defaults = {"dtp_mac": "01:02:03:04:05:06"}
        with patch("red_audit.scanners.vlan_hop.registry", mock_registry):
            scanner = VlanHopper(interface="wlan0", config={"dtp_mac": "AA:BB:CC:DD:EE:FF"})
            assert scanner.dtp_mac == "AA:BB:CC:DD:EE:FF"

    def test_permission_check_fail(self):
        """Verify that PermissionException is raised when not running as root."""
        with patch("os.geteuid", return_value=1000):
            hopper = VlanHopper(interface="eth0")
            with pytest.raises(PermissionException) as excinfo:
                hopper._check_permissions()
            assert "root" in str(excinfo.value).lower()

    @patch("red_audit.scanners.vlan_hop.sendp")
    def test_attack_dtp_spoofing_success(self, mock_sendp):
        """Verify successful DTP frame injection flow."""
        with patch("os.geteuid", return_value=0), \
             patch("red_audit.scanners.vlan_hop.dtp_available", True), \
             patch("red_audit.scanners.vlan_hop.DESIRABLE", MagicMock(), create=True), \
             patch("red_audit.scanners.vlan_hop.DTP", MagicMock(), create=True), \
             patch("red_audit.scanners.vlan_hop.Dot3", MagicMock(), create=True):

            hopper = VlanHopper(interface="eth0")
            results = hopper.attack_dtp_spoofing(frame_count=5)

            assert len(results) == 1
            assert "Active DTP Switch Spoofing Attempt" in results[0]["title"]
            assert mock_sendp.call_count == 5

    @patch("red_audit.scanners.vlan_hop.sendp")
    def test_attack_dtp_spoofing_hardware_error(self, mock_sendp):
        """Verify behavior when Scapy DTP contribs are missing."""
        with patch("os.geteuid", return_value=0), \
             patch("red_audit.scanners.vlan_hop.dtp_available", False):

            hopper = VlanHopper(interface="eth0")
            results = hopper.attack_dtp_spoofing(frame_count=1)

            assert len(results) == 1
            assert "Hardware Error" in results[0]["title"]
            assert "DTP contrib module not loaded" in results[0]["description"]

    @patch("red_audit.scanners.vlan_hop.sendp")
    def test_attack_double_tagging_success(self, mock_sendp):
        """Verify concurrent double-tagging injection flow."""
        with patch("os.geteuid", return_value=0):
            hopper = VlanHopper(interface="eth0", target_ip="192.168.1.50", target_vlans=[10, 20])
            results = hopper.attack_double_tagging()

            assert len(results) == 1
            assert "Double-Tagging Injection" in results[0]["title"]
            assert mock_sendp.call_count == 2

    def test_attack_double_tagging_missing_params(self):
        """Verify that double tagging skips if required parameters are missing."""
        with patch("os.geteuid", return_value=0):
            hopper = VlanHopper(interface="eth0")
            results = hopper.attack_double_tagging()
            assert len(results) == 0

    @patch("red_audit.scanners.vlan_hop.sendp")
    def test_permission_denied_during_execution(self, mock_sendp):
        """Verify that PermissionException is caught and returned as a finding."""
        with patch("os.geteuid", return_value=1000), \
             patch("red_audit.scanners.vlan_hop.dtp_available", True):

            hopper = VlanHopper(interface="eth0")
            results = hopper.attack_dtp_spoofing(frame_count=1)

            assert len(results) == 1
            assert "Permission Denied" in results[0]["title"]
            assert "Critical" in results[0]["severity"]
