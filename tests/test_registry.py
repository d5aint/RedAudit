#!/usr/bin/env python3
"""
tests/test_registry.py - Unit tests for the Unified Red Team Engagement Manifest
Target: Local Execution (Cross-platform safe via mocking)
"""

import sys
import pytest
from pathlib import Path
from unittest.mock import patch, MagicMock

# Safely import the registry and its custom exception
from red_audit.registry import EngagementRegistry, HardwareManifest, RegistryError

# ==========================================
# TEST FIXTURES
# ==========================================
@pytest.fixture
def mock_fs_and_hardware():
    """
    Fixture to mock filesystem reads and hardware detection.
    WHY: Prevents the test suite from failing on non-Pi environments
    and stops it from requiring actual passwords.txt files on disk.
    """
    with patch('platform.machine', return_value='aarch64'), \
         patch('netifaces.interfaces', return_value=['lo', 'eth0', 'wlan0']), \
         patch('red_audit.registry.Path.exists', return_value=True), \
         patch('red_audit.registry.Path.read_text', side_effect=['pass1\npass2', 'user1\nuser2']):
        yield

@pytest.fixture
def registry(mock_fs_and_hardware):
    """Provides a fresh EngagementRegistry instance for each test."""
    return EngagementRegistry()

# ==========================================
# TEST CASES
# ==========================================
def test_path_initialization(registry):
    """Verify that all critical paths are constructed as Path objects."""
    assert isinstance(registry.base_dir, Path)
    assert isinstance(registry.output_dir, Path)
    assert isinstance(registry.loot_dir, Path)
    assert isinstance(registry.db_path, Path)
    assert isinstance(registry.log_dir, Path)
    assert registry.output_dir.name == "output"

def test_hardware_detection(registry):
    """Verify that the Pi 5 network interfaces are mapped correctly."""
    # WHY: We patched platform.machine() to 'aarch64' and netifaces to return eth0/wlan0.
    # This ensures the logic inside _detect_hardware behaves as expected.
    assert isinstance(registry.hw, HardwareManifest)
    assert registry.hw.primary_iface == "eth0"
    assert registry.hw.oob_iface == "wlan0"
    assert registry.hw.heartbeat_pin == 17

def test_credential_loading(registry):
    """Verify that passwords and usernames are loaded into memory."""
    assert "pass1" in registry.passwords
    assert "pass2" in registry.passwords
    assert "user1" in registry.usernames
    assert len(registry.passwords) == 2
    assert len(registry.usernames) == 2

def test_stealth_configuration(registry):
    """Verify OPSEC/Stealth timings are loaded safely."""
    # WHY: Ensuring timing configs exist prevents rapid-fire scanning that
    # could crash the Pi 5 or immediately trigger an IDS.
    assert "ghost_duration" in registry.stealth_config
    assert registry.stealth_config["batch_size"] == 14
    assert registry.stealth_config["default_threads"] == 10

def test_ai_configuration(registry):
    """Verify Dual-Tier AI models and prompts are mapped."""
    assert registry.ai_config["enable_ai"] is True
    assert "tactical_model" in registry.ai_config
    assert "strategic_model" in registry.ai_config
    # Spot-check a specific prompt key
    assert "passive_system_prompt" in registry.ai_config

@patch('pathlib.Path.mkdir')
def test_ensure_directories(mock_mkdir, registry):
    """Verify directory generation does not throw errors."""
    # WHY: We mock mkdir so running Pytest doesn't actually create
    # empty folders on your disk every time.
    registry.ensure_directories()
    # verify mkdir was called for output, loot, logs, pcaps, and bloodhound
    assert mock_mkdir.call_count >= 5

def test_network_config_structure(registry):
    """Verify network_config has all required keys and correct types."""
    cfg = registry.network_config
    assert "default_timeout" in cfg
    assert "tls_ports" in cfg
    assert "legacy_tls_protocols" in cfg
    assert "admin_ports" in cfg
    assert isinstance(cfg["tls_ports"], list)
    assert isinstance(cfg["admin_ports"], list)
    assert all(isinstance(p, int) for p in cfg["tls_ports"])
    assert all(isinstance(p, int) for p in cfg["admin_ports"])

def test_network_config_derived_from_common_ports(registry):
    """
    Verify tls_ports and admin_ports are correctly derived from common_ports
    descriptions. WHY: The derivation uses keyword matching — if a description
    is edited and drops a keyword, a port silently disappears from the
    behavioral list. This test catches that regression.
    """
    # Spot-check known TLS ports — each has a TLS/HTTPS/LDAPS/etc keyword
    for port in [443, 636, 993, 995, 8443, 5986]:
        assert port in registry.network_config["tls_ports"], \
            f"Port {port} missing from tls_ports — check its common_ports description"

    # Spot-check ports added since original list
    for port in [853, 2376, 6443, 8883]:
        assert port in registry.network_config["tls_ports"], \
            f"Port {port} missing from tls_ports — check its common_ports description"

    # Spot-check known admin ports
    for port in [22, 23, 3389, 5900, 5985, 5986]:
        assert port in registry.network_config["admin_ports"], \
            f"Port {port} missing from admin_ports — check its common_ports description"

    # Spot-check admin ports added since original list
    for port in [512, 513, 514, 623, 5901]:
        assert port in registry.network_config["admin_ports"], \
            f"Port {port} missing from admin_ports — check its common_ports description"

def test_hardware_manifest_immutability(registry):
    """Verify the HardwareManifest cannot be tampered with at runtime."""
    # WHY: frozen=True should raise a dataclass exception if we try to overwrite it.
    import dataclasses
    with pytest.raises(dataclasses.FrozenInstanceError):
        registry.hw.primary_iface = "rogue_iface"
