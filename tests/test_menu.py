#!/usr/bin/env python3
"""
tests/test_menu.py - Unit tests for the Hardware LCD Operator Interface
Target: Local Execution (Fully Mocked Hardware & Subprocesses)
"""

import sys
import subprocess
import pytest
from pathlib import Path
from unittest.mock import patch, MagicMock

# ==========================================
# HARDWARE MOCK INJECTION (CRITICAL)
# ==========================================
# WHY: We must inject fake modules into sys.modules BEFORE importing menu.py.
# If we do not do this, Pytest will crash with ModuleNotFoundError for 'spidev',
# or 'gpiozero' will attempt to lock physical hardware pins and crash.
# These injections MUST stay at module level — moving them into a fixture
# would be too late, as the import would already have failed.
sys.modules['spidev'] = MagicMock()
sys.modules['gpiozero'] = MagicMock()
sys.modules['gpiozero.pins'] = MagicMock()
sys.modules['gpiozero.pins.lgpio'] = MagicMock()

# Now safe to import
from red_audit.menu import (
    MenuItem,
    build_menus,
    run_cmd,
    get_scan_status,
    set_stealth_mode,
    main
)

# ==========================================
# UNIT TESTS: DATA STRUCTURES
# ==========================================
def test_menu_item_dataclass():
    """Verify the MenuItem schema enforces defaults."""
    item = MenuItem(label="Test")
    assert item.label == "Test"
    assert item.type == "menu"
    assert item.target is None
    assert item.cmd is None

def test_build_menus_integrity():
    """
    Verify the menu configuration builds properly and that there are
    no 'dead links' (targets that point to missing menus).
    """
    menus = build_menus()

    # Check core menus exist
    assert "Main" in menus
    assert "RedAudit" in menus
    assert "Network" in menus
    assert "System" in menus

    # Verify no dead links
    for menu_name, items in menus.items():
        for item in items:
            if item.type == "menu" and item.target:
                assert item.target in menus, f"Dead link found: {item.target} in menu {menu_name}"

# ==========================================
# UNIT TESTS: SYSTEM FUNCTIONS
# ==========================================
@patch('subprocess.check_output')
def test_run_cmd_success(mock_check_output):
    """Verify shell commands return properly decoded strings."""
    # WHY: We test that bytes returned by the OS are decoded cleanly to utf-8.
    mock_check_output.return_value = b"  command output  \n"

    result = run_cmd("echo 'test'")

    assert result == "command output"
    mock_check_output.assert_called_once()

@patch('subprocess.check_output')
def test_run_cmd_failure(mock_check_output):
    """Verify shell command errors are caught and logged, not crashed."""
    mock_check_output.side_effect = subprocess.CalledProcessError(1, "cmd")

    result = run_cmd("false")

    assert "CalledProcessError" in result

@patch('subprocess.run')
def test_get_scan_status_active(mock_run):
    """Verify tmux scanning detection."""
    # Mock a tmux output indicating an active scan
    mock_run.return_value = MagicMock(stdout="scan: 1 windows (created Wed)", returncode=0)

    status = get_scan_status()
    assert "ACTIVE" in status

@patch('subprocess.run')
def test_set_stealth_mode(mock_run):
    """Verify stealth mode triggers the correct network manipulation tools."""
    # WHY: We mock run to prevent Pytest from actually killing your Pi's DHCP client.
    mock_run.return_value = MagicMock(returncode=0)

    result = set_stealth_mode()

    assert "ACTIVE" in result
    assert "(DHCP Disabled)" in result

    # Verify critical commands were attempted
    calls = str(mock_run.call_args_list)
    assert "NetworkManager" in calls
    assert "dhcpcd" in calls
    assert "promisc" in calls

# ==========================================
# INTEGRATION TESTS: UI ENGINE
# ==========================================
@patch('red_audit.menu.signal.signal')
@patch('red_audit.menu.ST7789')
@patch('red_audit.menu.time.sleep')
def test_main_initialization_and_cleanup(mock_sleep, mock_st7789, mock_signal):
    """
    Verify the hardware initializes, enters the UI loop, and cleans up on exit.
    """
    # WHY: We must explicitly set the width and height of the mocked display
    # to integers, otherwise the PIL image creation logic will crash trying to
    # compare a MagicMock object to the integer 0.
    display_mock = mock_st7789.return_value
    display_mock.width = 240
    display_mock.height = 240

    # WHY: The menu runs in a `while True` loop. By mocking sleep to raise
    # a KeyboardInterrupt, we let the script initialize, run ONE frame of the UI,
    # and then gracefully exit. This allows us to test the `finally:` cleanup block!
    mock_sleep.side_effect = KeyboardInterrupt("Break infinite loop for testing")

    # Suppress print statements during the test to keep console clean
    with patch('builtins.print'):
        # WHY: We wrap this in a try/except so Pytest safely absorbs the
        # KeyboardInterrupt after menu.py cleans itself up, preventing the
        # test runner from crashing.
        try:
            main()
        except KeyboardInterrupt:
            pass
        except SystemExit:
            pass

    # Assert ST7789 was initialized
    mock_st7789.assert_called_once()

    # Assert cleanup was called in the finally block
    display_mock.cleanup.assert_called_once()
