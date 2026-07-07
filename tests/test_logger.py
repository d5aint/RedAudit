#!/usr/bin/env python3
"""
tests/test_logger.py - Unit tests for Centralized Logging
Target: Local Execution (Disk I/O Mocked)
"""

import logging
import pytest
from pathlib import Path
from unittest.mock import patch, MagicMock

from red_audit.utils.logger import RedAuditLogger

@pytest.fixture
def clean_logger():
    """Provides a fresh logger instance for each test, ensuring no handler bleed."""
    logger_instance = RedAuditLogger("test_audit")
    logger_instance.log.handlers.clear()
    return logger_instance

@patch('red_audit.utils.logger.RotatingFileHandler')
@patch('pathlib.Path.mkdir')
def test_logger_setup_success(mock_mkdir, mock_rfh, clean_logger):
    """Verify logger attaches both Rich console and file handlers successfully."""
    # WHY: We explicitly set the .level attribute on the mock handler to an integer.
    # If we don't do this, Python's internal logging engine crashes when comparing
    # log priorities (int) to a MagicMock object.
    mock_rfh.return_value.level = logging.NOTSET

    log = clean_logger.setup(output_dir="/fake/dir", debug=True, module_name="test_mod")

    assert log.level == logging.DEBUG
    # Should have 2 handlers: RichHandler (Console) and RotatingFileHandler (Disk)
    assert len(log.handlers) == 2
    mock_mkdir.assert_called_once()
    mock_rfh.assert_called_once()

@patch('pathlib.Path.mkdir')
def test_logger_setup_permission_error(mock_mkdir, clean_logger):
    """Verify the logger gracefully falls back to console-only mode if disk fails."""
    # Simulate a read-only filesystem or bad permissions
    mock_mkdir.side_effect = PermissionError("Access Denied")

    log = clean_logger.setup(output_dir="/fake/dir")

    # WHY: An implant must never crash just because it lost write access.
    # It should have exactly 1 handler (the console fallback).
    assert len(log.handlers) == 1
    assert "RichHandler" in str(type(log.handlers[0]))

def test_logger_flush(clean_logger):
    """Verify manual flush command executes without crashing."""
    mock_handler = MagicMock()
    clean_logger.log.addHandler(mock_handler)

    clean_logger.flush()

    mock_handler.flush.assert_called_once()
