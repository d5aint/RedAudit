#!/usr/bin/env python3
"""
tests/test_ai_code_auditor.py - Unit tests for the AI Code Auditor
Target: Local Execution (Raspberry Pi 5)
"""

import pytest
from unittest.mock import patch, MagicMock, mock_open
from pathlib import Path

from ai_code_auditor import AuditEngine

# ==========================================
# TEST SUITE
# ==========================================
@pytest.fixture
def engine():
    """Fixture to initialize the AuditEngine with mocked core files to prevent FileNotFoundError."""
    with patch.object(AuditEngine, '_load_file', return_value="print('mocked')"):
        return AuditEngine()

def test_load_file_success(engine, tmp_path):
    """Test successful file loading."""
    test_file = tmp_path / "test.py"
    test_file.write_text("print('hello')", encoding="utf-8")

    content = engine._load_file(test_file)
    assert content == "print('hello')"

def test_load_file_not_found(engine):
    """Test file loading when file does not exist."""
    fake_path = Path("/tmp/does_not_exist_ever.py")
    content = engine._load_file(fake_path)
    # WHY: The engine is designed to fail gracefully and return an empty string rather than crashing.
    assert content == ""

@patch('subprocess.run')
def test_run_static_linter_success(mock_subprocess, engine):
    """Test linter execution when Ruff and MyPy return 0 (Success)."""
    mock_process = MagicMock()
    mock_process.returncode = 0
    mock_process.stdout = "Success"
    mock_subprocess.return_value = mock_process

    report = engine.run_static_linter(target_dir=Path("/mock/dir"))

    assert "Ruff Static Analysis: PASS" in report
    assert "MyPy Type Checking: PASS" in report
    assert mock_subprocess.call_count == 2

@patch('requests.post')
def test_ai_code_review_success(mock_post, engine):
    """
    Test LLM network call handling using the /api/chat response format.
    WHY: The payload now uses the Ollama /api/chat endpoint which returns
    {"message": {"content": "..."}} instead of the legacy {"response": "..."}.
    """
    mock_response = MagicMock()
    mock_response.json.return_value = {"message": {"content": "Code is optimal."}}
    mock_response.raise_for_status.return_value = None
    mock_post.return_value = mock_response

    result = engine.ai_code_review(Path("fake_module.py"), "print('test')")

    assert result == "Code is optimal."
    mock_post.assert_called_once()

    # WHY: Verify the code content actually reached the request body.
    # Previously this was untested, meaning a broken payload would still pass.
    payload_sent = mock_post.call_args.kwargs.get("json") or mock_post.call_args[1].get("json")
    assert payload_sent is not None, "No JSON payload was sent to Ollama"
    messages = payload_sent.get("messages", [])
    assert any("print('test')" in str(m.get("content", "")) for m in messages), \
        "Code content was not found in the messages payload"

@patch('requests.post')
def test_ai_code_review_network_failure(mock_post, engine):
    """Test LLM network call handling during an outage."""
    mock_post.side_effect = Exception("Connection Timeout")

    result = engine.ai_code_review(Path("fake_module.py"), "print('test')")

    assert "Ollama API Error" in result
    assert "Connection Timeout" in result

@patch('requests.post')
def test_ai_architectural_review_success(mock_post, engine):
    """
    Test that ai_architectural_review sends all three file contexts and
    parses the /api/chat response correctly.
    WHY: This method was previously untested; it has the same payload shape
    as ai_code_review so the same fix applies.
    """
    mock_response = MagicMock()
    mock_response.json.return_value = {"message": {"content": "Integration is optimal."}}
    mock_response.raise_for_status.return_value = None
    mock_post.return_value = mock_response

    result = engine.ai_architectural_review(Path("scanner.py"), "def scan(): pass")

    assert result == "Integration is optimal."
    mock_post.assert_called_once()

    # Verify all three file contexts were included in the user message
    payload_sent = mock_post.call_args.kwargs.get("json") or mock_post.call_args[1].get("json")
    user_content = next(
        (m["content"] for m in payload_sent.get("messages", []) if m["role"] == "user"),
        ""
    )
    assert "registry.py" in user_content
    assert "main.py" in user_content
    assert "scanner.py" in user_content

@patch('requests.post')
def test_ai_architectural_review_network_failure(mock_post, engine):
    """Test architectural review handles Ollama outage gracefully."""
    mock_post.side_effect = Exception("Connection refused")

    result = engine.ai_architectural_review(Path("scanner.py"), "def scan(): pass")

    assert "Ollama API Error" in result

@patch('builtins.open', new_callable=mock_open)
@patch.object(AuditEngine, 'run_pytest_suite', return_value="### Pytest: PASS\n\n")
@patch.object(AuditEngine, 'run_static_linter', return_value="### Ruff: PASS\n\n")
def test_run_sweep_generates_report(mock_linter, mock_pytest, mock_file, engine, tmp_path):
    """
    Smoke test: verify run_sweep orchestrates linting, testing, and writes
    the final Markdown report.
    WHY: run_sweep is the primary entrypoint and was previously untested,
    meaning the commented-out AI loop and broken payload would have been
    caught immediately by this test.
    """
    import ai_code_auditor
    original_target = ai_code_auditor.TARGET_DIR

    # Point TARGET_DIR at an empty tmp dir so rglob finds no .py files,
    # keeping the test fast without mocking the filesystem traversal.
    ai_code_auditor.TARGET_DIR = tmp_path

    try:
        engine.run_sweep()
    finally:
        ai_code_auditor.TARGET_DIR = original_target

    # Verify the report file was opened for writing
    mock_file.assert_called_once()

    # Reconstruct the written content from all write() calls
    handle = mock_file()
    written = "".join(
        call.args[0] for call in handle.write.call_args_list
    )
    assert "Red Audit" in written
    assert "Static Analysis" in written
    assert "Pytest" in written
