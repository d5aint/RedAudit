#!/usr/bin/env python3
"""
tests/test_loot_parser.py - Unit tests for the High-Speed Secret Extraction Utility
Target: Local Execution (tmpfs used to prevent disk wear)
"""

import shutil
import pytest
import pandas as pd
from pathlib import Path
from unittest.mock import patch

from red_audit.utils.loot_parser import LootMiner, DEFAULT_PATTERNS

# ==========================================
# TEST FIXTURES
# ==========================================
@pytest.fixture
def miner(tmp_path):
    """
    Provides a fresh LootMiner instance pointing to a temporary memory-mapped
    directory structure that automatically cleans itself up after testing.
    """
    loot_dir = tmp_path / "loot"
    out_dir = tmp_path / "output"

    # Pre-create the loot directory for testing
    loot_dir.mkdir(parents=True, exist_ok=True)

    return LootMiner(loot_dir=loot_dir, output_dir=out_dir)

# ==========================================
# UNIT TESTS: INITIALIZATION
# ==========================================
def test_lootminer_initialization(miner):
    """Verify default patterns are loaded and compiled successfully."""
    assert len(miner.compiled_patterns) == len(DEFAULT_PATTERNS)
    assert "password" in miner.compiled_patterns
    assert "api_key" in miner.compiled_patterns

def test_lootminer_custom_patterns(tmp_path):
    """Verify custom patterns can override the defaults."""
    custom = {"custom_token": r"my_token=[A-Z0-9]+"}
    custom_miner = LootMiner(
        loot_dir=tmp_path / "loot",
        output_dir=tmp_path / "output",
        patterns=custom
    )

    assert len(custom_miner.compiled_patterns) == 1
    assert "custom_token" in custom_miner.compiled_patterns
    assert "password" not in custom_miner.compiled_patterns

# ==========================================
# UNIT TESTS: SECRET EXTRACTION (MINING)
# ==========================================
def test_mine_successful_extraction(miner):
    """Verify regex successfully extracts secrets from physical (tmp) files."""
    # Write a dummy file into our temporary loot directory
    dummy_file = miner.loot_dir / "config.txt"
    dummy_file.write_text(
        "Here is some standard text.\n"
        "password='SuperSecretPassword123'\n"
        "Just a normal line here.\n"
        "api_key=AIzaSyA_fake_key_here\n",
        encoding="utf-8"
    )

    df = miner.mine()

    # Assert Dataframe has rows
    assert not df.empty
    assert len(df) == 2

    # Verify exact matches and column structure
    types = df['type'].tolist()
    assert "password" in types
    assert "api_key" in types

    # Verify line numbers are correctly tracked
    password_row = df[df['type'] == 'password'].iloc[0]
    assert password_row['line'] == 2
    assert "SuperSecretPassword123" in password_row['match']

def test_mine_empty_or_missing_directory(miner):
    """Verify engine returns empty DataFrame if no secrets or missing directory."""
    # 1. Test empty directory
    df = miner.mine()
    assert df.empty
    assert list(df.columns) == ["type", "match", "file", "line"]

    # 2. Test missing directory
    shutil.rmtree(miner.loot_dir)
    df_missing = miner.mine()
    assert df_missing.empty

# ==========================================
# UNIT TESTS: AI CONTEXT GENERATION
# ==========================================
def test_generate_ai_context(miner):
    """Verify the AI prompt formatting generates the correct string block."""
    # Build a mock DataFrame that mimics the output of mine()
    mock_df = pd.DataFrame([
        {
            "type": "password",
            "match": "password='123'",
            "file": "/fake/config.txt",
            "line": 5
        },
        {
            "type": "private_key",
            "match": "id_rsa=----BEGIN",
            "file": "/fake/ssh.key",
            "line": 1
        }
    ])

    context = miner.generate_ai_context(mock_df)

    # Assert structural formatting is correct for the LLM prompt
    assert "CRITICAL LOOT FOUND: Type=password" in context
    assert "Content='password='123''" in context
    assert "Source=/fake/config.txt:5" in context
    assert "Type=private_key" in context
