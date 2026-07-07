#!/usr/bin/env python3
"""
tests/conftest.py - Shared Pytest configuration and path setup.

Centralizes sys.path manipulation so every test file stays clean.
Both the `src/` package tree and the `scripts/` directory are importable
from any test without any boilerplate.
"""
import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT / "src"))
sys.path.insert(0, str(PROJECT_ROOT / "scripts"))
