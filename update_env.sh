#!/bin/bash
# update_env.sh - Red Team Environment Refresh Script
# Keeps Nmap scripts, Nuclei templates, Python deps, and Ollama models current.

set -euo pipefail

# ==============================================================================
# CONFIGURABLE MODEL NAMES
# Keep these in sync with setup.sh and src/red_audit/registry.py
# ==============================================================================
OLLAMA_PASSIVE_MODEL="phi:latest"
OLLAMA_TACTICAL_MODEL="xploiter/pentester:v2"               # Fast per-module tactical summaries
OLLAMA_STRATEGIC_MODEL="xploiter/pentester:latest"          # Full engagement Executive Summary
OLLAMA_AUDIT_MODEL="hf.co/BugTraceAI/BugTraceAI-CORE-Pro"   # Used by scripts/ai_code_auditor.py

# ==============================================================================

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_ROOT="$SCRIPT_DIR"
echo -e "\e[1;34m[*] Starting Red Audit environment update...\e[0m"

# 1. Nmap NSE Scripts
echo -e "\e[1;33m[*] Updating Nmap NSE scripts...\e[0m"
sudo nmap --script-updatedb

# 2. Nuclei Engine & Templates
echo -e "\e[1;33m[*] Updating Nuclei binary and templates...\e[0m"
if command -v nuclei &> /dev/null; then
    sudo nuclei -update || echo "[!] Nuclei binary update failed. Continuing."
    sudo nuclei -update-templates || echo "[!] Template update failed. Run manually: nuclei -update-templates"
else
    echo "[!] Nuclei not found in PATH. Skipping. Run setup.sh to install."
fi

# 3. Python Dependencies
if command -v uv &>/dev/null; then
    echo -e "\e[1;33m[*] Updating Python dependencies via uv...\e[0m"
    cd "$PROJECT_ROOT"
    uv sync
else
    echo "[!] uv not found. Run setup.sh first to bootstrap the environment."
    exit 1
fi

# 4. Ollama Models
echo -e "\e[1;33m[*] Updating Ollama model: $OLLAMA_PASSIVE_MODEL...\e[0m"
ollama pull "$OLLAMA_PASSIVE_MODEL"

echo -e "\e[1;33m[*] Updating Ollama model: $OLLAMA_TACTICAL_MODEL...\e[0m"
ollama pull "$OLLAMA_TACTICAL_MODEL"

echo -e "\e[1;33m[*] Updating Ollama model: $OLLAMA_STRATEGIC_MODEL...\e[0m"
ollama pull "$OLLAMA_STRATEGIC_MODEL"

echo -e "\e[1;33m[*] Updating Ollama model: $OLLAMA_AUDIT_MODEL...\e[0m"
ollama pull "$OLLAMA_AUDIT_MODEL"

# 5. CISA Vulnrichment
VULNRICH_DIR="/opt/vulnrichment"
echo -e "\e[1;33m[*] Updating CISA Vulnrichment database...\e[0m"
if [ -d "$VULNRICH_DIR/.git" ]; then
    sudo git -C "$VULNRICH_DIR" pull --ff-only
    echo "[+] Vulnrichment updated."
else
    echo "[*] Vulnrichment not found. Cloning fresh copy to $VULNRICH_DIR..."
    sudo git clone --depth=1 https://github.com/cisagov/vulnrichment.git "$VULNRICH_DIR"
    echo "[+] Vulnrichment cloned."
fi

# 6. Done
echo -e "\e[1;32m[+] All tools updated. The implant is ready for deployment.\e[0m"
