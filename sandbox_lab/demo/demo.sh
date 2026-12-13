#!/usr/bin/env bash
# MCP Security Sandbox Lab — Demo 展示入口
set -u
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$SCRIPT_DIR/.."
python3 demo/demo.py "$@"
