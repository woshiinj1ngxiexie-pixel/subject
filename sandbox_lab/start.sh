#!/usr/bin/env bash
# 啟動全部沙盒（MCP Security Sandbox Lab）
set -u
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$SCRIPT_DIR"
python3 controller/sandbox_controller.py start "$@"
