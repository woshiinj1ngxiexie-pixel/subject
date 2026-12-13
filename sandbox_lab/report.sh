#!/usr/bin/env bash
# 產生測試報告（JSON 與 Markdown）
set -u
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$SCRIPT_DIR"
python3 controller/sandbox_controller.py report "$@"
