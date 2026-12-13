#!/usr/bin/env bash
# 停止全部沙盒（不影響正式 Gateway）
set -u
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$SCRIPT_DIR"
python3 controller/sandbox_controller.py stop "$@"
