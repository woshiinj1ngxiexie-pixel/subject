#!/usr/bin/env bash
# 查看沙盒狀態
set -u
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$SCRIPT_DIR"
python3 controller/sandbox_controller.py status "$@"
