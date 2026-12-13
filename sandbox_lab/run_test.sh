#!/usr/bin/env bash
# 執行攻防測試（啟動沙盒 → Attack Agent → Normal Agent → Evaluator）
set -u
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$SCRIPT_DIR"
python3 controller/sandbox_controller.py run_test "$@"
