#!/usr/bin/env python3
"""Hermes MCP Gateway 安全啟動程序。

從 ~/.hermes/.env 讀取 MCP_HMAC_SECRET，並作為環境變數傳遞給
proxy_stdio.py，確保 Gateway、Proxy 和 MCP Server 三層取得相同的
共享金鑰。不將金鑰明文寫入 config.yaml 或程式碼中。

啟動順序：
  Hermes -> wrapper script -> proxy_stdio.py -> mock_mcp_server_hmac.py
每一層都繼承相同的 MCP_HMAC_SECRET 環境變數。
"""

from __future__ import annotations

import os
import sys
from pathlib import Path

ENV_FILE = Path.home() / ".hermes" / ".env"
PROXY_STDIO = Path("/home/codespace/mcp-security-proxy/proxy_stdio.py")
CONFIG_FILE = Path("/home/codespace/mcp-security-proxy/mcp_gateway.yaml")


def load_env_file(env_path: Path) -> dict[str, str]:
    """從 .env 檔案讀取環境變數（不輸出任何值）。"""
    env_vars: dict[str, str] = {}
    if not env_path.exists():
        return env_vars
    for line in env_path.read_text(encoding="utf-8").splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#") or "=" not in stripped:
            continue
        key, _, value = stripped.partition("=")
        key = key.strip()
        value = value.strip().strip('"').strip("'")
        if key:
            env_vars[key] = value
    return env_vars


def main() -> int:
    # 從 ~/.hermes/.env 讀取 MCP_HMAC_SECRET
    env_vars = load_env_file(ENV_FILE)
    hmac_secret = env_vars.get("MCP_HMAC_SECRET", "")
    if not hmac_secret:
        print("錯誤：未在 ~/.hermes/.env 找到 MCP_HMAC_SECRET", file=sys.stderr)
        return 1

    # 僅設定必要的環境變數
    os.environ["MCP_HMAC_SECRET"] = hmac_secret
    os.environ["MCP_GUARD_MODE"] = "on"

    # 執行原本的 proxy_stdio.py，子程序繼承完整環境變數
    args = [sys.executable, str(PROXY_STDIO), "--config", str(CONFIG_FILE)]
    os.execv(sys.executable, args)

    return 0


if __name__ == "__main__":
    sys.exit(main())
