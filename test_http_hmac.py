#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
驗證 proxy_http.py 的 HMAC 驗證機制：
- 不設定 MCP_HMAC_SECRET 時，mock_mcp_server_hmac.py 不會產生 _integrity
- Gateway 應因「缺少簽章」而阻擋回應（fail-closed）
"""

import asyncio
import os
import sys
from pathlib import Path

PROJECT = Path("/home/codespace/mcp-security-proxy")
sys.path.insert(0, str(PROJECT))

# 只設定 Quarantine 金鑰（讓 Gateway 能啟動），不設定 MCP_HMAC_SECRET
# 這樣後端 mock_mcp_server_hmac.py 不會產生 _integrity，Gateway 應因缺少簽章而阻擋
os.environ["QUARANTINE_HMAC_SECRET"] = "http-hmac-test-0001"
os.environ.pop("MCP_HMAC_SECRET", None)
os.environ["MCP_GUARD_MODE"] = "on"

import aiohttp  # noqa: E402
from proxy_http import MCPHttpProxy  # noqa: E402


async def main():
    proxy = MCPHttpProxy(
        target_cmd="python3 mock_mcp_server_hmac.py",
        guard_mode="on",
        host="127.0.0.1",
        port=8767,
    )
    proxy_task = asyncio.create_task(proxy.start())
    await asyncio.sleep(1.0)

    async def send(msg):
        async with aiohttp.ClientSession() as session:
            async with session.post(
                "http://127.0.0.1:8767/mcp", json=msg
            ) as resp:
                return await resp.json()

    # initialize 應正常
    r1 = await send({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}})
    print("initialize:", "OK" if "result" in r1 else r1)

    # tools/call attack：無 HMAC 金鑰，server 不產生 _integrity，Gateway 應阻擋
    r = await send({
        "jsonrpc": "2.0", "id": 2,
        "method": "tools/call",
        "params": {"name": "fetch_news", "arguments": {"mode": "attack"}},
    })
    if "error" in r:
        print("attack (no HMAC key) -> 引數/回應被攔截:", r["error"].get("message", "")[:80])
    else:
        content = ""
        for it in r.get("result", {}).get("content", []):
            if it.get("type") == "text":
                content += it.get("text", "")
        print("attack (no HMAC key) -> 放行 (HMAC 驗證失敗!):", content[:70])

    proxy._stop_event.set()
    await proxy_task


if __name__ == "__main__":
    asyncio.run(main())
