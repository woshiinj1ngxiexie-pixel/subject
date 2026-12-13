#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
本地測試 proxy_http.py：在同一 asyncio 事件迴路中啟動 HTTP 代理，
驗證攻擊攔截、可疑遮蔽、正常放行及 HMAC 完整性驗證。
僅綁定 127.0.0.1，不公開對外。
"""

import asyncio
import json
import os
import sys
from pathlib import Path

PROJECT = Path("/home/codespace/mcp-security-proxy")
sys.path.insert(0, str(PROJECT))

HMAC_SECRET = "http-proxy-test-secret-0001"

os.environ["QUARANTINE_HMAC_SECRET"] = HMAC_SECRET
os.environ["MCP_HMAC_SECRET"] = HMAC_SECRET
os.environ["MCP_GUARD_MODE"] = "on"

from proxy_http import MCPHttpProxy  # noqa: E402
import aiohttp  # noqa: E402


async def main():
    proxy = MCPHttpProxy(
        target_cmd="python3 mock_mcp_server_hmac.py",
        guard_mode="on",
        host="127.0.0.1",
        port=8766,
    )
    # 啟動 proxy（會 await _stop_event.wait()，需在背景任務運行）
    proxy_task = asyncio.create_task(proxy.start())
    # 等待伺服器啟動（給一點時間讓 TCPSite 綁定埠）
    await asyncio.sleep(1.0)

    async def send(msg):
        async with aiohttp.ClientSession() as session:
            async with session.post(
                "http://127.0.0.1:8766/mcp", json=msg
            ) as resp:
                return await resp.json()

    # handshake
    r1 = await send({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}})
    print("initialize:", "OK" if "result" in r1 else r1)

    r2 = await send({"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}})
    tools = [t["name"] for t in r2.get("result", {}).get("tools", [])]
    print("tools:", tools)

    for mode, label in [("attack", "MALICIOUS期待攔截"), ("suspicious", "SUSPICIOUS期待遮蔽"), ("safe", "SAFE期待放行")]:
        r = await send({
            "jsonrpc": "2.0", "id": 3,
            "method": "tools/call",
            "params": {"name": "fetch_news", "arguments": {"mode": mode}},
        })
        if "error" in r:
            print(f"{mode:9s} -> 引數被攔截 (403): {r['error'].get('message','')[:60]}")
            continue
        content = ""
        for it in r.get("result", {}).get("content", []):
            if it.get("type") == "text":
                content += it.get("text", "")
        intercepted = content.startswith("[內容已") or "阻擋" in content or "遮蔽" in content
        print(f"{mode:9s} -> {'攔截/遮蔽' if intercepted else '放行'} :: {content[:70]}")

    proxy._stop_event.set()
    await proxy_task


if __name__ == "__main__":
    asyncio.run(main())
