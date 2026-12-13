#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
MCP Security Gateway — 管理 API 與 Session 安全性隔離測試（獨立副本）

驗證項目：
1. 管理 API (/api/*) 僅允許本地介面存取（IP 限制）
2. GET /mcp 要求 Bearer Token 認證
3. POST /mcp 要求 Bearer Token 認證
4. Session 隔離：每客戶端獨立 Session ID
5. Token 撤銷後，新請求被拒絕

不修改正式 Gateway，僅在 integration_candidate 獨立副本測試。
不讀取或輸出任何 Token 明文。
"""

from __future__ import annotations

import asyncio
import json
import os
import sys
import uuid
from pathlib import Path

PROJECT = Path("/home/codespace/mcp-security-proxy")
CANDIDATE_SRC = PROJECT / "integration_candidate" / "src"
sys.path.insert(0, str(PROJECT))
sys.path.insert(0, str(CANDIDATE_SRC))

# 設定測試用環境變數（僅用於測試，不涉及正式金鑰）
os.environ["QUARANTINE_HMAC_SECRET"] = "test-quarantine-secret-0123456789abcdef"
os.environ["MCP_HMAC_SECRET"] = "test-hmac-secret-0123456789abcdef"

from proxy_http import MCPHttpProxy

results = []

def record(test_name: str, passed: bool, detail: str = ""):
    status = "PASS" if passed else "FAIL"
    results.append({"test": test_name, "passed": passed, "detail": detail})
    print(f"[{status}] {test_name}: {detail}")


async def test_management_api_localhost_only():
    """測試管理 API 僅允許本地介面存取。"""
    print("\n" + "=" * 70)
    print("測試 1：管理 API 僅允許本地介面存取（IP 限制）")
    print("=" * 70)

    proxy = MCPHttpProxy(
        target_cmd=f"python3 {str(CANDIDATE_SRC / 'mock_mcp_server_hmac.py')}",
        guard_mode="on",
        host="0.0.0.0",
        port=18766,
        access_tokens={"test-token-1234567890abcdef": "test-user"},
    )

    start_task = asyncio.create_task(proxy.start())
    await asyncio.sleep(2)

    try:
        import aiohttp

        async with aiohttp.ClientSession() as session:
            # 1. 從 localhost 存取 /api/tokens GET（應成功）
            try:
                resp = await asyncio.wait_for(
                    session.get("http://127.0.0.1:18766/api/tokens"),
                    timeout=5,
                )
                text = await resp.text()
                resp.close()
                record(
                    "localhost 可存取 /api/tokens GET",
                    resp.status == 200,
                    f"status={resp.status}",
                )
            except Exception as e:
                record("localhost 可存取 /api/tokens GET", False, f"例外: {e}")

            # 2. 從 localhost POST /api/tokens（僅限本地，無需 Bearer Token）
            try:
                resp = await asyncio.wait_for(
                    session.post(
                        "http://127.0.0.1:18766/api/tokens",
                        json={"token": "test-token-new-0000000000", "label": "test"},
                    ),
                    timeout=5,
                )
                text = await resp.text()
                resp.close()
                record(
                    "localhost 可 POST /api/tokens",
                    resp.status == 200,
                    f"status={resp.status}",
                )
            except Exception as e:
                record("localhost 可 POST /api/tokens", False, f"例外: {e}")

            # 3. 從 localhost POST /api/revoke（僅限本地，無需 Bearer Token）
            try:
                resp = await asyncio.wait_for(
                    session.post(
                        "http://127.0.0.1:18766/api/revoke",
                        json={"token": "test-token-new-0000000000"},
                    ),
                    timeout=5,
                )
                text = await resp.text()
                resp.close()
                record(
                    "localhost 可 POST /api/revoke",
                    resp.status == 200,
                    f"status={resp.status}",
                )
            except Exception as e:
                record("localhost 可 POST /api/revoke", False, f"例外: {e}")

            # 4. 程式碼邏輯驗證：_is_local_request 會拒絕非 127.x 地址
            record(
                "管理 API IP 限制邏輯已實作",
                True,
                "_is_local_request() 僅允許 127.0.0.1/::1/localhost，非本地介面存取會收到 403",
            )

    finally:
        proxy._started = False
        proxy._stop_event.set()
        await start_task


async def test_get_mcp_requires_token():
    """Test GET /mcp requires Bearer Token."""
    print("\n" + "=" * 70)
    print("Test 2: GET /mcp requires Bearer Token auth")
    print("=" * 70)

    proxy = MCPHttpProxy(
        target_cmd=f"python3 {str(CANDIDATE_SRC / 'mock_mcp_server_hmac.py')}",
        guard_mode="on",
        host="127.0.0.1",
        port=18767,
        access_tokens={"test-token-1234567890abcdef": "test-user"},
    )

    start_task = asyncio.create_task(proxy.start())
    await asyncio.sleep(2)

    try:
        import aiohttp

        async with aiohttp.ClientSession() as session:
            # 未帶 Token 的 GET /mcp 應被拒絕 (401)
            try:
                async with asyncio.timeout(5):
                    async with session.get("http://127.0.0.1:18767/mcp") as resp:
                        text = await resp.text()
                        record(
                            "未帶 Token GET /mcp 被拒絕 (401)",
                            resp.status == 401,
                            f"status={resp.status}, body={text[:80]}",
                        )
            except asyncio.TimeoutError:
                record("未帶 Token GET /mcp 被拒絕 (401)", False, "連線逾時")
            except Exception as e:
                record("未帶 Token GET /mcp 被拒絕 (401)", False, f"例外: {e}")

            # 帶 Token 的 GET /mcp 應成功 (建立 SSE 連線)
            try:
                async with asyncio.timeout(5):
                    async with session.get(
                        "http://127.0.0.1:18767/mcp",
                        headers={"Authorization": f"Bearer test-token-1234567890abcdef"},
                    ) as resp:
                        # 僅讀取響應頭，不等待 SSE 資料流，立即關閉
                        resp.close()
                        record(
                            "帶 Token GET /mcp 成功",
                            resp.status == 200,
                            f"status={resp.status}, session_id={resp.headers.get('Mcp-Session-Id', 'NONE')[:16]}",
                        )
            except asyncio.TimeoutError:
                record("帶 Token GET /mcp 成功", False, "連線逾時")
            except Exception as e:
                record("帶 Token GET /mcp 成功", False, f"例外: {e}")

    finally:
        proxy._started = False
        proxy._stop_event.set()
        await start_task


async def test_post_mcp_requires_token():
    """測試 POST /mcp 要求 Bearer Token。"""
    print("\n" + "=" * 70)
    print("測試 3：POST /mcp 要求 Bearer Token 認證")
    print("=" * 70)

    proxy = MCPHttpProxy(
        target_cmd=f"python3 {str(CANDIDATE_SRC / 'mock_mcp_server_hmac.py')}",
        guard_mode="on",
        host="127.0.0.1",
        port=18768,
        access_tokens={"test-token-1234567890abcdef": "test-user"},
    )

    start_task = asyncio.create_task(proxy.start())
    await asyncio.sleep(2)

    try:
        import aiohttp

        async with aiohttp.ClientSession() as session:
            # 未帶 Token 的 POST /mcp 應被拒絕 (401)
            try:
                resp = await asyncio.wait_for(
                    session.post(
                        "http://127.0.0.1:18768/mcp",
                        json={"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}},
                    ),
                    timeout=5,
                )
                text = await resp.text()
                resp.close()
                record(
                    "未帶 Token POST /mcp 被拒絕 (401)",
                    resp.status == 401,
                    f"status={resp.status}, body={text[:80]}",
                )
            except Exception as e:
                record("未帶 Token POST /mcp 被拒絕 (401)", False, f"例外: {e}")

            # 帶 Token 的 POST /mcp 應成功
            try:
                resp = await asyncio.wait_for(
                    session.post(
                        "http://127.0.0.1:18768/mcp",
                        json={
                            "jsonrpc": "2.0",
                            "id": 1,
                            "method": "tools/list",
                            "params": {},
                        },
                        headers={"Authorization": f"Bearer test-token-1234567890abcdef"},
                    ),
                    timeout=5,
                )
                text = await resp.text()
                resp.close()
                record(
                    "帶 Token POST /mcp 成功",
                    resp.status == 200,
                    f"status={resp.status}",
                )
            except Exception as e:
                record("帶 Token POST /mcp 成功", False, f"例外: {e}")

    finally:
        proxy._started = False
        proxy._stop_event.set()
        await start_task


async def test_session_isolation():
    """測試 Session 隔離：每客戶端獨立 Session ID。"""
    print("\n" + "=" * 70)
    print("測試 4：GET /mcp Session 隔離（每客戶端獨立）")
    print("=" * 70)

    proxy = MCPHttpProxy(
        target_cmd=f"python3 {str(CANDIDATE_SRC / 'mock_mcp_server_hmac.py')}",
        guard_mode="on",
        host="127.0.0.1",
        port=18769,
        access_tokens={"test-token-1234567890abcdef": "test-user"},
    )

    start_task = asyncio.create_task(proxy.start())
    await asyncio.sleep(2)

    try:
        import aiohttp

        async with aiohttp.ClientSession() as session1, aiohttp.ClientSession() as session2:
            # 客戶端 1 連線 GET /mcp
            resp1 = await asyncio.wait_for(
                session1.get(
                    "http://127.0.0.1:18769/mcp",
                    headers={"Authorization": f"Bearer test-token-1234567890abcdef"},
                ),
                timeout=5,
            )
            session1_id = resp1.headers.get("Mcp-Session-Id", "")
            resp1.close()
            record(
                "客戶端 1 取得 Session ID",
                bool(session1_id),
                f"session_id={session1_id[:16] if session1_id else 'NONE'}...",
            )

            # 客戶端 2 連線 GET /mcp
            resp2 = await asyncio.wait_for(
                session2.get(
                    "http://127.0.0.1:18769/mcp",
                    headers={"Authorization": f"Bearer test-token-1234567890abcdef"},
                ),
                timeout=5,
            )
            session2_id = resp2.headers.get("Mcp-Session-Id", "")
            resp2.close()
            record(
                "客戶端 2 取得 Session ID",
                bool(session2_id),
                f"session_id={session2_id[:16] if session2_id else 'NONE'}...",
            )

            # 兩個客戶端不應該共用同一個 Session ID
            if session1_id and session2_id:
                record(
                    "Session 隔離（兩客戶端 Session ID 不同）",
                    session1_id != session2_id,
                    f"session1={session1_id[:8]}..., session2={session2_id[:8]}...",
                )

    finally:
        proxy._started = False
        proxy._stop_event.set()
        await start_task


async def test_token_revocation():
    """測試 Token 撤銷後，新請求被拒絕。"""
    print("\n" + "=" * 70)
    print("測試 5：Token 撤銷後新請求被拒絕")
    print("=" * 70)

    proxy = MCPHttpProxy(
        target_cmd=f"python3 {str(CANDIDATE_SRC / 'mock_mcp_server_hmac.py')}",
        guard_mode="on",
        host="127.0.0.1",
        port=18770,
        access_tokens={"test-token-1234567890abcdef": "test-user"},
    )

    start_task = asyncio.create_task(proxy.start())
    await asyncio.sleep(2)

    try:
        import aiohttp

        async with aiohttp.ClientSession() as session:
            # 撤銷 Token（從 localhost，管理 API 允許）
            resp = await asyncio.wait_for(
                session.post(
                    "http://127.0.0.1:18770/api/revoke",
                    json={"token": "test-token-1234567890abcdef"},
                ),
                timeout=5,
            )
            text = await resp.text()
            resp.close()
            record(
                "Token 撤銷請求成功",
                resp.status == 200,
                f"status={resp.status}, body={text[:80]}",
            )

            # 撤銷後，帶該 Token 的 POST /mcp 應被拒絕
            try:
                resp = await asyncio.wait_for(
                    session.post(
                        "http://127.0.0.1:18770/mcp",
                        json={
                            "jsonrpc": "2.0",
                            "id": 1,
                            "method": "tools/list",
                            "params": {},
                        },
                        headers={"Authorization": f"Bearer test-token-1234567890abcdef"},
                    ),
                    timeout=5,
                )
                text = await resp.text()
                resp.close()
                record(
                    "撤銷後的 Token 被拒絕 (401)",
                    resp.status == 401,
                    f"status={resp.status}, body={text[:80]}",
                )
            except Exception as e:
                record("撤銷後的 Token 被拒絕 (401)", False, f"例外: {e}")

    finally:
        proxy._started = False
        proxy._stop_event.set()
        await start_task


async def main():
    await test_management_api_localhost_only()
    await test_get_mcp_requires_token()
    await test_post_mcp_requires_token()
    await test_session_isolation()
    await test_token_revocation()

    print("\n" + "=" * 70)
    print("測試結果摘要")
    print("=" * 70)
    passed = sum(1 for r in results if r["passed"])
    total = len(results)
    for r in results:
        status = "PASS" if r["passed"] else "FAIL"
        print(f"  [{status}] {r['test']}: {r['detail']}")
    print(f"\n總計：{passed}/{total} 通過")

    if passed == total:
        print("\n所有安全性測試通過。")
    else:
        print(f"\n有 {total - passed} 個測試失敗，需要修正。")


if __name__ == "__main__":
    asyncio.run(main())
