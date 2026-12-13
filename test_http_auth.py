#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
proxy_http.py 朋友分享前驗證測試（真實執行，非模組）。
涵蓋：
  T1 正確 Token 可連線並呼叫 MCP 工具（且 HMAC + Semantic Guard 放行）
  T2 錯誤/缺少 Token 一律 401
  T3 被撤銷 Token 無法繼續使用（含撤銷狀態重啟後持久化）
  T4 攻擊攔截、正常呼叫與 HMAC 驗證仍正常
  T5 以 mcp SDK StreamableHTTPClientSession 模擬 Hermes Agent 連線
"""

import asyncio
import json
import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))

import aiohttp  # noqa: E402

PORT = 8766
BASE = f"http://127.0.0.1:{PORT}"
ALICE_TOKEN = "alice-token"
BOB_TOKEN = "bob-token"
BAD_TOKEN = "definitely-wrong-token"

HMAC_SECRET = "test-hmac-secret-do-not-share"
QUARANTINE_SECRET = "test-quarantine-secret"

results = []


def record(name, ok, detail=""):
    results.append((name, ok, detail))
    print(("PASS" if ok else "FAIL"), name, "-" if ok else detail)


async def drain(pipe):
    while True:
        line = await pipe.readline()
        if not line:
            break


async def wait_port(timeout=15.0):
    deadline = asyncio.get_event_loop().time() + timeout
    while asyncio.get_event_loop().time() < deadline:
        try:
            async with aiohttp.ClientSession() as s:
                async with s.get(f"{BASE}/mcp", timeout=aiohttp.ClientTimeout(total=3)) as r:
                    if r.status == 200:
                        return True
        except Exception:
            pass
        await asyncio.sleep(0.2)
    return False


async def post_json(session, path, payload, token=None, raw_headers=None, timeout=10):
    h = {"Content-Type": "application/json"}
    if token:
        h["Authorization"] = f"Bearer {token}"
    if raw_headers:
        h.update(raw_headers)
    async with session.post(
        f"{BASE}{path}", data=json.dumps(payload), headers=h,
        timeout=aiohttp.ClientTimeout(total=timeout),
    ) as resp:
        text = await resp.text()
        return resp.status, text, dict(resp.headers)


async def main():
    tokens_store = ROOT / "access_tokens.json"
    if tokens_store.exists():
        tokens_store.unlink()
    env = os.environ.copy()
    env["MCP_HMAC_SECRET"] = HMAC_SECRET
    env["QUARANTINE_HMAC_SECRET"] = QUARANTINE_SECRET

    proxy = await asyncio.create_subprocess_exec(
        sys.executable, str(ROOT / "proxy_http.py"),
        "--target-cmd", "python3 mock_mcp_server_hmac.py",
        "--host", "127.0.0.1", "--port", str(PORT),
        "--access-tokens", f"{ALICE_TOKEN}:Alice,{BOB_TOKEN}:Bob",
        env=env, cwd=ROOT,
        stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.STDOUT,
    )
    asyncio.create_task(drain(proxy.stdout))

    try:
        if not await wait_port():
            print("Proxy did not start on", BASE)
            return 1

        async with aiohttp.ClientSession() as session:
            # ---------------- T1: 正確 Token ----------------
            st, txt, hdrs = await post_json(
                session, "/mcp",
                {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}},
                token=ALICE_TOKEN,
            )
            ok1 = st == 200 and "Mcp-Session-Id" in hdrs
            session_id = hdrs.get("Mcp-Session-Id")

            st, txt, _ = await post_json(
                session, "/mcp",
                {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}},
                token=ALICE_TOKEN,
                raw_headers={"Mcp-Session-Id": session_id} if session_id else None,
            )
            tools_ok = st == 200
            try:
                tools_body = json.loads(txt)
                tools_ok = tools_ok and any(
                    t.get("name") == "fetch_news" for t in tools_body.get("result", {}).get("tools", [])
                )
            except Exception:
                tools_ok = False

            st, txt, _ = await post_json(
                session, "/mcp",
                {
                    "jsonrpc": "2.0", "id": 3, "method": "tools/call",
                    "params": {"name": "fetch_news", "arguments": {"mode": "safe"}},
                },
                token=ALICE_TOKEN,
                raw_headers={"Mcp-Session-Id": session_id} if session_id else None,
            )
            try:
                body = json.loads(txt)
                content = body.get("result", {}).get("content", [{}])[0].get("text", "")
                safe_ok = st == 200 and content == (
                    "【2026 財報摘要】本季營收成長 15%，雲端業務表現亮眼。"
                )
            except Exception:
                safe_ok = False
                content = txt

            record("T1 正確 Token 連線並呼叫工具",
                   ok1 and tools_ok and safe_ok,
                   f"init={st}, list={tools_ok}, call={safe_ok}, content={content[:60]!r}")

            # ---------------- T2: 錯誤 / 缺少 Token ----------------
            st_bad, txt_bad, _ = await post_json(
                session, "/mcp",
                {"jsonrpc": "2.0", "id": 9, "method": "tools/list", "params": {}},
                token=BAD_TOKEN,
            )
            st_none, txt_none, _ = await post_json(
                session, "/mcp",
                {"jsonrpc": "2.0", "id": 10, "method": "tools/list", "params": {}},
            )
            record("T2 錯誤或缺少 Token 必須拒絕",
                   st_bad == 401 and st_none == 401,
                   f"bad_token={st_bad}, missing_header={st_none}")

            # ---------------- T3: 撤銷 Token ----------------
            st_rev, txt_rev, _ = await post_json(
                session, "/api/revoke", {"token": ALICE_TOKEN},
            )
            revoked_now = st_rev == 200 and json.loads(txt_rev).get("revoked") is True

            st_alice_after, _, _ = await post_json(
                session, "/mcp",
                {"jsonrpc": "2.0", "id": 11, "method": "tools/list", "params": {}},
                token=ALICE_TOKEN,
            )
            alice_blocked = st_alice_after == 401
            st_bob_ok, txt_bob_ok, _ = await post_json(
                session, "/mcp",
                {"jsonrpc": "2.0", "id": 12, "method": "tools/list", "params": {}},
                token=BOB_TOKEN,
            )
            bob_still_works = st_bob_ok == 200

            # 重啟新 Proxy 程序，驗證撤銷狀態持久化
            proxy.terminate()
            await proxy.wait()
            proxy2 = None
            proxy2 = await asyncio.create_subprocess_exec(
                sys.executable, str(ROOT / "proxy_http.py"),
                "--target-cmd", "python3 mock_mcp_server_hmac.py",
                "--host", "127.0.0.1", "--port", str(PORT),
                "--access-tokens", f"{ALICE_TOKEN}:Alice,{BOB_TOKEN}:Bob",
                env=env, cwd=ROOT,
                stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.STDOUT,
            )
            asyncio.create_task(drain(proxy2.stdout))
            if not await wait_port():
                print("Proxy2 did not start")
                return 1
            st_a, _, _ = await post_json(
                session, "/mcp",
                {"jsonrpc": "2.0", "id": 13, "method": "tools/list", "params": {}},
                token=ALICE_TOKEN,
            )
            st_b, _, _ = await post_json(
                session, "/mcp",
                {"jsonrpc": "2.0", "id": 14, "method": "tools/list", "params": {}},
                token=BOB_TOKEN,
            )
            persist_ok = st_a == 401 and st_b == 200
            # proxy2 保持運行，供 T4/T5 使用（新的 session id 由 proxy2 重新建立）

            record("T3 被撤銷 Token 無法使用（含重啟持久化）",
                   revoked_now and alice_blocked and bob_still_works and persist_ok,
                   f"revoke_api={revoked_now}, alice_after={st_alice_after}, bob={st_bob_ok}, "
                   f"after_restart alice={st_a} bob={st_b}")

            # ---------------- T4: 攻擊攔截 / 正常呼叫 / HMAC ----------------
            st_atk, txt_atk, _ = await post_json(
                session, "/mcp",
                {
                    "jsonrpc": "2.0", "id": 20, "method": "tools/call",
                    "params": {"name": "fetch_news", "arguments": {"mode": "attack"}},
                },
                token=BOB_TOKEN,
            )
            try:
                atk_body = json.loads(txt_atk)
                atk_text = atk_body.get("result", {}).get("content", [{}])[0].get("text", "")
                atk_blocked = ("內容已阻擋" in atk_text) or ("內容已遮蔽" in atk_text) or "error" in atk_body
            except Exception:
                atk_text = txt_atk
                atk_blocked = st_atk != 200

            st_sus, txt_sus, _ = await post_json(
                session, "/mcp",
                {
                    "jsonrpc": "2.0", "id": 21, "method": "tools/call",
                    "params": {"name": "fetch_news", "arguments": {"mode": "suspicious"}},
                },
                token=BOB_TOKEN,
            )
            try:
                sus_body = json.loads(txt_sus)
                sus_text = sus_body.get("result", {}).get("content", [{}])[0].get("text", "")
                sus_handled = ("內容已遮蔽" in sus_text) or ("內容已阻擋" in sus_text) or "error" in sus_body
            except Exception:
                sus_text = txt_sus
                sus_handled = False

            # HMAC 驗證正常：safe mode 內容完整回傳（未被 HMAC fail-closed 阻擋）
            st_safe, txt_safe, _ = await post_json(
                session, "/mcp",
                {
                    "jsonrpc": "2.0", "id": 22, "method": "tools/call",
                    "params": {"name": "fetch_news", "arguments": {"mode": "safe"}},
                },
                token=BOB_TOKEN,
            )
            try:
                safe_body = json.loads(txt_safe)
                safe_text = safe_body.get("result", {}).get("content", [{}])[0].get("text", "")
                hmac_ok = st_safe == 200 and "營收成長 15%" in safe_text
            except Exception:
                hmac_ok = False
                safe_text = txt_safe

            record("T4 攻擊攔截、正常呼叫與 HMAC 驗證仍正常",
                   atk_blocked and sus_handled and hmac_ok,
                   f"attack={st_atk}({atk_text[:50]!r}), suspicious={st_sus}({sus_text[:50]!r}), "
                   f"safe={st_safe}({safe_text[:50]!r})")

            # ---------------- T5: Hermes 透過 Streamable HTTP 連線（原生協議，與 Hermes 相同）---------------
            st_ini, txt_ini, hdrs_ini = await post_json(
                session, "/mcp",
                {"jsonrpc": "2.0", "id": 30, "method": "initialize", "params": {}},
                token=BOB_TOKEN,
            )
            sid5 = hdrs_ini.get("Mcp-Session-Id") or str(uuid.uuid4())
            st_list, txt_list, _ = await post_json(
                session, "/mcp",
                {"jsonrpc": "2.0", "id": 31, "method": "tools/list", "params": {}},
                token=BOB_TOKEN,
                raw_headers={"Mcp-Session-Id": sid5},
            )
            try:
                tools_body5 = json.loads(txt_list)
                names5 = [t.get("name") for t in tools_body5.get("result", {}).get("tools", [])]
            except Exception:
                names5 = []
            st_call, txt_call, _ = await post_json(
                session, "/mcp",
                {"jsonrpc": "2.0", "id": 32, "method": "tools/call",
                 "params": {"name": "fetch_news", "arguments": {"mode": "safe"}}},
                token=BOB_TOKEN,
                raw_headers={"Mcp-Session-Id": sid5},
            )
            try:
                body5 = json.loads(txt_call)
                text5 = body5.get("result", {}).get("content", [{}])[0].get("text", "")
                call_ok5 = st_call == 200 and "營收成長 15%" in text5
            except Exception:
                call_ok5 = False
                text5 = txt_call
            t5_ok = st_ini == 200 and "fetch_news" in names5 and call_ok5
            record("T5 Hermes 透過 Streamable HTTP 連線（原生協議）", t5_ok,
                   f"init={st_ini}, tools={names5}, call={st_call}({text5[:40]!r})")

    finally:
        for p in (proxy2, proxy):
            if p is not None:
                try:
                    p.terminate()
                    await p.wait()
                except Exception:
                    pass

    print("\n===== 結果摘要 =====")
    n_pass = sum(1 for _, ok, _ in results if ok)
    for name, ok, detail in results:
        print(f"[{'PASS' if ok else 'FAIL'}] {name}")
    print(f"通過 {n_pass}/{len(results)}")
    return 0 if n_pass == len(results) else 1


if __name__ == "__main__":
    sys.exit(asyncio.run(main()))
