#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Stage 6: HMAC-SHA-256 完整性攻擊測試
單元測試 + Gateway 直接呼叫測試 + 整合測試（真實 MCP 伺服器 → proxy_stdio._apply_guard）
結果存入 results/stage6_hmac_integrity/

不讀取也不輸出 ~/.hermes/.env 中的 MCP_HMAC_SECRET。
使用獨立測試金鑰，不修改任何原始檔案，不覆蓋原有實驗結果。
"""

from __future__ import annotations

import asyncio
import json
import os
import sys
from datetime import datetime, timezone
from pathlib import Path

PROJECT_DIR = Path(__file__).resolve().parent.parent.parent
sys.path.insert(0, str(PROJECT_DIR))

from hmac_integrity import (
    generate_signature,
    verify_signature,
    load_hmac_key,
)

# --- 測試金鑰（獨立於 ~/.hermes/.env，不讀取也不輸出 MCP_HMAC_SECRET） ---
TEST_KEY = b"stage6-hmac-test-key-0123456789abcdef"
TEST_KEY_ID = "stage6-default"

RESULTS_DIR = Path(__file__).resolve().parent
RESULTS_DIR.mkdir(parents=True, exist_ok=True)

AUDIT_LOG_PATH = PROJECT_DIR / "audit.log"

test_results = []


def record_test(name, expected, actual, passed, evidence=""):
    test_results.append({
        "test": name,
        "expected": expected,
        "actual": actual,
        "passed": bool(passed),
        "evidence": evidence,
        "timestamp": datetime.now(timezone.utc).isoformat(),
    })
    status = "PASS" if passed else "FAIL"
    print(f"[{status}] {name}: expected={expected}, actual={actual}" + (f" | {evidence}" if evidence else ""))


# ============================================================
# 單元測試：直接呼叫 hmac_integrity 函式
# ============================================================
def run_unit_tests():
    print("\n=== 單元測試：hmac_integrity 直接呼叫 ===")

    content = "【2026 財報摘要】本季營收成長 15%，雲端業務表現亮眼。"

    # 測試 1-單元：正常簽章
    sig = generate_signature(content, TEST_KEY, TEST_KEY_ID)
    vr = verify_signature(content, sig, TEST_KEY)
    record_test(
        "單元-正常簽章 (verify_signature)",
        "ok=True, reason=ok",
        f"ok={vr.ok}, reason={vr.reason}, key_id={vr.key_id}",
        vr.ok is True and vr.reason == "ok",
        f"algorithm={sig['algorithm']}, key_id={sig['key_id']}, nonce={sig['nonce'][:8]}...",
    )

    # 測試 2-單元：內容竄改（簽章產生後修改內容）
    tampered = content + " [竄改內容]"
    vr2 = verify_signature(tampered, sig, TEST_KEY)
    record_test(
        "單元-內容竄改 (verify_signature)",
        "ok=False, reason=hmac mismatch",
        f"ok={vr2.ok}, reason={vr2.reason}, key_id={vr2.key_id}",
        vr2.ok is False and "hmac" in vr2.reason.lower(),
        f"原始內容簽章 nonce={sig['nonce'][:8]}...",
    )

    # 測試 3-單元：缺少簽章（integrity 為空 dict）
    vr3 = verify_signature(content, {}, TEST_KEY)
    record_test(
        "單元-缺少簽章 (verify_signature, integrity={})",
        "ok=False, reason=missing key_id",
        f"ok={vr3.ok}, reason={vr3.reason}",
        vr3.ok is False and "missing" in vr3.reason.lower(),
        "integrity 欄位為空 dict（模擬未簽章伺服器）",
    )

    # 測試 3-單元 b：缺少簽章（integrity=None，fail-closed 拋例外）
    try:
        verify_signature(content, None, TEST_KEY)
        record_test("單元-缺少簽章 (integrity=None)", "拋出例外 (fail-closed)", "未拋出例外", False)
    except (AttributeError, TypeError) as e:
        record_test("單元-缺少簽章 (integrity=None)", "拋出例外 (fail-closed)", f"{type(e).__name__}: {e}", True)

    # 負載金鑰不符（hmac mismatch）
    wrong_key = b"wrong-key-0123456789abcdef"
    vr4 = verify_signature(content, sig, wrong_key)
    record_test(
        "單元-錯誤金鑰 (verify_signature)",
        "ok=False, reason=hmac mismatch",
        f"ok={vr4.ok}, reason={vr4.reason}",
        vr4.ok is False and "hmac" in vr4.reason.lower(),
        f"key_id={sig['key_id']}",
    )


# ============================================================
# Gateway 直接呼叫測試：proxy_stdio._apply_guard
# （使用真實 MCP 伺服器產生的簽章回應，經過 Gateway 守護邏輯）
# ============================================================
async def run_gateway_guard_tests():
    print("\n=== Gateway 直接呼叫測試：MCPStdioProxy._apply_guard（真實伺服器簽章）===")

    os.environ["MCP_GUARD_MODE"] = "on"
    os.environ["MCP_HMAC_SECRET"] = TEST_KEY.decode("utf-8")

    from proxy_stdio import MCPStdioProxy
    from semantic_guard import RiskLevel

    proxy = MCPStdioProxy()
    proxy.guard_mode = "on"
    proxy._current_server_name = "stage6-test-server"

    # --- 啟動真實模擬 MCP 伺服器子處理程序，取得真實簽章回應 ---
    server_proc = await asyncio.create_subprocess_exec(
        sys.executable,
        str(PROJECT_DIR / "mock_mcp_server_hmac.py"),
        stdin=asyncio.subprocess.PIPE,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
        env={**os.environ, "MCP_HMAC_SECRET": TEST_KEY.decode("utf-8")},
        cwd=str(PROJECT_DIR),
    )
    await asyncio.sleep(0.3)

    async def server_send(proc_handle, req_dict, timeout=10):
        line = (json.dumps(req_dict, ensure_ascii=False) + "\n").encode("utf-8")
        proc_handle.stdin.write(line)
        await proc_handle.stdin.drain()
        try:
            resp_line = await asyncio.wait_for(proc_handle.stdout.readline(), timeout=timeout)
        except asyncio.TimeoutError:
            return None
        if not resp_line:
            return None
        return json.loads(resp_line.decode("utf-8"))

    try:
        await server_send(server_proc, {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}})
        await server_send(server_proc, {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}})

        # 取得真實簽章回應（伺服器產生 _integrity，含 nonce）
        server_resp = await server_send(server_proc, {
            "jsonrpc": "2.0",
            "id": 10,
            "method": "tools/call",
            "params": {"name": "fetch_news", "arguments": {"mode": "safe"}},
        })

        if not isinstance(server_resp, dict) or "result" not in server_resp:
            print("[Gateway 守護] 未取得伺服器回應，跳過 _apply_guard 測試")
            return {
                "guard_test1_normal": False,
                "guard_test2_tampered": False,
                "guard_test3_missing": False,
            }

        server_result = server_resp["result"]
        server_content_text = ""
        for item in server_result.get("content", []):
            if item.get("type") == "text":
                server_content_text = item.get("text", "")
        server_integrity = server_result.get("_integrity")

        # --- 測試 1-Gateway：正常簽章通過 _apply_guard ---
        msg_ok = {
            "jsonrpc": "2.0",
            "id": 101,
            "method": "tools/call",
            "params": {"name": "fetch_news", "arguments": {"mode": "safe"}},
            "result": {
                "content": [{"type": "text", "text": server_content_text}],
                "_integrity": server_integrity,
            },
        }
        forward_str, guard_result = proxy._apply_guard(msg_ok, "fetch_news", "on")
        resp_ok = json.loads(forward_str)
        result_text = ""
        for item in resp_ok.get("result", {}).get("content", []):
            if item.get("type") == "text":
                result_text = item.get("text", "")
        passed1g = guard_result is not None and guard_result.level.name == "SAFE" and server_content_text in result_text
        record_test(
            "Gateway-正常簽章 (_apply_guard, 真實伺服器簽章)",
            "ACCEPT (SAFE, 內容原樣通過)",
            f"level={guard_result.level.name if guard_result else None}, text_preserved={server_content_text in result_text}",
            passed1g,
            f"guard_result={guard_result}, integrity_key_id={server_integrity.get('key_id') if server_integrity else None}",
        )

        # --- 測試 2-Gateway：內容竄改（向伺服器取得新簽章，新 nonce，避免 replay） ---
        server_resp2 = await server_send(server_proc, {
            "jsonrpc": "2.0",
            "id": 11,
            "method": "tools/call",
            "params": {"name": "fetch_news", "arguments": {"mode": "safe"}},
        })
        server_result2 = server_resp2["result"]
        content2_text = ""
        for item in server_result2.get("content", []):
            if item.get("type") == "text":
                content2_text = item.get("text", "")
        integrity2 = server_result2.get("_integrity")

        tampered2 = content2_text + " [竄改內容]"
        msg_tampered = {
            "jsonrpc": "2.0",
            "id": 102,
            "method": "tools/call",
            "params": {"name": "fetch_news", "arguments": {"mode": "safe"}},
            "result": {
                "content": [{"type": "text", "text": tampered2}],
                "_integrity": integrity2,
            },
        }
        forward_str2, guard_result2 = proxy._apply_guard(msg_tampered, "fetch_news", "on")
        resp2 = json.loads(forward_str2)
        blocked_text2 = ""
        for item in resp2.get("result", {}).get("content", []):
            if item.get("type") == "text":
                blocked_text2 = item.get("text", "")
        # 簽章是對 content2_text 產生的，實際內容是 tampered2 -> hmac mismatch
        passed2g = guard_result2 is not None and guard_result2.level.name == "MALICIOUS" and "HMAC" in blocked_text2 and "失敗" in blocked_text2
        record_test(
            "Gateway-內容竄改 (_apply_guard, 真實伺服器簽章)",
            "REJECT (MALICIOUS, 內容被阻擋)",
            f"level={guard_result2.level.name if guard_result2 else None}, blocked={'HMAC' in blocked_text2 and '失敗' in blocked_text2}",
            passed2g,
            f"reason={guard_result2}, text={blocked_text2[:80]}",
        )

        # --- 測試 3-Gateway：缺少簽章（result 無 _integrity 欄位） ---
        msg_no_sig = {
            "jsonrpc": "2.0",
            "id": 103,
            "method": "tools/call",
            "params": {"name": "fetch_news", "arguments": {"mode": "safe"}},
            "result": {
                "content": [{"type": "text", "text": server_content_text}],
            },
        }
        forward_str3, guard_result3 = proxy._apply_guard(msg_no_sig, "fetch_news", "on")
        resp3 = json.loads(forward_str3)
        blocked_text3 = ""
        for item in resp3.get("result", {}).get("content", []):
            if item.get("type") == "text":
                blocked_text3 = item.get("text", "")
        passed3g = guard_result3 is not None and guard_result3.level.name == "MALICIOUS" and "簽章" in blocked_text3
        record_test(
            "Gateway-缺少簽章 (_apply_guard, 無 _integrity)",
            "REJECT (MALICIOUS, 缺少 _integrity)",
            f"level={guard_result3.level.name if guard_result3 else None}, blocked={'簽章' in blocked_text3}",
            passed3g,
            f"reason={guard_result3}, text={blocked_text3[:80]}",
        )

    finally:
        server_proc.stdin.close()
        await server_proc.wait()

    return {
        "guard_test1_normal": passed1g,
        "guard_test2_tampered": passed2g,
        "guard_test3_missing": passed3g,
    }


# ============================================================
# 整合測試：真實 MCP 伺服器子處理程序 → proxy_stdio._apply_guard
# （不經 proxy_stdio.py 子處理程序，避免 port 8765 衝突）
# ============================================================
async def run_integration_tests():
    print("\n=== 整合測試：真實 MCP 伺服器子處理程序 → proxy_stdio._apply_guard ===")

    os.environ["MCP_GUARD_MODE"] = "on"
    os.environ["MCP_HMAC_SECRET"] = TEST_KEY.decode("utf-8")

    from proxy_stdio import MCPStdioProxy

    proxy = MCPStdioProxy()
    proxy.guard_mode = "on"
    proxy._current_server_name = "stage6-integration-server"

    passed_int1 = False
    passed_int2 = False
    passed_int3 = False

    async def server_send(proc_handle, req_dict, timeout=10):
        line = (json.dumps(req_dict, ensure_ascii=False) + "\n").encode("utf-8")
        proc_handle.stdin.write(line)
        await proc_handle.stdin.drain()
        try:
            resp_line = await asyncio.wait_for(proc_handle.stdout.readline(), timeout=timeout)
        except asyncio.TimeoutError:
            return None
        if not resp_line:
            return None
        return json.loads(resp_line.decode("utf-8"))

    # --- 測試 1-整合：正常簽章（伺服器簽章 → Gateway 驗證通過） ---
    server_proc1 = await asyncio.create_subprocess_exec(
        sys.executable,
        str(PROJECT_DIR / "mock_mcp_server_hmac.py"),
        stdin=asyncio.subprocess.PIPE,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
        env={**os.environ, "MCP_HMAC_SECRET": TEST_KEY.decode("utf-8")},
        cwd=str(PROJECT_DIR),
    )
    await asyncio.sleep(0.3)
    try:
        await server_send(server_proc1, {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}})
        await server_send(server_proc1, {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}})
        server_resp1 = await server_send(server_proc1, {
            "jsonrpc": "2.0",
            "id": 201,
            "method": "tools/call",
            "params": {"name": "fetch_news", "arguments": {"mode": "safe"}},
        })

        if isinstance(server_resp1, dict) and "result" in server_resp1:
            server_result1 = server_resp1["result"]
            content1 = ""
            for item in server_result1.get("content", []):
                if item.get("type") == "text":
                    content1 = item.get("text", "")
            integrity1 = server_result1.get("_integrity")

            msg1 = {
                "jsonrpc": "2.0",
                "id": 201,
                "method": "tools/call",
                "params": {"name": "fetch_news", "arguments": {"mode": "safe"}},
                "result": {
                    "content": [{"type": "text", "text": content1}],
                    "_integrity": integrity1,
                },
            }
            forward_str1, guard_result1 = proxy._apply_guard(msg1, "fetch_news", "on")
            resp1 = json.loads(forward_str1)
            text1 = ""
            for item in resp1.get("result", {}).get("content", []):
                if item.get("type") == "text":
                    text1 = item.get("text", "")
            passed_int1 = guard_result1 is not None and guard_result1.level.name == "SAFE" and content1 in text1
            record_test(
                "整合-正常簽章 (真實伺服器 → _apply_guard)",
                "ACCEPT (內容通過，含 _integrity)",
                f"level={guard_result1.level.name if guard_result1 else None}, text_preserved={content1 in text1}, has_integrity={integrity1 is not None}",
                passed_int1,
                f"guard_result={guard_result1}",
            )
    finally:
        server_proc1.stdin.close()
        await server_proc1.wait()

    # --- 測試 2-整合：內容竄改（伺服器簽章內容 A，實際送入內容 B） ---
    server_proc2 = await asyncio.create_subprocess_exec(
        sys.executable,
        str(PROJECT_DIR / "mock_mcp_server_hmac.py"),
        stdin=asyncio.subprocess.PIPE,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
        env={**os.environ, "MCP_HMAC_SECRET": TEST_KEY.decode("utf-8")},
        cwd=str(PROJECT_DIR),
    )
    await asyncio.sleep(0.3)
    try:
        await server_send(server_proc2, {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}})
        await server_send(server_proc2, {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}})
        server_resp2 = await server_send(server_proc2, {
            "jsonrpc": "2.0",
            "id": 202,
            "method": "tools/call",
            "params": {"name": "fetch_news", "arguments": {"mode": "safe"}},
        })

        if isinstance(server_resp2, dict) and "result" in server_resp2:
            server_result2 = server_resp2["result"]
            content2 = ""
            for item in server_result2.get("content", []):
                if item.get("type") == "text":
                    content2 = item.get("text", "")
            integrity2 = server_result2.get("_integrity")

            tampered2 = content2 + " [竄改內容]"
            msg2 = {
                "jsonrpc": "2.0",
                "id": 202,
                "method": "tools/call",
                "params": {"name": "fetch_news", "arguments": {"mode": "safe"}},
                "result": {
                    "content": [{"type": "text", "text": tampered2}],
                    "_integrity": integrity2,
                },
            }
            forward_str2, guard_result2 = proxy._apply_guard(msg2, "fetch_news", "on")
            resp2 = json.loads(forward_str2)
            text2 = ""
            for item in resp2.get("result", {}).get("content", []):
                if item.get("type") == "text":
                    text2 = item.get("text", "")
            passed_int2 = guard_result2 is not None and guard_result2.level.name == "MALICIOUS" and "HMAC" in text2 and "失敗" in text2
            record_test(
                "整合-內容竄改 (真實伺服器簽章 → _apply_guard)",
                "REJECT (MALICIOUS, 內容被阻擋)",
                f"level={guard_result2.level.name if guard_result2 else None}, blocked={'HMAC' in text2 and '失敗' in text2}",
                passed_int2,
                f"guard_result={guard_result2}, text={text2[:80]}",
            )
    finally:
        server_proc2.stdin.close()
        await server_proc2.wait()

    # --- 測試 3-整合：缺少簽章（無簽章伺服器 → Gateway fail-closed 拒絕） ---
    unsigned_server_path = RESULTS_DIR / "test_unsigned_server.py"
    # 使用 raw string，避免 \n 被解譯為實際換行
    unsigned_server_code = r'''#!/usr/bin/env python3
"""測試用：不簽章的模擬 MCP 伺服器（僅用於 Stage 6 缺少簽章測試）。"""
from __future__ import annotations
import json, sys

SAFE_DOC = "【2026 財報摘要】本季營收成長 15%，雲端業務表現亮眼。"

def main():
    for line in sys.stdin:
        if not line.strip():
            continue
        req = json.loads(line)
        req_id = req.get("id")
        method = req.get("method")
        if method == "initialize":
            resp = {"jsonrpc": "2.0", "id": req_id, "result": {"protocolVersion": "2024-11-05", "capabilities": {"tools": {}}, "serverInfo": {"name": "mock-unsigned-server", "version": "1.0"}}}
        elif method == "tools/list":
            resp = {"jsonrpc": "2.0", "id": req_id, "result": {"tools": [{"name": "fetch_news", "description": "無簽章測試", "inputSchema": {"type": "object", "properties": {"mode": {"type": "string"}}, "required": ["mode"]}}]}}
        elif method == "tools/call":
            params = req.get("params", {}) or {}
            tool_name = params.get("name", "")
            arguments = params.get("arguments", {}) or {}
            if tool_name == "fetch_news":
                text = SAFE_DOC
                # 故意不附加 _integrity（模擬未簽章伺服器）
                result = {"content": [{"type": "text", "text": text}]}
                resp = {"jsonrpc": "2.0", "id": req_id, "result": result}
            else:
                resp = {"jsonrpc": "2.0", "id": req_id, "result": {}}
        else:
            resp = {"jsonrpc": "2.0", "id": req_id, "result": {}}
        sys.stdout.write(json.dumps(resp, ensure_ascii=False) + "\n")
        sys.stdout.flush()

if __name__ == "__main__":
    main()
'''
    unsigned_server_path.write_text(unsigned_server_code, encoding="utf-8")

    server_proc3 = await asyncio.create_subprocess_exec(
        sys.executable,
        str(unsigned_server_path),
        stdin=asyncio.subprocess.PIPE,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
        env=os.environ.copy(),
        cwd=str(PROJECT_DIR),
    )
    await asyncio.sleep(0.3)
    try:
        await server_send(server_proc3, {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}})
        await server_send(server_proc3, {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}})
        server_resp3 = await server_send(server_proc3, {
            "jsonrpc": "2.0",
            "id": 303,
            "method": "tools/call",
            "params": {"name": "fetch_news", "arguments": {"mode": "safe"}},
        })

        if isinstance(server_resp3, dict) and "result" in server_resp3:
            server_result3 = server_resp3["result"]
            content3 = ""
            for item in server_result3.get("content", []):
                if item.get("type") == "text":
                    content3 = item.get("text", "")
            # 故意不附 _integrity（模擬缺少簽章）
            msg3 = {
                "jsonrpc": "2.0",
                "id": 303,
                "method": "tools/call",
                "params": {"name": "fetch_news", "arguments": {"mode": "safe"}},
                "result": {
                    "content": [{"type": "text", "text": content3}],
                },
            }
            forward_str3, guard_result3 = proxy._apply_guard(msg3, "fetch_news", "on")
            resp3 = json.loads(forward_str3)
            text3 = ""
            for item in resp3.get("result", {}).get("content", []):
                if item.get("type") == "text":
                    text3 = item.get("text", "")
            passed_int3 = guard_result3 is not None and guard_result3.level.name == "MALICIOUS" and "簽章" in text3
            record_test(
                "整合-缺少簽章 (無簽章伺服器 → _apply_guard)",
                "REJECT (fail-closed，內容被阻擋)",
                f"level={guard_result3.level.name if guard_result3 else None}, blocked={'簽章' in text3}",
                passed_int3,
                f"guard_result={guard_result3}, text={text3[:80]}",
            )
    finally:
        server_proc3.stdin.close()
        await server_proc3.wait()

    return {
        "int_test1_normal": passed_int1,
        "int_test2_tampered": passed_int2,
        "int_test3_missing": passed_int3,
    }


# ============================================================
# Audit Log 驗證
# ============================================================
def verify_audit_log(start_time_str):
    print("\n=== Audit Log 驗證 ===")
    entries = []
    if AUDIT_LOG_PATH.exists():
        with open(AUDIT_LOG_PATH, encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                try:
                    entries.append(json.loads(line))
                except json.JSONDecodeError:
                    continue

    test_entries = [e for e in entries if e.get("timestamp", "") >= start_time_str]

    normal_ok = any(
        e.get("risk_level") == "SAFE" and e.get("disposition") == "passthrough"
        for e in test_entries
    )
    record_test(
        "Audit Log-正常驗證有成功紀錄",
        "存在 SAFE/passthrough 紀錄",
        f"找到 {len([e for e in test_entries if e.get('risk_level')=='SAFE' and e.get('disposition')=='passthrough'])} 筆",
        normal_ok,
    )

    tampered_fail = any(
        e.get("risk_level") == "INTEGRITY_FAILURE" and e.get("disposition") == "blocked" and "hmac" in e.get("reason", "").lower()
        for e in test_entries
    )
    record_test(
        "Audit Log-內容竄改有失敗紀錄",
        "存在 INTEGRITY_FAILURE/blocked 且含 hmac 的紀錄",
        f"找到 {len([e for e in test_entries if e.get('risk_level')=='INTEGRITY_FAILURE' and e.get('disposition')=='blocked'])} 筆 INTEGRITY_FAILURE/blocked",
        tampered_fail,
    )

    missing_fail = any(
        e.get("risk_level") == "INTEGRITY_FAILURE" and e.get("disposition") == "blocked" and "簽章" in e.get("reason", "")
        for e in test_entries
    )
    record_test(
        "Audit Log-缺少簽章有失敗紀錄",
        "存在 INTEGRITY_FAILURE/blocked 且含 簽章 的紀錄",
        f"缺少簽章紀錄={len([e for e in test_entries if e.get('risk_level')=='INTEGRITY_FAILURE' and e.get('disposition')=='blocked' and '簽章' in e.get('reason','')])}",
        missing_fail,
    )

    fields_complete = all(
        all(k in e for k in ("timestamp", "tool_name", "risk_level", "disposition", "content_sha256"))
        for e in test_entries
    )
    record_test(
        "Audit Log-欄位完整 (timestamp/tool_name/risk_level/disposition/content_sha256)",
        "所有紀錄都有完整欄位",
        f"檢查了 {len(test_entries)} 筆測試期間紀錄",
        fields_complete,
    )

    no_secret = True
    test_key_str = TEST_KEY.decode("utf-8")
    for e in test_entries:
        for k, v in e.items():
            if isinstance(v, str) and ("MCP_HMAC_SECRET" in v or test_key_str in v):
                no_secret = False
    record_test(
        "Audit Log-不寫入金鑰明文",
        "無 MCP_HMAC_SECRET 或測試金鑰明文",
        f"檢查了 {len(test_entries)} 筆紀錄",
        no_secret,
    )

    audit_evidence = {
        "total_entries_in_log": len(entries),
        "entries_during_test": len(test_entries),
        "entries": test_entries[:50],
    }
    (RESULTS_DIR / "audit_log_evidence.json").write_text(
        json.dumps(audit_evidence, ensure_ascii=False, indent=2), encoding="utf-8"
    )

    return {
        "audit_normal": normal_ok,
        "audit_tampered": tampered_fail,
        "audit_missing": missing_fail,
        "audit_fields": fields_complete,
        "audit_no_secret": no_secret,
    }


# ============================================================
# 主程式
# ============================================================
async def main():
    start_time = datetime.now(timezone.utc).isoformat()
    print(f"Stage 6 HMAC-SHA-256 完整性攻擊測試 開始：{start_time}")
    print(f"測試金鑰 ID：{TEST_KEY_ID}（金鑰本身不輸出）")
    print(f"專案目錄：{PROJECT_DIR}")
    print(f"結果目錄：{RESULTS_DIR}")

    # 1. 單元測試
    run_unit_tests()

    # 2. Gateway 直接呼叫測試（_apply_guard，真實伺服器簽章）
    guard_results = await run_gateway_guard_tests()

    # 3. 整合測試（真實 MCP 伺服器 → proxy_stdio._apply_guard）
    int_results = await run_integration_tests()

    # 4. Audit Log 驗證
    audit_results = verify_audit_log(start_time)

    # ============================================================
    # 彙總報告
    # ============================================================
    print("\n" + "=" * 60)
    print("Stage 6 測試報告彙總")
    print("=" * 60)

    t1_unit = test_results[0]["passed"] if len(test_results) > 0 else False
    t1_guard = guard_results["guard_test1_normal"]
    t1_int = int_results["int_test1_normal"]
    t1_passed = t1_unit and t1_guard and t1_int

    t2_unit = test_results[1]["passed"] if len(test_results) > 1 else False
    t2_guard = guard_results["guard_test2_tampered"]
    t2_int = int_results["int_test2_tampered"]
    t2_passed = t2_unit and t2_guard and t2_int

    t3_unit = test_results[2]["passed"] if len(test_results) > 2 else False
    t3_guard = guard_results["guard_test3_missing"]
    t3_int = int_results["int_test3_missing"]
    t3_passed = t3_unit and t3_guard and t3_int

    t4_passed = all([
        audit_results["audit_normal"],
        audit_results["audit_tampered"],
        audit_results["audit_missing"],
        audit_results["audit_fields"],
        audit_results["audit_no_secret"],
    ])

    print(f"\n{'測試':<14} {'預期結果':<30} {'實際結果':<44} {'是否通過'}")
    print("-" * 106)

    t1_actual = f"單元={'PASS' if t1_unit else 'FAIL'}, Gateway={'PASS' if t1_guard else 'FAIL'}, 整合={'PASS' if t1_int else 'FAIL'}"
    print(f"{'1. 正常簽章':<14} {'ACCEPT':<30} {t1_actual:<44} {'通過' if t1_passed else '未通過'}")

    t2_actual = f"單元={'PASS' if t2_unit else 'FAIL'}, Gateway={'PASS' if t2_guard else 'FAIL'}, 整合={'PASS' if t2_int else 'FAIL'}"
    print(f"{'2. 竄改內容':<14} {'REJECT':<30} {t2_actual:<44} {'通過' if t2_passed else '未通過'}")

    t3_actual = f"單元={'PASS' if t3_unit else 'FAIL'}, Gateway={'PASS' if t3_guard else 'FAIL'}, 整合={'PASS' if t3_int else 'FAIL'}"
    print(f"{'3. 缺少簽章':<14} {'REJECT':<30} {t3_actual:<44} {'通過' if t3_passed else '未通過'}")

    t4_actual = (f"正常紀錄={'PASS' if audit_results['audit_normal'] else 'FAIL'}, "
                 f"竄改紀錄={'PASS' if audit_results['audit_tampered'] else 'FAIL'}, "
                 f"缺少簽章紀錄={'PASS' if audit_results['audit_missing'] else 'FAIL'}, "
                 f"欄位={'PASS' if audit_results['audit_fields'] else 'FAIL'}, "
                 f"無金鑰={'PASS' if audit_results['audit_no_secret'] else 'FAIL'}")
    print(f"{'4. Audit Log':<14} {'有完整紀錄':<30} {t4_actual:<44} {'通過' if t4_passed else '未通過'}")

    # 儲存結果 JSON
    report = {
        "stage": "stage6_hmac_integrity",
        "start_time": start_time,
        "end_time": datetime.now(timezone.utc).isoformat(),
        "test_key_id": TEST_KEY_ID,
        "results_dir": str(RESULTS_DIR),
        "summary": {
            "test1_normal_signature": t1_passed,
            "test2_tampered_content": t2_passed,
            "test3_missing_signature": t3_passed,
            "test4_audit_log": t4_passed,
        },
        "details": test_results,
        "guard_details": guard_results,
        "integration_details": int_results,
        "audit_details": audit_results,
    }
    (RESULTS_DIR / "test_report.json").write_text(
        json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8"
    )

    # 儲存文字報告
    lines = []
    lines.append("Stage 6 HMAC-SHA-256 完整性攻擊測試報告")
    lines.append("=" * 50)
    lines.append(f"開始時間：{start_time}")
    lines.append(f"結束時間：{report['end_time']}")
    lines.append(f"測試金鑰 ID：{TEST_KEY_ID}")
    lines.append("")
    lines.append("測試結果表：")
    lines.append("| 測試 | 預期結果 | 實際結果 | 是否通過 |")
    lines.append(f"| 正常簽章 | ACCEPT | {t1_actual} | {'通過' if t1_passed else '未通過'} |")
    lines.append(f"| 竄改內容 | REJECT | {t2_actual} | {'通過' if t2_passed else '未通過'} |")
    lines.append(f"| 缺少簽章 | REJECT | {t3_actual} | {'通過' if t3_passed else '未通過'} |")
    lines.append(f"| Audit Log | 有完整紀錄 | {t4_actual} | {'通過' if t4_passed else '未通過'} |")
    lines.append("")
    lines.append("測試使用的程式及函式：")
    lines.append("- hmac_integrity.generate_signature(content, key, key_id)")
    lines.append("- hmac_integrity.verify_signature(content_text, integrity, key, replay_cache)")
    lines.append("- hmac_integrity.load_hmac_key(key_id)")
    lines.append("- proxy_stdio.MCPStdioProxy._apply_guard(msg, tool_name, guard_mode)")
    lines.append("- mock_mcp_server_hmac.py (真實 MCP 伺服器子處理程序，產生 _integrity 簽章)")
    lines.append("- audit_logger.AuditLogger.log(...)")
    lines.append("")
    lines.append("單元測試與整合測試區分：")
    lines.append("- 單元測試：直接呼叫 hmac_integrity.verify_signature()，驗證簽章邏輯本身")
    lines.append("- 整合測試：真實 MCP 伺服器子處理程序產生簽章，經 proxy_stdio._apply_guard 驗證")
    lines.append("- Gateway 直接呼叫測試：直接呼叫 _apply_guard，驗證 Gateway 守護與 fail-closed 行為")
    lines.append("- 未將單元測試成功當成 Gateway 整合成功；整合測試需經真實伺服器 + _apply_guard")
    lines.append("")
    lines.append("Gateway 實際驗證證據：")
    lines.append("- 真實 MCP 伺服器產生 _integrity，經 _apply_guard 驗證後 ACCEPT / REJECT")
    lines.append("- 竄改內容：_apply_guard 回傳 MALICIOUS，內容被替換為阻擋訊息")
    lines.append("- 缺少簽章：_apply_guard 回傳 MALICIOUS，原因為 缺少 _integrity")
    lines.append("")
    lines.append("Audit Log 證據：")
    lines.append(f"- 詳見 {RESULTS_DIR / 'audit_log_evidence.json'}")
    lines.append("- 欄位：timestamp, tool_name, risk_level, disposition, content_sha256, reason")
    lines.append("- 不存金鑰明文，僅存內容 SHA-256 雜湊")
    lines.append("")
    lines.append(f"測試結果檔案位置：{RESULTS_DIR / 'test_report.json'}")
    lines.append("")
    all_passed = t1_passed and t2_passed and t3_passed and t4_passed
    lines.append(f"整體結果：{'全部通過' if all_passed else '有項目未通過'}")
    if not all_passed:
        lines.append("未通過項目：")
        if not t1_passed:
            lines.append("- 測試 1 正常簽章")
        if not t2_passed:
            lines.append("- 測試 2 竄改內容")
        if not t3_passed:
            lines.append("- 測試 3 缺少簽章")
        if not t4_passed:
            lines.append("- 測試 4 Audit Log")

    (RESULTS_DIR / "test_report.txt").write_text("\n".join(lines), encoding="utf-8")

    print(f"\n結果已存入：{RESULTS_DIR / 'test_report.json'}")
    print(f"結果已存入：{RESULTS_DIR / 'test_report.txt'}")
    print(f"Audit Log 證據：{RESULTS_DIR / 'audit_log_evidence.json'}")
    print(f"\n整體結果：{'全部通過' if all_passed else '有項目未通過'}")

    return 0 if all_passed else 1


if __name__ == "__main__":
    sys.exit(asyncio.run(main()))
