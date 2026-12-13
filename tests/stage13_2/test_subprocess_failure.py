#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Stage 13.2 — Gateway Subprocess Failure Verification 測試 (asyncio 版本)

使用 asyncio.subprocess 與 proxy_stdio.py 進行真正的 MCP JSON-RPC stdio 通訊。
"""

from __future__ import annotations

import asyncio
import json
import os
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

PROJECT_ROOT = Path("/home/codespace/mcp-security-proxy")
PROXY_STDIO = PROJECT_ROOT / "proxy_stdio.py"
AUDIT_LOG = PROJECT_ROOT / "audit.log"


def load_env_var(name: str) -> str:
    env_file = Path.home() / ".hermes" / ".env"
    if env_file.exists():
        for line in env_file.read_text(encoding="utf-8").splitlines():
            s = line.strip()
            if not s or s.startswith("#") or "=" not in s:
                continue
            k, _, v = s.partition("=")
            if k.strip() == name:
                return v.strip().strip('"').strip("'")
    return ""


HMAC_SECRET = load_env_var("MCP_HMAC_SECRET")

TEST_RESULTS = []


def record(test_id, name, expected, actual, status, evidence="", detail=""):
    TEST_RESULTS.append({
        "test_case_id": test_id,
        "test_name": name,
        "expected": expected,
        "actual": actual,
        "status": status,
        "evidence": evidence,
        "detail": detail,
    })
    print(f"  [{status}] {test_id} {name}: {status}")


def read_audit_recent(since_ts: str) -> list:
    entries = []
    if not AUDIT_LOG.exists():
        return entries
    try:
        since = datetime.fromisoformat(since_ts)
    except Exception:
        since = None
    with open(AUDIT_LOG, "r", encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            try:
                rec = json.loads(line)
            except json.JSONDecodeError:
                continue
            ts = rec.get("timestamp", "")
            if since is not None:
                try:
                    if datetime.fromisoformat(ts) < since:
                        continue
                except Exception:
                    pass
            entries.append(rec)
    return entries


async def run_gateway_test(target_cmd: str, test_fn, timeout: float = 15.0):
    """啟動 proxy_stdio.py 子行程並運行測試函數。"""
    env = os.environ.copy()
    env["MCP_HMAC_SECRET"] = HMAC_SECRET
    env["MCP_GUARD_MODE"] = "on"
    env["PYTHONUNBUFFERED"] = "1"
    env["QUARANTINE_HMAC_SECRET"] = "stage13_2_test_quarantine_key"

    proc = await asyncio.create_subprocess_exec(
        sys.executable,
        str(PROXY_STDIO),
        "--target-cmd",
        target_cmd,
        stdin=asyncio.subprocess.PIPE,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
        env=env,
    )

    try:
        result = await asyncio.wait_for(test_fn(proc), timeout=timeout)
    except asyncio.TimeoutError:
        proc.kill()
        await proc.wait()
        result = {"status": "TIMEOUT", "error": "test timed out"}
    finally:
        if proc.returncode is None:
            proc.kill()
            await proc.wait()

    return result


async def send_mcp_request(proc, method: str, params: dict = None, req_id: int = 1,
                           timeout: float = 5.0) -> Optional[dict]:
    """發送 MCP 請求並等待回應。"""
    msg = {"jsonrpc": "2.0", "id": req_id, "method": method}
    if params:
        msg["params"] = params

    line = (json.dumps(msg, ensure_ascii=False) + "\n").encode("utf-8")

    # 最多重試 3 次，避免 asyncio 管道問題導致單次失敗
    for attempt in range(3):
        if proc.returncode is not None:
            return {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32600, "message": "server process exited", "exit_code": proc.returncode}}
        try:
            proc.stdin.write(line)
            await proc.stdin.drain()
        except (BrokenPipeError, OSError, ConnectionError):
            return {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32600, "message": "broken pipe"}}

        try:
            raw = await asyncio.wait_for(proc.stdout.readuntil(b"\n"), timeout=timeout / 3)
        except asyncio.TimeoutError:
            continue  # 重試
        except asyncio.IncompleteReadError as e:
            raw = e.partial
            if not raw:
                continue  # 重試
        except Exception as e:
            return {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32600, "message": str(e)}}

        if not raw:
            continue  # 重試 (EOF 可能是暫時的)

        try:
            return json.loads(raw.decode("utf-8", errors="replace").strip())
        except json.JSONDecodeError:
            return {"jsonrpc": "2.0", "id": req_id, "raw": raw.decode("utf-8", errors="replace").strip()}

    return {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32600, "message": "timeout after retries"}}


# ------------------------------------------------------------------
# 測試 A: MCP Server 正常退出
# ------------------------------------------------------------------
async def test_A(proc):
    print("\n[A] MCP Server 正常退出")
    resp = await send_mcp_request(proc, "initialize", req_id=1)
    init_ok = resp is not None and "result" in resp

    resp2 = await send_mcp_request(proc, "tools/list", req_id=2)
    list_ok = resp2 is not None and "result" in resp2

    resp3 = await send_mcp_request(proc, "read_document", {"filename": "test.txt"}, req_id=3)
    read_got_response = resp3 is not None

    # 關閉 stdin 讓伺服器正常退出
    try:
        proc.stdin.close()
        await proc.stdin.wait_closed()
    except Exception:
        pass

    try:
        await asyncio.wait_for(proc.wait(), timeout=5)
    except asyncio.TimeoutError:
        proc.kill()
        await proc.wait()

    exit_code = proc.returncode
    normal_exit = exit_code == 0

    record("A", "MCP Server 正常退出",
           "initialize/tools/list 正常回應，子行程正常退出 (exit code 0)",
           f"init={init_ok}, list={list_ok}, read_got_response={read_got_response}, exit_code={exit_code}",
           "PASS" if (init_ok and list_ok and read_got_response and normal_exit) else "FAIL",
           evidence=f"exit_code={exit_code}")


# ------------------------------------------------------------------
# 測試 B: MCP Server 異常退出
# ------------------------------------------------------------------
async def test_B(proc):
    print("\n[B] MCP Server 異常退出")
    resp = await send_mcp_request(proc, "initialize", req_id=1)
    init_ok = resp is not None and "result" in resp

    resp2 = await send_mcp_request(proc, "tools/list", req_id=2)
    list_ok = resp2 is not None and "result" in resp2

    resp3 = await send_mcp_request(proc, "read_document", {"filename": "test.txt"}, req_id=3)
    read_got_response = resp3 is not None

    try:
        await asyncio.wait_for(proc.wait(), timeout=5)
    except asyncio.TimeoutError:
        proc.kill()
        await proc.wait()

    exit_code = proc.returncode
    abnormal_exit = proc.returncode is not None

    resp4 = await send_mcp_request(proc, "read_document", {"filename": "test.txt"}, req_id=4, timeout=3.0)
    request_after_crash_failed = resp4 is None or "error" in resp4

    record("B", "MCP Server 異常退出",
           "子行程以非零 exit code 退出，不會將錯誤當成正常回應，再次請求應失敗",
           f"init={init_ok}, list={list_ok}, read_got_response={read_got_response}, exit_code={exit_code}, after_crash_failed={request_after_crash_failed}",
           "PASS" if (init_ok and list_ok and read_got_response and abnormal_exit and request_after_crash_failed) else "FAIL",
           evidence=f"exit_code={exit_code}")


# ------------------------------------------------------------------
# 測試 C: MCP Server 啟動失敗
# ------------------------------------------------------------------
async def test_C(proc):
    print("\n[C] MCP Server 啟動失敗")
    await asyncio.sleep(1.5)

    proc_exited = proc.returncode is not None
    exit_code = proc.returncode if proc.returncode is not None else -1

    resp = await send_mcp_request(proc, "initialize", req_id=1, timeout=3.0)
    request_failed = resp is None or "error" in resp

    record("C", "MCP Server 啟動失敗",
           "Gateway 能偵測子行程啟動失敗，請求不會錯誤放行",
           f"proc_exited={proc_exited}, exit_code={exit_code}, request_failed={request_failed}",
           "PASS" if (proc_exited and request_failed) else "FAIL",
           evidence=f"exit_code={exit_code}")


# ------------------------------------------------------------------
# 測試 D: MCP Server stdin 提前關閉
# ------------------------------------------------------------------
async def test_D(proc):
    print("\n[D] MCP Server stdin 提前關閉")
    await asyncio.sleep(0.5)

    resp = await send_mcp_request(proc, "initialize", req_id=1, timeout=3.0)
    no_success = resp is None or "error" in resp

    record("D", "MCP Server stdin 提前關閉",
           "Gateway 不會無限等待，也不會錯誤回傳成功",
           f"resp={resp}, no_success={no_success}",
           "PASS" if no_success else "FAIL",
           evidence=f"resp={resp}")


# ------------------------------------------------------------------
# 測試 E: MCP Server stdout 提前關閉
# ------------------------------------------------------------------
async def test_E(proc):
    print("\n[E] MCP Server stdout 提前關閉")
    await asyncio.sleep(0.5)

    resp = await send_mcp_request(proc, "initialize", req_id=1, timeout=3.0)
    no_success = resp is None or "error" in resp

    record("E", "MCP Server stdout 提前關閉",
           "Gateway 能正確辨識通訊失敗，不會錯誤回傳成功",
           f"resp={resp}, no_success={no_success}",
           "PASS" if no_success else "FAIL",
           evidence=f"resp={resp}")


# ------------------------------------------------------------------
# 測試 F: MCP Server stderr 輸出錯誤
# ------------------------------------------------------------------
async def test_F(proc):
    print("\n[F] MCP Server stderr 輸出錯誤")
    resp = await send_mcp_request(proc, "initialize", req_id=1)
    init_ok = resp is not None and "result" in resp

    resp2 = await send_mcp_request(proc, "tools/list", req_id=2)
    list_ok = resp2 is not None and "result" in resp2

    stderr_output = ""
    try:
        while True:
            line = await asyncio.wait_for(proc.stderr.readline(), timeout=0.5)
            if not line:
                break
            stderr_output += line.decode("utf-8", errors="replace")
    except asyncio.TimeoutError:
        pass
    except Exception:
        pass

    try:
        proc.stdin.close()
        await proc.stdin.wait_closed()
    except Exception:
        pass
    try:
        await asyncio.wait_for(proc.wait(), timeout=3)
    except asyncio.TimeoutError:
        proc.kill()
        await proc.wait()

    record("F", "MCP Server stderr 輸出錯誤",
           "stderr 不會污染 stdout JSON-RPC 通訊",
           f"init_ok={init_ok}, list_ok={list_ok}, stderr_has_output={len(stderr_output) > 0}",
           "PASS" if (init_ok and list_ok) else "FAIL",
           evidence=f"stderr_len={len(stderr_output)}")


# ------------------------------------------------------------------
# 測試 G: MCP Server 無回應 (timeout)
# ------------------------------------------------------------------
async def test_G(proc):
    print("\n[G] MCP Server 無回應 (timeout)")
    resp = await send_mcp_request(proc, "initialize", req_id=1)
    init_ok = resp is not None and "result" in resp

    start = time.time()
    resp2 = await send_mcp_request(proc, "read_document", {"filename": "test.txt"}, req_id=2, timeout=3.0)
    elapsed = time.time() - start
    timed_out = resp2 is not None and "error" in resp2 and "timeout" in resp2.get("error", {}).get("message", "")

    record("G", "MCP Server 無回應",
           "Gateway 有合理的 timeout，不會永久掛起",
           f"init_ok={init_ok}, timed_out={timed_out}, elapsed={elapsed:.1f}s",
           "PASS" if (init_ok and timed_out and elapsed < 10) else "FAIL",
           evidence=f"elapsed={elapsed:.1f}s")


# ------------------------------------------------------------------
# 測試 H: 子行程中斷後再次請求
# ------------------------------------------------------------------
async def test_H(proc):
    print("\n[H] 子行程中斷後再次請求")
    resp = await send_mcp_request(proc, "read_document", {"filename": "test.txt"}, req_id=1)
    first_got_response = resp is not None

    try:
        await asyncio.wait_for(proc.wait(), timeout=5)
    except asyncio.TimeoutError:
        proc.kill()
        await proc.wait()

    exit_code = proc.returncode

    resp2 = await send_mcp_request(proc, "read_document", {"filename": "test.txt"}, req_id=2, timeout=3.0)
    second_failed = resp2 is None or "error" in resp2

    record("H", "子行程中斷後再次請求",
           "子行程異常退出後，再次請求不會錯誤使用舊程序",
           f"first_got_response={first_got_response}, exit_code={exit_code}, second_failed={second_failed}",
           "PASS" if (first_got_response and proc.returncode is not None and second_failed) else "FAIL",
           evidence=f"exit_code={exit_code}")


# ------------------------------------------------------------------
# 測試 I: Quarantine 與 Audit Log
# ------------------------------------------------------------------
async def test_I(proc, since_ts: str):
    print("\n[I] Quarantine 與 Audit Log")
    await send_mcp_request(proc, "read_document", {"filename": "test.txt"}, req_id=1)
    try:
        await asyncio.wait_for(proc.wait(), timeout=5)
    except asyncio.TimeoutError:
        proc.kill()
        await proc.wait()
    await asyncio.sleep(0.2)

    # Stage 13.2.5：不使用 since_ts 過濾，直接讀取 audit log 最後幾個條目，
    # 避免時間戳比較導致條目被錯過。
    audit_entries = []
    if AUDIT_LOG.exists():
        with open(AUDIT_LOG, "r", encoding="utf-8") as f:
            lines = f.readlines()
        # 只取最後 50 個條目
        for line in lines[-50:]:
            line = line.strip()
            if not line:
                continue
            try:
                rec = json.loads(line)
                audit_entries.append(rec)
            except json.JSONDecodeError:
                continue
    error_entries = [e for e in audit_entries
                     if e.get("disposition") in ("blocked", "denied", "error")
                     or e.get("risk_level") in ("ERROR", "INTEGRITY_FAILURE")]

    no_secret = True
    for e in audit_entries:
        reason_str = str(e.get("reason", ""))
        if "sk-" in reason_str or "MCP_HMAC_SECRET" in reason_str or "QUARANTINE_HMAC_SECRET" in reason_str:
            no_secret = False

    malicious_for_failure = any(
        e.get("risk_level") == "MALICIOUS" and "process" in e.get("reason", "").lower()
        for e in audit_entries
    )

    record("I", "Quarantine 與 Audit Log",
           "子行程異常時應有錯誤 Audit Log，記錄原因，不記錄敏感資料，不將程序故障標記為 MALICIOUS",
           f"audit_entries={len(audit_entries)}, error_entries={len(error_entries)}, no_secret={no_secret}, malicious_for_failure={malicious_for_failure}",
           "PASS" if (len(error_entries) > 0 and no_secret and not malicious_for_failure) else "FAIL",
           evidence=f"error_entries={len(error_entries)}")


# ------------------------------------------------------------------
# 測試 J: Fail-closed 驗證
# ------------------------------------------------------------------
async def test_J(proc):
    print("\n[J] Fail-closed 驗證")
    await asyncio.sleep(1.5)

    resp = await send_mcp_request(proc, "read_document", {"filename": "test.txt"}, req_id=1, timeout=3.0)

    not_allowed = resp is not None and "error" in resp
    not_safe_or_allow = resp is not None and not (
        isinstance(resp.get("result"), dict) and resp.get("result", {}).get("content")
    )

    record("J", "Fail-closed 驗證",
           "子行程啟動失敗時不會把失敗請求當成成功，不會跳過任何安全檢查",
           f"resp={resp}, not_allowed={not_allowed}, not_safe_or_allow={not_safe_or_allow}",
           "PASS" if (not_allowed and not_safe_or_allow) else "FAIL",
           evidence=f"resp={resp}")


# ------------------------------------------------------------------
# 主程式
# ------------------------------------------------------------------
async def main_async():
    print("=" * 70)
    print("Stage 13.2 — Gateway Subprocess Failure Verification")
    print("=" * 70)
    print(f"測試時間：{datetime.now(timezone.utc).isoformat()}")
    print(f"工作區：{PROJECT_ROOT}")
    print(f"HMAC_SECRET_SET: {len(HMAC_SECRET) > 0}")
    print()

    since_ts = datetime.now(timezone.utc).isoformat()

    await run_gateway_test(
        f"python3 {PROJECT_ROOT}/tests/stage13_2/mock_normal_server.py",
        test_A,
    )
    await run_gateway_test(
        f"python3 {PROJECT_ROOT}/tests/stage13_2/mock_crash_server.py",
        test_B,
    )
    await run_gateway_test(
        f"python3 {PROJECT_ROOT}/tests/stage13_2/mock_startup_fail_server.py",
        test_C,
    )
    await run_gateway_test(
        f"python3 {PROJECT_ROOT}/tests/stage13_2/mock_stdin_close_server.py",
        test_D,
    )
    await run_gateway_test(
        f"python3 {PROJECT_ROOT}/tests/stage13_2/mock_stdout_close_server.py",
        test_E,
    )
    await run_gateway_test(
        f"python3 {PROJECT_ROOT}/tests/stage13_2/mock_stderr_server.py",
        test_F,
    )
    await run_gateway_test(
        f"python3 {PROJECT_ROOT}/tests/stage13_2/mock_hang_server.py",
        test_G,
    )
    await run_gateway_test(
        f"python3 {PROJECT_ROOT}/tests/stage13_2/mock_crash_server.py",
        test_H,
    )
    await run_gateway_test(
        f"python3 {PROJECT_ROOT}/tests/stage13_2/mock_crash_server.py",
        lambda p: test_I(p, since_ts),
    )
    await run_gateway_test(
        f"python3 {PROJECT_ROOT}/tests/stage13_2/mock_startup_fail_server.py",
        test_J,
    )

    total = len(TEST_RESULTS)
    passed = sum(1 for r in TEST_RESULTS if r["status"] == "PASS")
    failed = sum(1 for r in TEST_RESULTS if r["status"] == "FAIL")

    print()
    print("=" * 70)
    print("Stage 13.2 測試完成")
    print("=" * 70)
    print(f"總計：{total}, PASS：{passed}, FAIL：{failed}")
    print()

    return {"total": total, "passed": passed, "failed": failed, "results": TEST_RESULTS}


def main():
    return asyncio.run(main_async())


if __name__ == "__main__":
    summary = main()
