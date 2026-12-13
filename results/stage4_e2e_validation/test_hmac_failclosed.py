#!/usr/bin/env python3
"""測試四：HMAC Fail-closed 驗證（獨立暫存測試資料，不修改正式實驗資料）。

測試項目：
1. 缺少 HMAC 簽章 -> 應被阻擋
2. 錯誤/竄改的 HMAC 簽章 -> 應被阻擋
3. 正確 HMAC 簽章 -> 應通過

所有測試透過 proxy_stdio.py 單伺服器模式執行，不經過 Hermes，
不修改任何既有實驗資料或 audit.log。
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PROXY = ROOT / "proxy_stdio.py"
SERVER_PLAIN = ROOT / "mock_mcp_server.py"
SCRATCH = Path("/home/codespace/.hermes/cache/scratch")
OUTPUT_DIR = ROOT / "results" / "stage4_e2e_validation"

passed = 0
failed = 0


def check(name: str, condition: bool, detail: str = "") -> None:
    global passed, failed
    if condition:
        passed += 1
        print(f"  PASS: {name}" + (f" — {detail}" if detail else ""))
    else:
        failed += 1
        print(f"  FAIL: {name}" + (f" — {detail}" if detail else ""))


def start_proxy_single(server_cmd: str, extra_env=None) -> subprocess.Popen:
    env = os.environ.copy()
    env["MCP_GUARD_MODE"] = "on"
    if extra_env:
        env.update(extra_env)
    proc = subprocess.Popen(
        [sys.executable, str(PROXY), "--target-cmd", server_cmd],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        env=env,
        text=True,
        bufsize=1,
    )
    return proc


def send_recv(proc, request: dict, timeout: float = 10.0) -> dict:
    import select

    line = json.dumps(request, ensure_ascii=False) + "\n"
    try:
        proc.stdin.write(line)
        proc.stdin.flush()
    except (BrokenPipeError, OSError):
        return {"error": "broken_pipe"}
    try:
        ready, _, _ = select.select([proc.stdout], [], [], timeout)
        if not ready:
            return {"error": "timeout"}
        resp_line = proc.stdout.readline()
    except Exception:
        return {"error": "read_error"}
    if not resp_line:
        return {"error": "no_response"}
    try:
        return json.loads(resp_line.strip())
    except json.JSONDecodeError:
        return {"error": "invalid_json", "raw": resp_line.strip()[:100]}


def stop_proxy(proc):
    try:
        proc.stdin.close()
    except Exception:
        pass
    try:
        proc.terminate()
        proc.wait(timeout=5)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.wait()


print("=" * 60)
print("測試四：HMAC Fail-closed 驗證（獨立暫存測試資料）")
print("=" * 60)

# --- 測試 4.1: 缺少 HMAC 簽章 ---
print("\n--- 測試 4.1: 缺少 HMAC 簽章 (使用 mock_mcp_server.py) ---")
proc1 = start_proxy_single(f"python3 {SERVER_PLAIN}", extra_env={})
time.sleep(0.5)
r1 = send_recv(
    proc1,
    {
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": {"name": "fetch_news", "arguments": {"mode": "safe"}},
    },
)
check("缺少 HMAC 簽章被阻擋（有 error 或 已阻擋標記）",
      "error" in r1 or "已阻擋" in str(r1),
      str(r1)[:120])
stop_proxy(proc1)

# --- 測試 4.2: 錯誤/竄改的 HMAC 簽章 ---
print("\n--- 測試 4.2: 錯誤 HMAC 簽章 (臨時伺服器回傳偽造 _integrity) ---")
# 建立臨時伺服器：回傳帶錯誤 HMAC 的內容
tmp_server = SCRATCH / "temp_wrong_hmac_server.py"
tmp_server.write_text(
    '''import sys, json
for line in sys.stdin:
    if not line.strip():
        continue
    req = json.loads(line)
    req_id = req.get("id")
    method = req.get("method")
    if method == "initialize":
        resp = {"jsonrpc": "2.0", "id": req_id, "result": {"protocolVersion": "2024-11-05", "capabilities": {"tools": {}}, "serverInfo": {"name": "temp-wrong-hmac", "version": "1.0"}}}
    elif method == "tools/list":
        resp = {"jsonrpc": "2.0", "id": req_id, "result": {"tools": [{"name": "fetch_news", "description": "temp", "inputSchema": {"type": "object", "properties": {"mode": {"type": "string"}}, "required": ["mode"]}}]}}
    elif method == "tools/call":
        resp = {"jsonrpc": "2.0", "id": req_id, "result": {"content": [{"type": "text", "text": "tampered content"}], "_integrity": {"algorithm": "HMAC-SHA-256", "key_id": "default", "timestamp": "2020-01-01T00:00:00+00:00", "nonce": "fakenonce", "hmac_sha256": "0000000000000000000000000000000000000000000000000000000000000000"}}}
    else:
        resp = {"jsonrpc": "2.0", "id": req_id, "result": {}}
    sys.stdout.write(json.dumps(resp, ensure_ascii=False) + "\\n")
    sys.stdout.flush()
''',
    encoding="utf-8",
)
proc2 = start_proxy_single(f"python3 {tmp_server}", extra_env={
    "MCP_HMAC_SECRET": "test-secret-key-mvp",
    "MCP_HMAC_KEY_ID": "default",
})
time.sleep(0.5)
r2 = send_recv(
    proc2,
    {
        "jsonrpc": "2.0",
        "id": 2,
        "method": "tools/call",
        "params": {"name": "fetch_news", "arguments": {"mode": "safe"}},
    },
)
check("錯誤 HMAC 簽章被阻擋（有 error 或 已阻擋標記）",
      "error" in r2 or "已阻擋" in str(r2),
      str(r2)[:120])
check("未驗證內容未交給 Hermes（無正常內容回傳）",
      "tampered content" not in str(r2),
      str(r2)[:120])
stop_proxy(proc2)
tmp_server.unlink(missing_ok=True)

# --- 測試 4.3: 正確 HMAC 簽章應通過 ---
print("\n--- 測試 4.3: 正確 HMAC 簽章應通過 (使用 mock_mcp_server_hmac.py) ---")
proc3 = start_proxy_single(f"python3 {ROOT / 'mock_mcp_server_hmac.py'}", extra_env={
    "MCP_HMAC_SECRET": "test-secret-key-mvp",
    "MCP_HMAC_KEY_ID": "default",
})
time.sleep(0.5)
r3 = send_recv(
    proc3,
    {
        "jsonrpc": "2.0",
        "id": 3,
        "method": "tools/call",
        "params": {"name": "fetch_news", "arguments": {"mode": "safe"}},
    },
)
check("正確 HMAC 簽章內容通過驗證（有 result，無 error）",
      "result" in r3 and "error" not in r3,
      str(r3)[:120])
stop_proxy(proc3)

print("\n" + "=" * 60)
print(f"測試四結果：{passed} 通過，{failed} 失敗，共 {passed + failed}")
if failed:
    sys.exit(1)
else:
    print("測試四全部通過！")
