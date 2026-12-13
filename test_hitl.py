"""MCP Security Proxy Human-in-the-Loop (HITL) 測試腳本。

測試案例：
1. 批准成功 → 工具正常執行
2. 拒絕 → 不執行，回錯誤
3. 逾時 → 不執行，回錯誤
4. 未授權工具即使批准也不能執行（權限檢查優先於核准）
5. 參數遭竄改檢查（核准綁定原始 arguments，不應允許竄改後的參數執行）
6. single-server 與 multi-server 相容
"""

from __future__ import annotations

import json
import os
import signal
import subprocess
import sys
import time
from pathlib import Path
from urllib import request as urllib_request, error as urllib_error

PROXY = Path(__file__).parent / "proxy_stdio.py"
CONFIG = Path(__file__).parent / "mcp_gateway.yaml"
APPROVAL_BASE = "http://127.0.0.1:8765"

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


def start_proxy(config_path: Path = None, target_cmd: str = None,
                timeout_seconds: int = 5):
    """啟動 proxy 子處理程序。"""
    cmd = [sys.executable, str(PROXY)]
    if target_cmd:
        cmd += ["--target-cmd", target_cmd]
    if config_path:
        cmd += ["--config", str(config_path)]
    env = os.environ.copy()
    env["MCP_GUARD_MODE"] = "on"
    proc = subprocess.Popen(
        cmd,
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        env=env,
        text=True,
        bufsize=1,
    )
    return proc


def send_recv(proc, request: dict, timeout: float = 10.0) -> dict:
    """發送 JSON-RPC 請求並讀取一行回應。"""
    line = json.dumps(request, ensure_ascii=False) + "\n"
    try:
        proc.stdin.write(line)
        proc.stdin.flush()
    except (BrokenPipeError, OSError):
        return {"error": "broken_pipe"}

    try:
        resp_line = proc.stdout.readline()
    except Exception:
        return {"error": "read_error"}

    if not resp_line:
        return {"error": "no_response"}

    try:
        return json.loads(resp_line.strip())
    except json.JSONDecodeError:
        return {"error": "invalid_json", "raw": resp_line.strip()[:100]}


def send_only(proc, request: dict) -> bool:
    """僅發送 JSON-RPC 請求，不讀取回應（用於需要核准的情況）。"""
    line = json.dumps(request, ensure_ascii=False) + "\n"
    try:
        proc.stdin.write(line)
        proc.stdin.flush()
        return True
    except (BrokenPipeError, OSError):
        return False


def recv_only(proc, timeout: float = 10.0) -> dict:
    """僅讀取一行 stdout 回應，不發送新請求。"""
    try:
        import select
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


def http_get(path: str, timeout: float = 5.0) -> dict:
    """GET 本地 HTTP 端點。"""
    url = APPROVAL_BASE + path
    try:
        with urllib_request.urlopen(url, timeout=timeout) as resp:
            body = resp.read().decode("utf-8")
            return json.loads(body) if body else {}
    except urllib_error.HTTPError as e:
        body = e.read().decode("utf-8", errors="replace")
        return {"error": f"HTTP {e.code}", "body": body}
    except Exception as e:
        return {"error": str(e)}


def http_post(path: str, timeout: float = 5.0) -> dict:
    """POST 本地 HTTP 端點（無 body）。"""
    url = APPROVAL_BASE + path
    data = b""
    req = urllib_request.Request(url, data=data, method="POST")
    try:
        with urllib_request.urlopen(req, timeout=timeout) as resp:
            body = resp.read().decode("utf-8")
            return json.loads(body) if body else {}
    except urllib_error.HTTPError as e:
        body = e.read().decode("utf-8", errors="replace")
        return {"error": f"HTTP {e.code}", "body": body}
    except Exception as e:
        return {"error": str(e)}


def wait_for_pending(timeout: float = 10.0) -> dict:
    """等待直到 /api/pending 有項目。"""
    deadline = time.time() + timeout
    while time.time() < deadline:
        result = http_get("/api/pending")
        pending = result.get("pending", [])
        if pending:
            return pending[0]
        time.sleep(0.2)
    return {}


# =====================================================================
# Test 1: 批准成功 → 工具正常執行 (multi-server)
# =====================================================================
print("\n=== Test 1: 批准成功 (multi-server) ===")
proc = start_proxy(config_path=CONFIG)
# initialize
resp = send_recv(proc, {"jsonrpc": "2.0", "id": 1, "method": "initialize"})
print(f"DEBUG init resp: {resp}")
check("initialize OK", resp.get("jsonrpc") == "2.0")

# tools/list
resp = send_recv(proc, {"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
check("tools/list OK", resp.get("jsonrpc") == "2.0")

# 發送需要核准的工具呼叫 (news_server:fetch_news)
send_only(proc, {
    "jsonrpc": "2.0", "id": 3, "method": "tools/call",
    "params": {"name": "news_server:fetch_news", "arguments": {"mode": "safe"}}
})

# 等待 pending 出現
pending = wait_for_pending(timeout=5)
check("pending request exists", "request_id" in pending)
check("pending tool is fetch_news", pending.get("tool_name") == "fetch_news")
check("pending server is news_server", pending.get("server_name") == "news_server")

req_id = pending["request_id"]

# 批准
result = http_post(f"/api/approve/{req_id}")
check("approve HTTP OK", result.get("approved") is True)

# 讀取回應（應該是 MCP Server 的結果）
resp = recv_only(proc, timeout=10.0)
content = resp.get("result", {}).get("content", [{}])[0].get("text", "")
check("approved tool returns result", resp.get("jsonrpc") == "2.0")
check("approved tool content passed", "營收成長 15%" in content)
check("approved tool id matches", resp.get("id") == 3)

stop_proxy(proc)

# =====================================================================
# Test 2: 拒絕 → 不執行 (multi-server)
# =====================================================================
print("\n=== Test 2: 拒絕 → 不執行 ===")
proc = start_proxy(config_path=CONFIG)
send_recv(proc, {"jsonrpc": "2.0", "id": 10, "method": "initialize"})
send_recv(proc, {"jsonrpc": "2.0", "id": 11, "method": "tools/list"})

send_only(proc, {
    "jsonrpc": "2.0", "id": 12, "method": "tools/call",
    "params": {"name": "echo_server:echo", "arguments": {"message": "test"}}
})

pending = wait_for_pending(timeout=5)
check("pending request exists (deny test)", "request_id" in pending)
req_id = pending["request_id"]

# 拒絕
result = http_post(f"/api/deny/{req_id}")
check("deny HTTP OK", result.get("denied") is True)

# 讀取回應（應該是錯誤，不是 MCP Server 結果）
resp = recv_only(proc, timeout=10.0)
check("denied tool returns error", "error" in resp)
check("denied tool has no result", "result" not in resp)
check("denied tool id matches", resp.get("id") == 12)

stop_proxy(proc)

# =====================================================================
# Test 3: 逾時 → 不執行 (multi-server, 短超時)
# =====================================================================
print("\n=== Test 3: 逾時 → 不執行 ===")
# 啟動 proxy，設定很短的核准超時（1 秒）
cmd = [sys.executable, str(PROXY), "--config", str(CONFIG)]
env = os.environ.copy()
env["MCP_GUARD_MODE"] = "on"
env["APPROVAL_DEFAULT_TIMEOUT_SECONDS"] = "1"
proc = subprocess.Popen(
    cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
    stderr=subprocess.PIPE, env=env, text=True, bufsize=1,
)

send_recv(proc, {"jsonrpc": "2.0", "id": 20, "method": "initialize"})
send_recv(proc, {"jsonrpc": "2.0", "id": 21, "method": "tools/list"})

send_only(proc, {
    "jsonrpc": "2.0", "id": 22, "method": "tools/call",
    "params": {"name": "news_server:fetch_news", "arguments": {"mode": "safe"}}
})

# 不批准，等待逾時
time.sleep(3)

# 讀取回應（應該是超時錯誤）
resp = recv_only(proc, timeout=10.0)
check("timeout tool returns error", "error" in resp)
check("timeout tool has no result", "result" not in resp)
check("timeout tool id matches", resp.get("id") == 22)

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

# =====================================================================
# Test 4: 未授權工具即使批准也不能執行 (權限檢查優先)
# =====================================================================
print("\n=== Test 4: 未授權工具即使批准也不能執行 ===")
proc = start_proxy(config_path=CONFIG)
send_recv(proc, {"jsonrpc": "2.0", "id": 30, "method": "initialize"})
send_recv(proc, {"jsonrpc": "2.0", "id": 31, "method": "tools/list"})

# 呼叫不在 allowed_tools 中的工具 (news_server:admin_tool 在 blocked_tools)
resp = send_recv(proc, {
    "jsonrpc": "2.0", "id": 32, "method": "tools/call",
    "params": {"name": "news_server:admin_tool", "arguments": {}}
})
check("unauthorized tool denied immediately", "error" in resp)
check("unauthorized tool error code", resp.get("error", {}).get("code") == -32600)

stop_proxy(proc)

# =====================================================================
# Test 5: 單伺服器模式下的核准流程
# =====================================================================
print("\n=== Test 5: Single-server 核准流程 ===")
proc = start_proxy(
    target_cmd=f"python3 {Path(__file__).parent / 'mock_mcp_server.py'}",
)
send_recv(proc, {"jsonrpc": "2.0", "id": 40, "method": "initialize"})
send_recv(proc, {"jsonrpc": "2.0", "id": 41, "method": "tools/list"})

# 單伺服器模式下沒有 require_approval_tools 設定，應該直接執行
resp = send_recv(proc, {
    "jsonrpc": "2.0", "id": 42, "method": "tools/call",
    "params": {"name": "fetch_news", "arguments": {"mode": "safe"}}
})
content = resp.get("result", {}).get("content", [{}])[0].get("text", "")
check("single-server tool executes directly", "營收成長 15%" in content)

stop_proxy(proc)

# =====================================================================
# Test 6: 參數竄改防護 (核准綁定原始 arguments)
# =====================================================================
print("\n=== Test 6: 參數竄改防護 ===")
proc = start_proxy(config_path=CONFIG)
send_recv(proc, {"jsonrpc": "2.0", "id": 50, "method": "initialize"})
send_recv(proc, {"jsonrpc": "2.0", "id": 51, "method": "tools/list"})

# 發送需要核准的工具呼叫，原始 arguments 為 {"mode": "safe"}
send_only(proc, {
    "jsonrpc": "2.0", "id": 52, "method": "tools/call",
    "params": {"name": "news_server:fetch_news", "arguments": {"mode": "safe"}}
})

pending = wait_for_pending(timeout=5)
check("pending request exists (tamper test)", "request_id" in pending)
req_id = pending["request_id"]
check("pending arguments are original", pending.get("arguments") == {"mode": "safe"})
check("pending tool is fetch_news", pending.get("tool_name") == "fetch_news")
check("pending server is news_server", pending.get("server_name") == "news_server")

# 嘗試透過 HTTP 修改 arguments（模擬竄改嘗試）
# 由於沒有修改 arguments 的 HTTP 端點，這裡驗證 pending 中的 arguments 不可變
pending_again = http_get("/api/pending")
pending_items = pending_again.get("pending", [])
tamper_check = any(
    p.get("request_id") == req_id and p.get("arguments") == {"mode": "safe"}
    for p in pending_items
)
check("arguments not tampered via HTTP", tamper_check)

# 批准（使用原始 request_id，原始 arguments）
result = http_post(f"/api/approve/{req_id}")
check("approve HTTP OK", result.get("approved") is True)

# 讀取回應，確認執行的參數與原始請求一致
resp = recv_only(proc, timeout=10.0)
content = resp.get("result", {}).get("content", [{}])[0].get("text", "")
check("tamper-protected tool returns result", resp.get("jsonrpc") == "2.0")
check("tamper-protected tool id matches", resp.get("id") == 52)
check("original arguments executed (not tampered)",
      "營收成長 15%" in content and "attack" not in content)

stop_proxy(proc)

# =====================================================================
# Test 7: CSRF 防護 — 惡意 Origin 被拒絕
# =====================================================================
print("\n=== Test 7: CSRF 防護 ===")
proc = start_proxy(config_path=CONFIG)
send_recv(proc, {"jsonrpc": "2.0", "id": 60, "method": "initialize"})
send_recv(proc, {"jsonrpc": "2.0", "id": 61, "method": "tools/list"})

send_only(proc, {
    "jsonrpc": "2.0", "id": 62, "method": "tools/call",
    "params": {"name": "news_server:fetch_news", "arguments": {"mode": "safe"}}
})

pending = wait_for_pending(timeout=5)
check("pending request exists (CSRF test)", "request_id" in pending)
req_id = pending["request_id"]

# 嘗試用惡意 Origin 批准（應該被拒絕）
# 使用原始 Socket 以確保 Origin 標頭被發送
import socket
sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
sock.settimeout(5)
sock.connect(("127.0.0.1", 8765))
csrf_request = (
    f"POST /api/approve/{req_id} HTTP/1.1\r\n"
    f"Host: 127.0.0.1:8765\r\n"
    f"Origin: http://evil.com\r\n"
    f"Content-Length: 0\r\n"
    f"\r\n"
)
sock.sendall(csrf_request.encode("utf-8"))
csrf_response = sock.recv(4096).decode("utf-8", errors="replace")
sock.close()

csrf_status_line = csrf_response.split("\r\n")[0] if csrf_response else ""
check("CSRF: evil.com Origin returns 403", "403" in csrf_status_line)
check("CSRF: evil.com Origin body mentions CSRF", "CSRF" in csrf_response)

# 確認請求仍在 pending（未被核准）
pending_after = http_get("/api/pending")
still_pending = any(
    p.get("request_id") == req_id for p in pending_after.get("pending", [])
)
check("CSRF: request still pending after rejected Origin", still_pending)

# 用正常來源（無 Origin 或 localhost）批准應該成功
result = http_post(f"/api/approve/{req_id}")
check("CSRF: normal approve still works", result.get("approved") is True)

resp = recv_only(proc, timeout=10.0)
check("CSRF: approved tool returns result", resp.get("jsonrpc") == "2.0")
content = resp.get("result", {}).get("content", [{}])[0].get("text", "")
check("CSRF: approved tool content passed", "營收成長 15%" in content)

stop_proxy(proc)

# =====================================================================
# Summary
# =====================================================================
print(f"\n{'='*50}")
print(f"Results: {passed} passed, {failed} failed out of {passed + failed}")
if failed:
    sys.exit(1)
else:
    print("All HITL tests passed!")
