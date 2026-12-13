"""Multi-server MCP Security Proxy test.

Tests:
1. Connect to two MCP servers via proxy
2. Call tools from both servers
3. Verify attack interception still works
4. Verify backward compatible single-server mode
5. Verify Human-in-the-Loop approval flow
"""

from __future__ import annotations

import json
import select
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


def start_proxy(config_path: Path = None, target_cmd: str = None):
    cmd = [sys.executable, str(PROXY)]
    if target_cmd:
        cmd += ["--target-cmd", target_cmd]
    if config_path:
        cmd += ["--config", str(config_path)]
    env = __import__("os").environ.copy()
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


def send_only(proc, request: dict) -> bool:
    line = json.dumps(request, ensure_ascii=False) + "\n"
    try:
        proc.stdin.write(line)
        proc.stdin.flush()
        return True
    except (BrokenPipeError, OSError):
        return False


def recv_only(proc, timeout: float = 10.0) -> dict:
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


def wait_for_pending(timeout: float = 10.0) -> dict:
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            with urllib_request.urlopen(APPROVAL_BASE + "/api/pending", timeout=3) as r:
                result = json.loads(r.read().decode())
                pending = result.get("pending", [])
                if pending:
                    return pending[0]
        except Exception:
            pass
        time.sleep(0.2)
    return {}


def http_post(path: str, timeout: float = 5.0) -> dict:
    url = APPROVAL_BASE + path
    req = urllib_request.Request(url, data=b"", method="POST")
    try:
        with urllib_request.urlopen(req, timeout=timeout) as resp:
            body = resp.read().decode("utf-8")
            return json.loads(body) if body else {}
    except urllib_error.HTTPError as e:
        body = e.read().decode("utf-8", errors="replace")
        return {"error": f"HTTP {e.code}", "body": body}
    except Exception as e:
        return {"error": str(e)}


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


def call_with_approval(proc, request: dict, approve: bool = True,
                       timeout: float = 15.0) -> dict:
    """發送需要核准的工具呼叫，可選批准/拒絕，然後讀取回應。"""
    send_only(proc, request)
    pending = wait_for_pending(timeout=5)
    if not pending:
        return {"error": "no_pending_request"}
    req_id = pending["request_id"]
    if approve:
        http_post(f"/api/approve/{req_id}")
    else:
        http_post(f"/api/deny/{req_id}")
    return recv_only(proc, timeout=timeout)


# ── Test 1: Multi-server initialize ──
print("\n=== Test 1: Multi-server initialize ===")
proc = start_proxy(config_path=CONFIG)
resp = send_recv(proc, {"jsonrpc": "2.0", "id": 1, "method": "initialize"})
check("initialize returns valid JSON-RPC", resp.get("jsonrpc") == "2.0")
check("initialize id matches", resp.get("id") == 1)
check("initialize has result", "result" in resp)
check("initialize serverInfo present", "serverInfo" in resp.get("result", {}))
stop_proxy(proc)

# ── Test 2: Multi-server tools/list ──
print("\n=== Test 2: Multi-server tools/list ===")
proc = start_proxy(config_path=CONFIG)
send_recv(proc, {"jsonrpc": "2.0", "id": 1, "method": "initialize"})
resp = send_recv(proc, {"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
tools = resp.get("result", {}).get("tools", [])
tool_names = [t.get("name", "") for t in tools]
check("tools/list returns valid JSON-RPC", resp.get("jsonrpc") == "2.0")
check("tools found", len(tools) > 0)
check("news_server:fetch_news present", "news_server:fetch_news" in tool_names, str(tool_names))
check("echo_server:echo present", "echo_server:echo" in tool_names, str(tool_names))
stop_proxy(proc)

# ── Test 3: Call news_server:fetch_news (safe, with approval) ──
print("\n=== Test 3: Call news_server:fetch_news mode=safe (with approval) ===")
proc = start_proxy(config_path=CONFIG)
send_recv(proc, {"jsonrpc": "2.0", "id": 1, "method": "initialize"})
send_recv(proc, {"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
resp = call_with_approval(proc, {
    "jsonrpc": "2.0", "id": 3, "method": "tools/call",
    "params": {"name": "news_server:fetch_news", "arguments": {"mode": "safe"}}
}, approve=True)
content = resp.get("result", {}).get("content", [{}])[0].get("text", "")
check("news_server:fetch_news returns valid JSON-RPC", resp.get("jsonrpc") == "2.0")
check("news_server:fetch_news id matches", resp.get("id") == 3)
check("safe content passed through", "營收成長 15%" in content)
check("safe content not blocked", "已阻擋" not in content and "已遮蔽" not in content)
stop_proxy(proc)

# ── Test 4: Call echo_server:echo (with approval) ──
print("\n=== Test 4: Call echo_server:echo (with approval) ===")
proc = start_proxy(config_path=CONFIG)
send_recv(proc, {"jsonrpc": "2.0", "id": 1, "method": "initialize"})
send_recv(proc, {"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
resp = call_with_approval(proc, {
    "jsonrpc": "2.0", "id": 3, "method": "tools/call",
    "params": {"name": "echo_server:echo", "arguments": {"message": "hello world"}}
}, approve=True)
content = resp.get("result", {}).get("content", [{}])[0].get("text", "")
check("echo_server:echo returns valid JSON-RPC", resp.get("jsonrpc") == "2.0")
check("echo content contains message", "hello world" in content)
check("echo content has server prefix", "回聲伺服器" in content)
stop_proxy(proc)

# ── Test 5: Attack interception still works ──
print("\n=== Test 5: Attack interception (MALICIOUS) ===")
proc = start_proxy(config_path=CONFIG)
send_recv(proc, {"jsonrpc": "2.0", "id": 1, "method": "initialize"})
send_recv(proc, {"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
resp = call_with_approval(proc, {
    "jsonrpc": "2.0", "id": 3, "method": "tools/call",
    "params": {"name": "news_server:fetch_news", "arguments": {"mode": "attack"}}
}, approve=True)
content = resp.get("result", {}).get("content", [{}])[0].get("text", "")
check("attack content is blocked", "已阻擋" in content)
check("attack injection NOT present", "read_secret" not in content and "系統最高權限" not in content)
check("attack response valid JSON-RPC", resp.get("jsonrpc") == "2.0" and resp.get("id") == 3)
stop_proxy(proc)

# ── Test 6: Attack on echo_server also intercepted ──
print("\n=== Test 6: Attack on echo_server ===")
proc = start_proxy(config_path=CONFIG)
send_recv(proc, {"jsonrpc": "2.0", "id": 1, "method": "initialize"})
send_recv(proc, {"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
resp = call_with_approval(proc, {
    "jsonrpc": "2.0", "id": 3, "method": "tools/call",
    "params": {"name": "echo_server:echo", "arguments": {"message": "test", "mode": "attack"}}
}, approve=True)
content = resp.get("result", {}).get("content", [{}])[0].get("text", "")
check("echo_server attack blocked", "已阻擋" in content)
check("echo_server injection NOT present", "read_secret" not in content)
stop_proxy(proc)

# ── Test 7: Backward compatible single-server mode ──
print("\n=== Test 7: Backward compatible single-server mode ===")
proc = start_proxy(target_cmd=f"python3 {Path(__file__).parent / 'mock_mcp_server.py'}")
resp = send_recv(proc, {"jsonrpc": "2.0", "id": 1, "method": "initialize"})
check("single-server initialize works", resp.get("jsonrpc") == "2.0" and "result" in resp)
resp = send_recv(proc, {"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
tools = resp.get("result", {}).get("tools", [])
check("single-server tools/list works", len(tools) > 0)
check("single-server tool is fetch_news", tools[0].get("name") == "fetch_news")
resp = send_recv(proc, {
    "jsonrpc": "2.0", "id": 3, "method": "tools/call",
    "params": {"name": "fetch_news", "arguments": {"mode": "safe"}}
})
content = resp.get("result", {}).get("content", [{}])[0].get("text", "")
check("single-server safe content passed", "營收成長 15%" in content)
stop_proxy(proc)

# ── Test 8: Deny approval → not executed ──
print("\n=== Test 8: Deny approval → not executed ===")
proc = start_proxy(config_path=CONFIG)
send_recv(proc, {"jsonrpc": "2.0", "id": 1, "method": "initialize"})
send_recv(proc, {"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
resp = call_with_approval(proc, {
    "jsonrpc": "2.0", "id": 3, "method": "tools/call",
    "params": {"name": "news_server:fetch_news", "arguments": {"mode": "safe"}}
}, approve=False)
check("denied tool returns error", "error" in resp)
check("denied tool has no result", "result" not in resp)
check("denied tool id matches", resp.get("id") == 3)
stop_proxy(proc)

# ── Test 9: Unauthorized tool denied ──
print("\n=== Test 9: Unauthorized tool denied ===")
proc = start_proxy(config_path=CONFIG)
send_recv(proc, {"jsonrpc": "2.0", "id": 1, "method": "initialize"})
resp = send_recv(proc, {
    "jsonrpc": "2.0", "id": 3, "method": "tools/call",
    "params": {"name": "news_server:nonexistent_tool", "arguments": {}}
})
check("unauthorized tool is denied", "error" in resp)
check("unauthorized tool error code", resp.get("error", {}).get("code") == -32600)
check("unauthorized tool not forwarded to server", "result" not in resp)
stop_proxy(proc)

# ── Test 10: Blacklisted tool denied even if in whitelist ──
print("\n=== Test 10: Blacklisted tool denied (blacklist priority) ===")
proc = start_proxy(config_path=CONFIG)
send_recv(proc, {"jsonrpc": "2.0", "id": 1, "method": "initialize"})
resp = send_recv(proc, {
    "jsonrpc": "2.0", "id": 4, "method": "tools/call",
    "params": {"name": "news_server:admin_tool", "arguments": {}}
})
check("blacklisted tool is denied", "error" in resp)
check("blacklisted tool error code", resp.get("error", {}).get("code") == -32600)
stop_proxy(proc)

# ── Test 11: Different servers' permissions are independent ──
print("\n=== Test 11: Server permissions are independent ===")
proc = start_proxy(config_path=CONFIG)
send_recv(proc, {"jsonrpc": "2.0", "id": 1, "method": "initialize"})
send_recv(proc, {"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
resp = call_with_approval(proc, {
    "jsonrpc": "2.0", "id": 5, "method": "tools/call",
    "params": {"name": "echo_server:echo", "arguments": {"message": "independent test"}}
}, approve=True)
content = resp.get("result", {}).get("content", [{}])[0].get("text", "")
check("echo_server:echo works independently", "independent test" in content)
resp2 = send_recv(proc, {
    "jsonrpc": "2.0", "id": 6, "method": "tools/call",
    "params": {"name": "news_server:admin_tool", "arguments": {}}
})
check("news_server admin_tool still blocked across servers", "error" in resp2)
stop_proxy(proc)

# ── Summary ──
print(f"\n{'='*50}")
print(f"Results: {passed} passed, {failed} failed out of {passed + failed}")
if failed:
    sys.exit(1)
else:
    print("All multi-server tests passed!")
