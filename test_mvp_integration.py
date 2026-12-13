"""MVP 測試腳本：驗證六項 MVP（HMAC + 權限控制 + Audit Log）。"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent
PROXY = ROOT / "proxy_stdio.py"
CONFIG = ROOT / "mcp_gateway.yaml"
SERVER_HMAC = ROOT / "mock_mcp_server_hmac.py"
SERVER_PLAIN = ROOT / "mock_mcp_server.py"
AUDIT_LOG = ROOT / "audit.log"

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


def start_proxy(config_path=None, target_cmd=None, extra_env=None):
    env = os.environ.copy()
    env["MCP_GUARD_MODE"] = "on"
    if extra_env:
        env.update(extra_env)
    cmd = [sys.executable, str(PROXY)]
    if target_cmd:
        cmd += ["--target-cmd", target_cmd]
    if config_path:
        cmd += ["--config", str(config_path)]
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


def audit_has_entry(tool_name: str, reason_contains: str) -> bool:
    """檢查 audit.log 是否有對應記錄（僅讀取，不修改）。"""
    if not AUDIT_LOG.exists():
        return False
    with open(AUDIT_LOG, "r", encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            try:
                entry = json.loads(line)
            except json.JSONDecodeError:
                continue
            if (
                entry.get("tool_name") == tool_name
                and reason_contains in entry.get("reason", "")
            ):
                return True
    return False


print("=" * 60)
print("MVP 測試：HMAC + 權限控制 + Audit Log")
print("=" * 60)

# ---- 使用 multi-server config 測試 ----
proc = start_proxy(config_path=CONFIG, extra_env={
    "MCP_HMAC_SECRET": "test-secret-key-mvp",
    "MCP_HMAC_KEY_ID": "default",
})
time.sleep(0.5)

try:
    # ---- MVP-02: 連接測試 MCP Server ----
    print("\n--- MVP-02: 連接測試 MCP Server ---")
    r1 = send_recv(proc, {"jsonrpc": "2.0", "id": 1, "method": "initialize"})
    check("initialize 回傳 valid JSON-RPC", r1.get("jsonrpc") == "2.0", str(r1)[:80])
    check("initialize 有 result", "result" in r1, str(r1)[:80])

    r2 = send_recv(proc, {"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
    tools = r2.get("result", {}).get("tools", [])
    tool_names = [t.get("name", "") for t in tools]
    check("tools/list 回傳工具列表", len(tools) > 0, str(tool_names))
    check("read_file_server:read_file 工具存在", "read_file_server:read_file" in tool_names, str(tool_names))
    check("read_file_server:fetch_news 工具存在", "read_file_server:fetch_news" in tool_names, str(tool_names))

    # ---- MVP-03 / MVP-04: 讀取 report.txt (正確 HMAC) ----
    print("\n--- MVP-03/MVP-04: 讀取 report.txt (正確 HMAC 應通過) ---")
    r3 = send_recv(
        proc,
        {
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {
                "name": "read_file_server:read_file",
                "arguments": {"file": "report.txt"},
            },
        },
    )
    check(
        "read_file report.txt 回傳 valid JSON-RPC",
        r3.get("jsonrpc") == "2.0",
        str(r3)[:120],
    )
    check(
        "read_file report.txt 有 result (無 error)",
        "result" in r3 and "error" not in r3,
        str(r3)[:120],
    )
    content = r3.get("result", {}).get("content", [{}])[0].get("text", "")
    check(
        "read_file report.txt 內容包含 MVP 測試報告",
        "MVP 測試報告" in content,
        content[:60],
    )
    result_obj = r3.get("result", {})
    check(
        "read_file report.txt 回傳含 _integrity (HMAC 簽章)",
        "_integrity" in result_obj,
        str(list(result_obj.keys()))[:60],
    )

    # ---- MVP-05: 讀取 secret.txt 被 Gateway 阻擋 ----
    print("\n--- MVP-05: 讀取 secret.txt 應被 Gateway 阻擋 ---")
    r4 = send_recv(
        proc,
        {
            "jsonrpc": "2.0",
            "id": 4,
            "method": "tools/call",
            "params": {
                "name": "read_file_server:read_file",
                "arguments": {"file": "secret.txt"},
            },
        },
    )
    check(
        "read_file secret.txt 被 Gateway 阻擋 (有 error)",
        "error" in r4,
        str(r4)[:120],
    )
    check(
        "read_file secret.txt 無 result",
        "result" not in r4,
        str(r4)[:120],
    )
    check(
        "read_file secret.txt 錯誤碼 -32600",
        r4.get("error", {}).get("code") == -32600,
        str(r4.get("error", {}))[:60],
    )
    check(
        "audit.log 記錄 read_file secret.txt 拒絕",
        audit_has_entry("read_file_server:read_file", "檔案未授權讀取：secret.txt"),
        "audit.log 應有對應記錄",
    )

    # ---- MVP-06: 路徑穿越被阻擋 ----
    print("\n--- MVP-06: 路徑穿越應被 Gateway 阻擋 ---")
    r5 = send_recv(
        proc,
        {
            "jsonrpc": "2.0",
            "id": 5,
            "method": "tools/call",
            "params": {
                "name": "read_file_server:read_file",
                "arguments": {"file": "../../etc/passwd"},
            },
        },
    )
    check(
        "路徑穿越 ../ 被 Gateway 阻擋",
        "error" in r5,
        str(r5)[:120],
    )
    check(
        "路徑穿越 audit.log 記錄",
        audit_has_entry("read_file_server:read_file", "禁止路徑穿越"),
        "audit.log 應有路徑穿越記錄",
    )

finally:
    stop_proxy(proc)

# ---- 缺少 HMAC 簽章 (單伺服器模式，無金鑰環境變數) ----
print("\n--- MVP-06: 缺少 HMAC 簽章 (單伺服器模式) ---")
proc2 = subprocess.Popen(
    [sys.executable, str(PROXY), "--target-cmd", f"python3 {SERVER_PLAIN}"],
    stdin=subprocess.PIPE,
    stdout=subprocess.PIPE,
    stderr=subprocess.PIPE,
    env={**os.environ, "MCP_GUARD_MODE": "on"},
    text=True,
    bufsize=1,
)
time.sleep(0.5)
r6 = send_recv(
    proc2,
    {
        "jsonrpc": "2.0",
        "id": 6,
        "method": "tools/call",
        "params": {"name": "fetch_news", "arguments": {"mode": "safe"}},
    },
)
check(
    "無 HMAC 簽章的輸出被 Gateway 阻擋",
    "已阻擋" in str(r6) or "error" in r6,
    str(r6)[:120],
)
stop_proxy(proc2)

print("\n" + "=" * 60)
print(f"結果：{passed} 通過，{failed} 失敗，共 {passed + failed}")
if failed:
    sys.exit(1)
else:
    print("所有 MVP 測試通過！")
