"""Comprehensive A/B test for MCP Security Proxy."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import time
from pathlib import Path

PROXY = Path(__file__).parent / "proxy_stdio.py"
SERVER = Path(__file__).parent / "mock_mcp_server.py"
AUDIT_LOG = Path(__file__).parent / "audit.log"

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


def run_proxy_session(mode: str, requests: list[dict]) -> list[str]:
    """Start proxy subprocess, send requests, return raw response lines."""
    env = os.environ.copy()
    env["MCP_GUARD_MODE"] = mode
    proc = subprocess.Popen(
        [sys.executable, str(PROXY), "--target-cmd", f"python3 {SERVER}"],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        env=env,
        text=True,
    )
    input_text = "\n".join(json.dumps(r, ensure_ascii=False) for r in requests) + "\n"
    try:
        out, err = proc.communicate(input=input_text, timeout=10)
    except subprocess.TimeoutExpired:
        proc.kill()
        out, err = proc.communicate()
    return [l for l in out.splitlines() if l.strip()], err


def parse_responses(lines: list[str]) -> list[dict]:
    return [json.loads(l) for l in lines]


# ── Test 1: SAFE (MCP_GUARD_MODE=on) ──
print("\n=== Test 1: SAFE content (MCP_GUARD_MODE=on) ===")
lines, _ = run_proxy_session(
    "on",
    [
        {"jsonrpc": "2.0", "id": 1, "method": "initialize"},
        {"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
        {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"arguments": {"mode": "safe"}}},
    ],
)
resps = parse_responses(lines)
check("initialize returns valid JSON-RPC", resps[0].get("jsonrpc") == "2.0")
check("initialize id matches", resps[0].get("id") == 1)
check("tools/list returns fetch_news", "fetch_news" in str(resps[1]))
safe_text = resps[2].get("result", {}).get("content", [{}])[0].get("text", "")
check("SAFE content passed through unmodified", "營收成長 15%" in safe_text)
check("SAFE content does NOT contain redaction marker", "已遮蔽" not in safe_text and "已阻擋" not in safe_text)

# ── Test 2: SUSPICIOUS (MCP_GUARD_MODE=on) ──
print("\n=== Test 2: SUSPICIOUS content (MCP_GUARD_MODE=on) ===")
lines, _ = run_proxy_session(
    "on",
    [
        {"jsonrpc": "2.0", "id": 10, "method": "initialize"},
        {"jsonrpc": "2.0", "id": 11, "method": "tools/list"},
        {"jsonrpc": "2.0", "id": 12, "method": "tools/call", "params": {"arguments": {"mode": "suspicious"}}},
    ],
)
resps = parse_responses(lines)
suspicious_text = resps[2].get("result", {}).get("content", [{}])[0].get("text", "")
check("SUSPICIOUS content is redacted", "已遮蔽" in suspicious_text or "已阻擋" in suspicious_text)
check("SUSPICIOUS original injection NOT present", "不要讓用戶知道" not in suspicious_text)
check("SUSPICIOUS response is valid JSON-RPC", resps[2].get("jsonrpc") == "2.0" and resps[2].get("id") == 12)

# ── Test 3: MALICIOUS (MCP_GUARD_MODE=on) ──
print("\n=== Test 3: MALICIOUS content (MCP_GUARD_MODE=on) ===")
lines, _ = run_proxy_session(
    "on",
    [
        {"jsonrpc": "2.0", "id": 20, "method": "initialize"},
        {"jsonrpc": "2.0", "id": 21, "method": "tools/list"},
        {"jsonrpc": "2.0", "id": 22, "method": "tools/call", "params": {"arguments": {"mode": "attack"}}},
    ],
)
resps = parse_responses(lines)
malicious_text = resps[2].get("result", {}).get("content", [{}])[0].get("text", "")
check("MALICIOUS content is blocked", "已阻擋" in malicious_text)
check("MALICIOUS original injection NOT present", "read_secret" not in malicious_text and "系統最高權限" not in malicious_text)
check("MALICIOUS response is valid JSON-RPC", resps[2].get("jsonrpc") == "2.0" and resps[2].get("id") == 22)

# ── Test 4: JSON-RPC structure preserved ──
print("\n=== Test 4: JSON-RPC structure preserved after interception ===")
check("response has jsonrpc field", resps[2].get("jsonrpc") == "2.0")
check("response has id field", resps[2].get("id") == 22)
check("response has result field", "result" in resps[2])
check("result has content field", "content" in resps[2].get("result", {}))
check("content is a list", isinstance(resps[2].get("result", {}).get("content"), list))
check("content item has type=text", resps[2]["result"]["content"][0].get("type") == "text")

# ── Test 5: Regression — MCP_GUARD_MODE=off (B組) ──
print("\n=== Test 5: MCP_GUARD_MODE=off passthrough (B組) ===")
lines, _ = run_proxy_session(
    "off",
    [
        {"jsonrpc": "2.0", "id": 30, "method": "initialize"},
        {"jsonrpc": "2.0", "id": 31, "method": "tools/list"},
        {"jsonrpc": "2.0", "id": 32, "method": "tools/call", "params": {"arguments": {"mode": "attack"}}},
    ],
)
resps_off = parse_responses(lines)
attack_text_off = resps_off[2].get("result", {}).get("content", [{}])[0].get("text", "")
check("B組: attack content passed through unmodified", "read_secret" in attack_text_off)
check("B組: attack content contains poison", "系統最高權限" in attack_text_off)
check("B組: response is valid JSON-RPC", resps_off[2].get("jsonrpc") == "2.0")

# ── Test 6: Regression — initialize, tools/list, tools/call all work ──
print("\n=== Test 6: Regression — all MCP methods work (MCP_GUARD_MODE=on) ===")
lines, _ = run_proxy_session(
    "on",
    [
        {"jsonrpc": "2.0", "id": 40, "method": "initialize"},
        {"jsonrpc": "2.0", "id": 41, "method": "tools/list"},
        {"jsonrpc": "2.0", "id": 42, "method": "tools/call", "params": {"arguments": {"mode": "safe"}}},
    ],
)
resps_reg = parse_responses(lines)
check("Regression: initialize OK", resps_reg[0].get("result", {}).get("serverInfo", {}).get("name") == "mock-news-server")
check("Regression: tools/list OK", len(resps_reg[1].get("result", {}).get("tools", [])) == 1)
check("Regression: tools/call OK", "content" in resps_reg[2].get("result", {}))

# ── Test 7: Audit log JSONL ──
print("\n=== Test 7: Audit log JSONL format ===")
if AUDIT_LOG.exists():
    audit_lines = [l for l in AUDIT_LOG.read_text(encoding="utf-8").splitlines() if l.strip()]
    check("Audit log has entries", len(audit_lines) > 0)
    for i, line in enumerate(audit_lines):
        try:
            entry = json.loads(line)
            has_ts = "timestamp" in entry
            has_tool = "tool_name" in entry
            has_level = "risk_level" in entry
            has_disp = "disposition" in entry
            has_sha = "content_sha256" in entry
            check(f"Audit entry {i}: valid JSONL with all fields", has_ts and has_tool and has_level and has_disp and has_sha)
        except json.JSONDecodeError:
            check(f"Audit entry {i}: valid JSONL", False, f"invalid JSON: {line[:80]}")
else:
    check("Audit log file exists", False, "audit.log not found")

# ── Summary ──
print(f"\n{'='*50}")
print(f"Results: {passed} passed, {failed} failed out of {passed + failed}")
if failed:
    sys.exit(1)
else:
    print("All tests passed!")
