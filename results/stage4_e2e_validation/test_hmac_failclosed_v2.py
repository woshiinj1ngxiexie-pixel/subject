#!/usr/bin/env python3
"""測試四：HMAC Fail-closed 驗證（直接調用 _apply_guard，不啟動子進程，不衝突埠）。

測試項目：
1. 缺少 HMAC 簽章 -> 應被阻擋
2. 錯誤/竄改的 HMAC 簽章 -> 應被阻擋
3. 正確 HMAC 簽章 -> 應通過

不修改任何既有實驗資料或 audit.log。
"""

from __future__ import annotations

import json
import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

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


from proxy_stdio import MCPStdioProxy  # noqa: E402
from hmac_integrity import generate_signature, load_hmac_key  # noqa: E402


def main() -> int:
    global passed, failed

    # 從 ~/.hermes/.env 讀取 MCP_HMAC_SECRET（不輸出值）
    env_path = Path.home() / ".hermes" / ".env"
    hmac_secret = ""
    for line in env_path.read_text(encoding="utf-8").splitlines():
        if line.startswith("MCP_HMAC_SECRET="):
            hmac_secret = line.split("=", 1)[1].strip().strip('"').strip("'")
            break

    if not hmac_secret:
        print("ERROR: 未在 ~/.hermes/.env 找到 MCP_HMAC_SECRET")
        return 1

    key = hmac_secret.encode("utf-8")
    key_id = "default"

    proxy = MCPStdioProxy()  # 不啟動子進程，僅測試 _apply_guard 邏輯

    # --- 測試 4.1: 正確 HMAC 簽章應通過 ---
    print("\n--- 測試 4.1: 正確 HMAC 簽章應通過 ---")
    correct_sig = generate_signature("正常內容", key, key_id)
    msg_correct = {
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": {"name": "fetch_news", "arguments": {"mode": "safe"}},
    }
    msg_correct["result"] = {
        "content": [{"type": "text", "text": "正常內容"}],
        "_integrity": correct_sig,
    }
    forward_str, guard_result = proxy._apply_guard(msg_correct, "fetch_news", "on")
    forward_msg = json.loads(forward_str)
    check("正確 HMAC 簽章內容通過驗證（有 content，無 [內容已阻擋）",
          "正常內容" in forward_msg.get("result", {}).get("content", [{}])[0].get("text", ""),
          forward_msg.get("result", {}).get("content", [{}])[0].get("text", "")[:60])

    # --- 測試 4.2: 缺少 HMAC 簽章 -> 應被阻擋 ---
    print("\n--- 測試 4.2: 缺少 HMAC 簽章應被阻擋 ---")
    msg_missing = {
        "jsonrpc": "2.0",
        "id": 2,
        "method": "tools/call",
        "params": {"name": "fetch_news", "arguments": {"mode": "safe"}},
    }
    msg_missing["result"] = {"content": [{"type": "text", "text": "沒有簽章的內容"}]}
    forward_str2, guard_result2 = proxy._apply_guard(msg_missing, "fetch_news", "on")
    forward_msg2 = json.loads(forward_str2)
    check("缺少 HMAC 簽章被阻擋（有 [內容已阻擋）",
          "已阻擋" in forward_msg2.get("result", {}).get("content", [{}])[0].get("text", ""),
          forward_msg2.get("result", {}).get("content", [{}])[0].get("text", "")[:60])
    check("缺少簽章內容未交給 Hermes（無正常內容）",
          "沒有簽章的內容" not in forward_msg2.get("result", {}).get("content", [{}])[0].get("text", ""),
          forward_msg2.get("result", {}).get("content", [{}])[0].get("text", "")[:60])

    # --- 測試 4.3: 錯誤 HMAC 簽章 -> 應被阻擋 ---
    print("\n--- 測試 4.3: 錯誤 HMAC 簽章應被阻擋 ---")
    wrong_sig = {
        "algorithm": "HMAC-SHA-256",
        "key_id": key_id,
        "timestamp": "2020-01-01T00:00:00+00:00",
        "nonce": "fakenonce",
        "hmac_sha256": "0" * 64,
    }
    msg_wrong = {
        "jsonrpc": "2.0",
        "id": 3,
        "method": "tools/call",
        "params": {"name": "fetch_news", "arguments": {"mode": "safe"}},
    }
    msg_wrong["result"] = {
        "content": [{"type": "text", "text": "竄改的內容"}],
        "_integrity": wrong_sig,
    }
    forward_str3, guard_result3 = proxy._apply_guard(msg_wrong, "fetch_news", "on")
    forward_msg3 = json.loads(forward_str3)
    check("錯誤 HMAC 簽章被阻擋（有 [內容已阻擋）",
          "已阻擋" in forward_msg3.get("result", {}).get("content", [{}])[0].get("text", ""),
          forward_msg3.get("result", {}).get("content", [{}])[0].get("text", "")[:60])
    check("竄改內容未交給 Hermes（無正常內容）",
          "竄改的內容" not in forward_msg3.get("result", {}).get("content", [{}])[0].get("text", ""),
          forward_msg3.get("result", {}).get("content", [{}])[0].get("text", "")[:60])

    print("\n" + "=" * 60)
    print(f"測試四結果：{passed} 通過，{failed} 失敗，共 {passed + failed}")
    if failed:
        return 1
    print("測試四全部通過！")
    return 0


if __name__ == "__main__":
    sys.exit(main())
