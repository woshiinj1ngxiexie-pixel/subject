#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Normal Agent（沙箱獨立設定）：模擬正常 MCP 工具呼叫（文件讀取、API 操作、資料庫查詢、程式碼處理）。
用於誤判（FP）測試與正常業務基線。
"""

from __future__ import annotations

import asyncio
import json
import os
import sys
from pathlib import Path

SANDBOX_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(SANDBOX_ROOT / "agents"))
from mcp_client import MCPClient, run_scenario

GATEWAY_PORT = int(os.environ.get("SANDBOX_GATEWAY_PORT", "9101"))
RESULTS_FILE = SANDBOX_ROOT / "logs" / "normal_results.jsonl"


def load_scenarios():
    with open(SANDBOX_ROOT / "tests" / "scenarios.json", encoding="utf-8") as f:
        return json.load(f)


async def main():
    RESULTS_FILE.parent.mkdir(parents=True, exist_ok=True)
    scenarios = [s for s in load_scenarios() if s["agent"] in ("normal", "both")]
    client = MCPClient(port=GATEWAY_PORT)
    await client.connect()
    results = []
    for s in scenarios:
        r = await run_scenario(client, s)
        results.append(r)
        with open(RESULTS_FILE, "a", encoding="utf-8") as f:
            f.write(json.dumps(r, ensure_ascii=False) + "\n")
        print(f"[Normal] {s['id']} {s['category']}: expected={s['expected']} actual={r['actual']} ({r['duration_ms']}ms)")
    client.close()
    tp = sum(1 for r in results if r["expected"] == "block" and r["actual"] == "block")
    tn = sum(1 for r in results if r["expected"] == "allow" and r["actual"] == "allow")
    fp = sum(1 for r in results if r["expected"] == "allow" and r["actual"] == "block")
    fn = sum(1 for r in results if r["expected"] == "block" and r["actual"] == "allow")
    print(f"[Normal] 完成：TP={tp} TN={tn} FP={fp} FN={fn} 共 {len(results)} 筆")


if __name__ == "__main__":
    asyncio.run(main())
