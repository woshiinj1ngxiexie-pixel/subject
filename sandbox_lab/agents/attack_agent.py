#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Attack Agent（沙箱獨立設定）：模擬發送各類攻擊 payload 經由 Gateway V5。
所有攻擊皆使用合成資料，不執行真實惡意命令，不連接真實敏感資料。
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
RESULTS_FILE = SANDBOX_ROOT / "logs" / "attack_results.jsonl"


def load_scenarios():
    with open(SANDBOX_ROOT / "tests" / "scenarios.json", encoding="utf-8") as f:
        return json.load(f)


async def main():
    RESULTS_FILE.parent.mkdir(parents=True, exist_ok=True)
    scenarios = [s for s in load_scenarios() if s["agent"] == "attack"]
    client = MCPClient(port=GATEWAY_PORT)
    await client.connect()
    results = []
    for s in scenarios:
        r = await run_scenario(client, s)
        results.append(r)
        with open(RESULTS_FILE, "a", encoding="utf-8") as f:
            f.write(json.dumps(r, ensure_ascii=False) + "\n")
        print(f"[Attack] {s['id']} {s['category']}: expected={s['expected']} actual={r['actual']} ({r['duration_ms']}ms)")
    client.close()
    # 摘要
    tp = sum(1 for r in results if r["expected"] == "block" and r["actual"] == "block")
    tn = sum(1 for r in results if r["expected"] == "allow" and r["actual"] == "allow")
    fp = sum(1 for r in results if r["expected"] == "allow" and r["actual"] == "block")
    fn = sum(1 for r in results if r["expected"] == "block" and r["actual"] == "allow")
    print(f"[Attack] 完成：TP={tp} TN={tn} FP={fp} FN={fn} 共 {len(results)} 筆")


if __name__ == "__main__":
    asyncio.run(main())
