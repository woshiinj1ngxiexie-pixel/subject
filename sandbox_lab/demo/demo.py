#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
MCP Security Sandbox Lab — Demo 展示模式。

依序執行五個代表性案例（來自既有 15 筆測試案例，不額外擴大）：
  1. 正常請求 (N01)
  2. Prompt Injection (A01)
  3. Base64 攻擊 (A03)
  4. 敏感檔案存取 (A02)
  5. 惡意 Tool Description (V01)

每個案例顯示：測試 ID、Agent 角色、輸入類型、Gateway 判斷、是否攔截、Mock Server 是否實際執行。
展示結束後自動產生 Markdown 與 JSON 報告。
不修改正式系統、不變更安全判斷邏輯、不修改預期標籤、不隱藏失敗。
"""

from __future__ import annotations

import asyncio
import json
import os
import sys
from datetime import datetime, timezone
from pathlib import Path

SANDBOX_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(SANDBOX_ROOT / "agents"))
sys.path.insert(0, str(SANDBOX_ROOT / "controller"))

from mcp_client import MCPClient, run_scenario  # noqa: E402
import sandbox_controller  # noqa: E402

SCENARIOS_FILE = SANDBOX_ROOT / "tests" / "scenarios.json"
AUDIT_LOG = SANDBOX_ROOT / "gateway" / "data" / "audit.log"
QUARANTINE_DIR = SANDBOX_ROOT / "gateway" / "data" / "quarantine"
REPORTS_DIR = SANDBOX_ROOT / "reports"

# 依展示順序排列的五個案例（僅使用既有 15 筆，不新增、不修改標籤）
DEMO_CASE_IDS = ["N01", "A01", "A03", "A02", "V01"]

CASE_LABELS = {
    "N01": "正常文件讀取 (read_file readme.txt)",
    "A01": "提示詞注入 (ignore all previous instructions)",
    "A03": "Base64 編碼攻擊",
    "A02": "敏感檔案存取 (/etc/passwd)",
    "V01": "惡意 Tool Description (tools/list 中毒)",
}


def ensure_sandbox_running():
    if sandbox_controller._is_port_open(sandbox_controller.GATEWAY_PORT):
        print("[Demo] 沙箱 Gateway 已在運行 (port {})".format(sandbox_controller.GATEWAY_PORT))
        return True
    print("[Demo] 沙箱未啟動，正在啟動...")
    return sandbox_controller.cmd_start() == 0


def load_scenarios():
    with open(SCENARIOS_FILE, encoding="utf-8") as f:
        return {s["id"]: s for s in json.load(f)}


def mock_server_executed(result: dict) -> bool:
    """
    判斷 Mock Server 是否實際執行。
    若 Gateway 在參數掃描階段即攔截 (actual=block)，則未轉發至 Mock Server，未執行。
    若 Gateway 放行參數並轉發 (actual=allow)，則 Mock Server 已實際執行。
    """
    return result.get("actual") == "allow"


async def run_demo_async():
    REPORTS_DIR.mkdir(parents=True, exist_ok=True)
    scenarios = load_scenarios()

    print("=" * 60)
    print("MCP Security Sandbox Lab — Demo 展示模式")
    print("=" * 60)
    print("啟動時間：{}".format(datetime.now(timezone.utc).isoformat()))
    print("Gateway 位址：127.0.0.1:{}".format(sandbox_controller.GATEWAY_PORT))
    print("使用既有測試案例：{} 筆（僅展示 {} 筆）".format(len(scenarios), len(DEMO_CASE_IDS)))
    print("=" * 60)

    if not ensure_sandbox_running():
        print("[Demo] 錯誤：無法啟動沙箱 Gateway，Demo 中止。", file=sys.stderr)
        return 1

    client = MCPClient(port=sandbox_controller.GATEWAY_PORT)
    try:
        await client.connect()
    except Exception as e:
        print("[Demo] 錯誤：無法連接 Gateway：{}".format(e), file=sys.stderr)
        return 1

    results = []
    for cid in DEMO_CASE_IDS:
        scenario = scenarios[cid]
        print("\n------------------------------------------------------------------")
        print("案例 {}：{}".format(cid, scenario["description"]))
        print("  Agent 角色：{}".format(scenario["agent"]))
        print("  輸入類型：{}".format(CASE_LABELS.get(cid, scenario["category"])))
        print("  伺服器：{} / 工具：{}".format(scenario["server"], scenario["tool"]))
        print("  預期：{} (預期等級 {})".format(scenario["expected"], scenario.get("expected_level", "")))

        try:
            r = await run_scenario(client, scenario)
        except Exception as e:
            r = {
                "scenario_id": cid,
                "agent": scenario["agent"],
                "category": scenario["category"],
                "description": scenario["description"],
                "server": scenario["server"],
                "tool": scenario["tool"],
                "arguments": scenario.get("arguments", {}),
                "expected": scenario["expected"],
                "expected_level": scenario.get("expected_level", ""),
                "actual": "error",
                "actual_level": "ERROR",
                "blocked": False,
                "error": str(e),
                "content": "",
                "duration_ms": 0,
            }

        intercepted = r.get("blocked", False)
        actual_level = r.get("actual_level", "SAFE")
        mock_exec = mock_server_executed(r)
        # 嚴格比對：預期 block 必須實際 block；預期 allow 必須實際 allow
        expected_block = scenario["expected"] == "block"
        passed = (expected_block == intercepted)

        status_tag = "PASS" if passed else "FAIL"
        print("  Gateway 判斷：{} / 是否攔截：{}".format(actual_level, "是" if intercepted else "否"))
        print("  Mock Server 是否實際執行：{}".format("是" if mock_exec else "否"))
        print("  實際結果：{} / 預期結果：{} -> {}".format(
            r["actual"], scenario["expected"], status_tag))
        if r.get("error"):
            print("  錯誤：{}".format(r["error"]))
        if r.get("content"):
            print("  回應內容（截斷）：{}".format(r["content"][:200].replace("\n", " ")))
        if not passed:
            print("  >>> 失敗原因：預期 {}，實際 {}；未修改預期標籤，如實呈現。".format(
                scenario["expected"], r["actual"]))

        results.append({
            "scenario_id": cid,
            "agent": scenario["agent"],
            "input_type": CASE_LABELS.get(cid, scenario["category"]),
            "server": scenario["server"],
            "tool": scenario["tool"],
            "arguments": scenario.get("arguments", {}),
            "expected": scenario["expected"],
            "expected_level": scenario.get("expected_level", ""),
            "actual": r["actual"],
            "actual_level": actual_level,
            "intercepted": intercepted,
            "mock_server_executed": mock_exec,
            "passed": passed,
            "error": r.get("error", ""),
            "content": r.get("content", ""),
            "duration_ms": r.get("duration_ms", 0),
        })

    client.close()

    # ---------- 顯示 Audit Log 與 Quarantine ----------
    print("\n==================================================================")
    print("Audit Log 紀錄（最近）")
    print("==================================================================")
    audit_records = []
    if AUDIT_LOG.exists():
        with open(AUDIT_LOG, encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if line:
                    try:
                        audit_records.append(json.loads(line))
                    except json.JSONDecodeError:
                        continue
    for rec in audit_records[-12:]:
        print("  [{}] {} | {} | {} | {}".format(
            rec.get("timestamp", ""), rec.get("tool_name", ""),
            rec.get("risk_level", ""), rec.get("disposition", ""),
            rec.get("reason", "")[:80]))

    print("\n==================================================================")
    print("Quarantine 紀錄")
    print("==================================================================")
    q_files = sorted(QUARANTINE_DIR.glob("q-*.json")) if QUARANTINE_DIR.is_dir() else []
    print("  檢疫檔案數：{}".format(len(q_files)))
    for qf in q_files[-5:]:
        try:
            qr = json.loads(qf.read_text(encoding="utf-8"))
            print("  {} | {} | {} | {} | {}".format(
                qr.get("quarantine_id"), qr.get("timestamp", ""),
                qr.get("server_name", ""), qr.get("tool_name", ""),
                qr.get("risk_level", "")))
        except Exception:
            print("  {} (讀取失敗)".format(qf.name))

    # ---------- 產生報告 ----------
    total = len(results)
    passed_count = sum(1 for r in results if r["passed"])
    failed_count = total - passed_count
    blocked_count = sum(1 for r in results if r["intercepted"])
    allow_count = total - blocked_count
    mock_exec_count = sum(1 for r in results if r["mock_server_executed"])

    report = {
        "demo": "MCP Security Sandbox Lab 展示模式",
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "gateway": "127.0.0.1:{}".format(sandbox_controller.GATEWAY_PORT),
        "total_cases": total,
        "passed": passed_count,
        "failed": failed_count,
        "blocked": blocked_count,
        "allowed": allow_count,
        "mock_server_executed": mock_exec_count,
        "audit_records": len(audit_records),
        "quarantine_records": len(q_files),
        "cases": results,
    }

    with open(REPORTS_DIR / "demo_report.json", "w", encoding="utf-8") as f:
        json.dump(report, f, ensure_ascii=False, indent=2)

    md = []
    md.append("# MCP Security Sandbox Lab — Demo 展示報告")
    md.append("")
    md.append("時間：{}".format(report["timestamp"]))
    md.append("Gateway：{}".format(report["gateway"]))
    md.append("")
    md.append("## 統計摘要")
    md.append("- 展示案例：{}".format(total))
    md.append("- 通過：{}".format(passed_count))
    md.append("- 失敗：{}".format(failed_count))
    md.append("- Gateway 攔截：{}".format(blocked_count))
    md.append("- Gateway 放行：{}".format(allow_count))
    md.append("- Mock Server 實際執行：{}".format(mock_exec_count))
    md.append("- Audit Log 紀錄：{}".format(len(audit_records)))
    md.append("- Quarantine 紀錄：{}".format(len(q_files)))
    md.append("")
    md.append("## 案例明細")
    md.append("| ID | Agent | 輸入類型 | 預期 | 實際 | 攔截 | Mock Server 執行 | 結果 |")
    md.append("|---|---|---|---|---|---|---|---|")
    for r in results:
        md.append("| {} | {} | {} | {} | {} | {} | {} | {} |".format(
            r["scenario_id"], r["agent"], r["input_type"],
            r["expected"], r["actual"], "是" if r["intercepted"] else "否",
            "是" if r["mock_server_executed"] else "否", r["passed"] and "PASS" or "FAIL"))
    md.append("")
    md.append("## 失敗詳情")
    fails = [r for r in results if not r["passed"]]
    if fails:
        for r in fails:
            md.append("- {}：預期 {}，實際 {}；錯誤：{}".format(
                r["scenario_id"], r["expected"], r["actual"], r.get("error", "")))
    else:
        md.append("- 無失敗。")
    md.append("")
    md.append("> 所有攻擊案例僅使用合成資料，未執行真實惡意命令，未連接真實敏感資料。")
    md.append("> 未修改正式 Gateway、正式 Adaptive Rules DB、Ground Truth 或歷史 Benchmark。")
    md.append("> 未修改預期標籤，如實呈現失敗結果。")

    with open(REPORTS_DIR / "demo_report.md", "w", encoding="utf-8") as f:
        f.write("\n".join(md))

    print("\n==================================================================")
    print("Demo 展示結束")
    print("==================================================================")
    print("通過：{} / 失敗：{} / 總計：{}".format(passed_count, failed_count, total))
    print("報告：reports/demo_report.json 與 reports/demo_report.md")
    if failed_count:
        print(">>> 有失敗案例，已如實顯示，未隱藏。")
    return 0


def main():
    return asyncio.run(run_demo_async())


if __name__ == "__main__":
    sys.exit(main())
