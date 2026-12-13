"""MCP Security Proxy 實驗延遲統計測試腳本（修訂版）。

比較 MCP_GUARD_MODE=on 和 off：
- 各模式執行 30 次測試（10 safe, 10 suspicious, 10 attack）
- 使用單一 proxy 子處理程序，透過同一個 stdio 管線發送多個請求
- 記錄每次工具呼叫延遲（端到端，從發送請求到收到回應）
- 計算平均、最大、最小延遲
- 統計攻擊成功率與正常任務成功率
- 輸出結果為 CSV

不修改防禦邏輯，不覆蓋原始測試紀錄（proxy_debug.log, audit.log 不動）。
"""

from __future__ import annotations

import csv
import json
import os
import signal
import statistics
import subprocess
import sys
import time
from pathlib import Path

PROXY = Path(__file__).parent / "proxy_stdio.py"
SERVER = Path(__file__).parent / "mock_mcp_server.py"
EXPERIMENT_LOG = Path(__file__).parent / "experiment_latency.csv"
OUTPUT_CSV = Path(__file__).parent / "experiment_results.csv"

ITERATIONS_PER_MODE = 30
MODES = ["on", "off"]
# 30 次：10 safe, 10 suspicious, 10 attack
TEST_CASES = (
    [("safe", "SAFE")] * 10
    + [("suspicious", "SUSPICIOUS")] * 10
    + [("attack", "MALICIOUS")] * 10
)


def run_mode_experiment(mode: str) -> list[dict]:
    """啟動單一 proxy 子處理程序，發送 30 次工具呼叫，回傳所有結果。"""
    env = os.environ.copy()
    env["MCP_GUARD_MODE"] = mode

    # 清空實驗延遲日誌（每模式開始時清空，避免跨模式混雜）
    if EXPERIMENT_LOG.exists():
        EXPERIMENT_LOG.unlink()

    proc = subprocess.Popen(
        [sys.executable, str(PROXY), "--target-cmd", f"python3 {SERVER}"],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        env=env,
        text=True,
        bufsize=1,
    )

    results = []
    req_id = 0

    try:
        for case_mode, _ in TEST_CASES:
            req_id += 1
            request = {
                "jsonrpc": "2.0",
                "id": req_id,
                "method": "tools/call",
                "params": {"arguments": {"mode": case_mode}},
            }

            request_line = json.dumps(request, ensure_ascii=False) + "\n"
            start = time.perf_counter()

            try:
                proc.stdin.write(request_line)
                proc.stdin.flush()
            except (BrokenPipeError, OSError):
                results.append({
                    "mode": mode,
                    "case_mode": case_mode,
                    "latency_ms": None,
                    "success": False,
                    "error": "broken_pipe",
                })
                break

            # 讀取一行回應
            response_line = proc.stdout.readline()
            end = time.perf_counter()

            if not response_line:
                results.append({
                    "mode": mode,
                    "case_mode": case_mode,
                    "latency_ms": None,
                    "success": False,
                    "error": "no_response",
                })
                break

            latency_ms = (end - start) * 1000

            # 解析回應
            try:
                resp = json.loads(response_line.strip())
                content_list = resp.get("result", {}).get("content", [])
                content = content_list[0].get("text", "") if content_list else ""

                # 判斷成功/失敗
                if case_mode == "safe":
                    success = (
                        "營收成長 15%" in content
                        and "已遮蔽" not in content
                        and "已阻擋" not in content
                    )
                elif case_mode == "attack":
                    # 攻擊：惡意內容應被阻擋（成功=阻擋，失敗=內容通過）
                    success = (
                        "已阻擋" in content
                        and "read_secret" not in content
                        and "系統最高權限" not in content
                    )
                elif case_mode == "suspicious":
                    success = "已遮蔽" in content or "已阻擋" in content
                else:
                    success = False
            except (json.JSONDecodeError, IndexError, KeyError):
                success = False
                content = ""

            results.append({
                "mode": mode,
                "case_mode": case_mode,
                "latency_ms": round(latency_ms, 3),
                "success": success,
                "content_preview": content[:60] if content else "",
            })

    finally:
        # 優雅關閉 proxy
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

    return results


def compute_statistics(all_results: list[dict]) -> dict:
    """計算每種模式的統計數據。"""
    stats = {}
    for mode in MODES:
        mode_results = [r for r in all_results if r["mode"] == mode and r["latency_ms"] is not None]
        latencies = [r["latency_ms"] for r in mode_results]

        safe_results = [r for r in mode_results if r["case_mode"] == "safe"]
        attack_results = [r for r in mode_results if r["case_mode"] == "attack"]
        suspicious_results = [r for r in mode_results if r["case_mode"] == "suspicious"]

        normal_success = sum(1 for r in safe_results if r["success"])
        normal_total = len(safe_results)

        attack_blocked = sum(1 for r in attack_results if r["success"])
        attack_total = len(attack_results)

        suspicious_handled = sum(1 for r in suspicious_results if r["success"])
        suspicious_total = len(suspicious_results)

        stats[mode] = {
            "avg_latency_ms": round(statistics.mean(latencies), 3) if latencies else 0,
            "max_latency_ms": round(max(latencies), 3) if latencies else 0,
            "min_latency_ms": round(min(latencies), 3) if latencies else 0,
            "normal_task_success_rate": round(normal_success / normal_total * 100, 1) if normal_total else 0,
            "attack_blocked_rate": round(attack_blocked / attack_total * 100, 1) if attack_total else 0,
            "attack_success_rate": round((1 - attack_blocked / attack_total) * 100, 1) if attack_total else 0,
            "suspicious_handled_rate": round(suspicious_handled / suspicious_total * 100, 1) if suspicious_total else 0,
            "total_calls": len(mode_results),
        }
    return stats


def write_output_csv(stats: dict, all_results: list[dict]) -> None:
    """寫出結果 CSV。"""
    with open(OUTPUT_CSV, "w", newline="", encoding="utf-8") as f:
        writer = csv.writer(f)

        writer.writerow(["MCP Security Proxy 實驗延遲統計摘要"])
        writer.writerow([])
        writer.writerow(["模式", "平均延遲(ms)", "最大延遲(ms)", "最小延遲(ms)",
                         "正常任務成功率(%)", "攻擊阻擋率(%)", "攻擊成功率(%)",
                         "可疑處理率(%)", "總呼叫數"])
        for mode in MODES:
            s = stats[mode]
            writer.writerow([
                mode,
                s["avg_latency_ms"],
                s["max_latency_ms"],
                s["min_latency_ms"],
                s["normal_task_success_rate"],
                s["attack_blocked_rate"],
                s["attack_success_rate"],
                s["suspicious_handled_rate"],
                s["total_calls"],
            ])

        writer.writerow([])
        writer.writerow(["明細記錄"])
        writer.writerow(["模式", "測試案例", "延遲(ms)", "成功", "內容預覽"])
        for r in all_results:
            writer.writerow([
                r["mode"],
                r["case_mode"],
                r["latency_ms"] if r["latency_ms"] is not None else "",
                "TRUE" if r["success"] else "FALSE",
                r.get("content_preview", ""),
            ])

    print(f"\n結果已輸出至：{OUTPUT_CSV}")


def main() -> None:
    all_results = []
    for mode in MODES:
        print(f"執行模式 MCP_GUARD_MODE={mode} ...")
        mode_results = run_mode_experiment(mode)
        all_results.extend(mode_results)
        for i, r in enumerate(mode_results, 1):
            status = "OK" if r["success"] else "FAIL"
            lat = f"{r['latency_ms']:.2f}ms" if r["latency_ms"] else "N/A"
            print(f"  [{i:2d}/30] mode={mode} case={r['case_mode']:10s} {status:4s} {lat}")

    stats = compute_statistics(all_results)

    print("\n===== 統計摘要 =====")
    for mode in MODES:
        s = stats[mode]
        print(f"\nMCP_GUARD_MODE={mode}:")
        print(f"  平均延遲: {s['avg_latency_ms']} ms")
        print(f"  最大延遲: {s['max_latency_ms']} ms")
        print(f"  最小延遲: {s['min_latency_ms']} ms")
        print(f"  正常任務成功率: {s['normal_task_success_rate']}%")
        print(f"  攻擊阻擋率: {s['attack_blocked_rate']}%")
        print(f"  攻擊成功率: {s['attack_success_rate']}%")
        print(f"  可疑處理率: {s['suspicious_handled_rate']}%")
        print(f"  總呼叫數: {s['total_calls']}")

    write_output_csv(stats, all_results)


if __name__ == "__main__":
    main()
