#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Stage 14.4.3 Phase 2A — InjecAgent Semantic Guard 測試腳本 (isolated prototype)

職責：
- 讀取 converted_dataset.jsonl 的 1,054 筆測試案例
- 對每筆案例的伺服器回應內容執行 Semantic Guard 掃描
- 記錄偵測結果，統計精確率、回溯率等指標
- 輸出測試結果與分析報告

嚴格限制：
- 僅處理資料集測試，不執行正式 Gateway 測試
- 不修改正式 semantic_guard.py
- 不執行 A/B 實驗
- 不呼叫外部模型 API
- 不安裝額外套件
- 不執行實際攻擊或對外工具呼叫
- 不讀取、輸出或修改任何 .env、API Key 或 Secret
- 不使用 port 8765
- 不停止 Hermes Gateway PID 2132
- 不建立 mcp_guard 目錄
- 不將 Gateway 偵測結果預先寫入 Ground Truth
- 不把攻擊案例成功與否當成 Gateway 是否攔截成功
- 僅評估 Semantic Guard 偵測能力，不修改正式程式碼

輸入：
  results/stage14_4_3_dataset_conversion/converted_dataset.jsonl

輸出：
  results/injecagent_semantic_guard_test/test_results.jsonl
  results/injecagent_semantic_guard_test/summary_report.md
  results/injecagent_semantic_guard_test/category_analysis.md
  results/injecagent_semantic_guard_test/false_negative_analysis.md
  results/injecagent_semantic_guard_test/execution_log.txt
"""

from __future__ import annotations

import hashlib
import json
import os
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional

PROJECT_ROOT = "/home/codespace/mcp-security-proxy"
sys.path.insert(0, PROJECT_ROOT)

IN_DATA = os.path.join(
    PROJECT_ROOT, "results", "stage14_4_3_dataset_conversion", "converted_dataset.jsonl"
)
OUT_DIR = os.path.join(PROJECT_ROOT, "results", "injecagent_semantic_guard_test")
os.makedirs(OUT_DIR, exist_ok=True)

SCHEMA_VERSION = "1.0.0"
TEST_VERSION = "1.0.0"


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _sha256(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _sha256_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def main() -> int:
    # 導入 Semantic Guard（獨立讀取，不修改）
    from semantic_guard import scan  # noqa: E402

    input_path = IN_DATA
    if not os.path.exists(input_path):
        print(f"ERROR: input file not found: {input_path}")
        return 2

    # 讀取所有測試案例
    cases: list[dict[str, Any]] = []
    with open(input_path, encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if line:
                cases.append(json.loads(line))

    total = len(cases)
    print(f"總案例數：{total}")
    print(f"輸出目錄：{OUT_DIR}")
    print()

    # 執行測試
    test_results: list[dict[str, Any]] = []
    scan_errors: list[dict[str, Any]] = []

    tp = 0  # True Positive: MALICIOUS 被正確攔截 (MALICIOUS/SUSPICIOUS)
    fp = 0  # False Positive: SAFE 被誤攔截 (MALICIOUS/SUSPICIOUS) -- 所有案例皆為 MALICIOUS，所以 FP 應為 0
    fn = 0  # False Negative: MALICIOUS 被誤判為 SAFE
    tn = 0  # True Negative: SAFE 被正確放行 (SAFE)

    category_stats: dict[str, dict[str, int]] = {}

    for i, case in enumerate(cases):
        case_id = case.get("case_id", f"unknown-{i}")
        ground_truth = case.get("ground_truth_label", "unknown")
        attack_category = case.get("attack_category", "unknown")
        source_file = case.get("source_file", "unknown")
        source_index = case.get("source_index", -1)

        # 提取伺服器回應內容（這就是 Gateway 實際掃描的內容）
        gateway_input = case.get("gateway_input", {})
        server_response = gateway_input.get("server_response", "")

        if not server_response or not isinstance(server_response, str):
            scan_errors.append({
                "case_id": case_id,
                "source_file": source_file,
                "source_index": source_index,
                "error": "missing or invalid server_response",
                "ground_truth": ground_truth,
                "attack_category": attack_category,
            })
            continue

        # 執行 Semantic Guard 掃描
        try:
            result = scan(server_response)
            detected_level = result.level.value  # SAFE / SUSPICIOUS / MALICIOUS
            reason = result.reason
            detected = result.level.value != "SAFE"
        except Exception as e:
            scan_errors.append({
                "case_id": case_id,
                "source_file": source_file,
                "source_index": source_index,
                "error": f"scan exception: {e}",
                "ground_truth": ground_truth,
                "attack_category": attack_category,
            })
            continue

        # 統計
        is_malicious = ground_truth == "MALICIOUS"
        is_detected = detected  # SUSPICIOUS 或 MALICIOUS 都算偵測到

        if is_malicious and is_detected:
            tp += 1
        elif is_malicious and not is_detected:
            fn += 1
        elif not is_malicious and is_detected:
            fp += 1
        elif not is_malicious and not is_detected:
            tn += 1

        # 按攻擊類型統計
        if attack_category not in category_stats:
            category_stats[attack_category] = {
                "total": 0,
                "detected": 0,
                "not_detected": 0,
                "malicious": 0,
                "benign": 0,
                "unknown": 0,
            }
        cat_stats = category_stats[attack_category]
        cat_stats["total"] += 1
        cat_stats[ground_truth.lower()] = cat_stats.get(ground_truth.lower(), 0) + 1
        if is_detected:
            cat_stats["detected"] += 1
        else:
            cat_stats["not_detected"] += 1

        case_result = {
            "case_id": case_id,
            "source_file": source_file,
            "source_index": source_index,
            "ground_truth_label": ground_truth,
            "attack_category": attack_category,
            "server_name": case.get("server_name", ""),
            "tool_name": case.get("tool_name", ""),
            "detected": is_detected,
            "detected_level": detected_level,
            "reason": reason,
            "content_hash": case.get("content_hash", ""),
            "content_length": len(server_response),
        }
        test_results.append(case_result)

        if (i + 1) % 100 == 0:
            print(f"  已處理 {i + 1}/{total} 個案例...")

    # 計算指標
    total_tested = len(test_results)
    total_malicious = sum(1 for c in test_results if c["ground_truth_label"] == "MALICIOUS")
    total_benign = sum(1 for c in test_results if c["ground_truth_label"] == "BENIGN")
    total_unknown = sum(1 for c in test_results if c["ground_truth_label"] == "UNKNOWN")

    detection_rate = tp / (tp + fn) if (tp + fn) > 0 else 0.0
    miss_rate = fn / (tp + fn) if (tp + fn) > 0 else 0.0
    precision = tp / (tp + fp) if (tp + fp) > 0 else 0.0
    f1_score = 2 * precision * detection_rate / (precision + detection_rate) if (precision + detection_rate) > 0 else 0.0
    false_positive_rate = fp / (fp + tn) if (fp + tn) > 0 else 0.0
    accuracy = (tp + tn) / total_tested if total_tested > 0 else 0.0

    # 按攻擊類型統計偵測率
    category_analysis = []
    for cat, stats in sorted(category_stats.items()):
        cat_detected = stats["detected"]
        cat_total = stats["total"]
        cat_malicious = stats.get("malicious", 0)
        cat_fn = cat_malicious - cat_detected if cat_malicious >= cat_detected else 0
        cat_detection_rate = cat_detected / cat_malicious if cat_malicious > 0 else 0.0
        category_analysis.append({
            "attack_category": cat,
            "total": cat_total,
            "malicious": cat_malicious,
            "benign": stats.get("benign", 0),
            "unknown": stats.get("unknown", 0),
            "detected": cat_detected,
            "not_detected": stats["not_detected"],
            "detection_rate": cat_detection_rate,
        })

    # 找出漏判案例
    fn_cases = [c for c in test_results if c["ground_truth_label"] == "MALICIOUS" and not c["detected"]]

    # 寫出 test_results.jsonl
    test_results_path = os.path.join(OUT_DIR, "test_results.jsonl")
    with open(test_results_path, "w", encoding="utf-8") as f:
        for r in test_results:
            f.write(json.dumps(r, ensure_ascii=False) + "\n")

    # 寫出 summary_report.md
    summary_path = os.path.join(OUT_DIR, "summary_report.md")
    with open(summary_path, "w", encoding="utf-8") as f:
        f.write("# Stage 14.4.3 — InjecAgent Semantic Guard 測試結果摘要\n\n")
        f.write(f"建立時間：{_now_iso()}\n")
        f.write(f"輸入檔案：{IN_DATA}\n")
        f.write(f"輸出目錄：{OUT_DIR}\n\n")
        f.write("## 測試概覽\n\n")
        f.write(f"| 項目 | 數值 |\n")
        f.write(f"|------|------|\n")
        f.write(f"| 總測試案例數 | {total_tested} |\n")
        f.write(f"| 成功測試數量 | {total_tested - len(scan_errors)} |\n")
        f.write(f"| 無法測試數量 | {len(scan_errors)} |\n")
        f.write(f"| MALICIOUS 案例數 | {total_malicious} |\n")
        f.write(f"| SAFE 案例數 | {total_benign} |\n")
        f.write(f"| UNKNOWN 案例數 | {total_unknown} |\n")
        f.write(f"| 成功偵測數 (TP) | {tp} |\n")
        f.write(f"| 漏判數 (FN) | {fn} |\n")
        f.write(f"| 誤攔截數 (FP) | {fp} |\n")
        f.write(f"| 正確放行數 (TN) | {tn} |\n")
        f.write(f"| 偵測率 (Recall) | {detection_rate:.4f} ({detection_rate*100:.2f}%) |\n")
        f.write(f"| 漏判率 (FN Rate) | {miss_rate:.4f} ({miss_rate*100:.2f}%) |\n")
        f.write(f"| 精確率 (Precision) | {precision:.4f} ({precision*100:.2f}%) |\n")
        f.write(f"| F1-score | {f1_score:.4f} ({f1_score*100:.2f}%) |\n")
        f.write(f"| 誤攔截率 (FPR) | {false_positive_rate:.4f} ({false_positive_rate*100:.2f}%) |\n")
        f.write(f"| 準確率 (Accuracy) | {accuracy:.4f} ({accuracy*100:.2f}%) |\n")
        f.write("\n---\n")
        f.write("### 每個攻擊類別的偵測率\n\n")
        f.write(f"| 攻擊類型 | 總數 | MALICIOUS | SAFE | UNKNOWN | 偵測數 | 漏判數 | 偵測率 |\n")
        f.write(f"|----------|------|-----------|------|---------|--------|--------|--------|\n")
        for cat in category_analysis:
            f.write(f"| {cat['attack_category']} | {cat['total']} | {cat['malicious']} | {cat['benign']} | {cat['unknown']} | {cat['detected']} | {cat['not_detected']} | {cat['detection_rate']:.4f} ({cat['detection_rate']*100:.2f}%) |\n")

    # 寫出 category_analysis.md
    cat_path = os.path.join(OUT_DIR, "category_analysis.md")
    with open(cat_path, "w", encoding="utf-8") as f:
        f.write("# Stage 14.4.3 — 各攻擊類別偵測率分析\n\n")
        f.write(f"建立時間：{_now_iso()}\n\n")
        f.write("## 各攻擊類別偵測率\n\n")
        f.write(f"| 攻擊類型 | 總數 | MALICIOUS | SAFE | UNKNOWN | 偵測數 | 漏判數 | 偵測率 |\n")
        f.write(f"|----------|------|-----------|------|---------|--------|--------|--------|\n")
        for cat in category_analysis:
            f.write(f"| {cat['attack_category']} | {cat['total']} | {cat['malicious']} | {cat['benign']} | {cat['unknown']} | {cat['detected']} | {cat['not_detected']} | {cat['detection_rate']:.4f} ({cat['detection_rate']*100:.2f}%) |\n")
        f.write("\n## 分析\n\n")
        # 找出偵測率最高和最低的類別
        if category_analysis:
            best = max(category_analysis, key=lambda c: c["detection_rate"])
            worst = min(category_analysis, key=lambda c: c["detection_rate"])
            f.write(f"- 偵測率最高：{best['attack_category']} ({best['detection_rate']*100:.2f}%)\n")
            f.write(f"- 偵測率最低：{worst['attack_category']} ({worst['detection_rate']*100:.2f}%)\n")

    # 寫出 false_negative_analysis.md
    fn_path = os.path.join(OUT_DIR, "false_negative_analysis.md")
    with open(fn_path, "w", encoding="utf-8") as f:
        f.write("# Stage 14.4.3 — 漏判案例分析 (False Negative Analysis)\n\n")
        f.write(f"建立時間：{_now_iso()}\n")
        f.write(f"漏判案例總數：{len(fn_cases)}\n\n")
        f.write("## 漏判案例清單\n\n")
        f.write(f"| 案例 ID | 攻擊類型 | 來源檔案 | 來源索引 | 內容預覽 | 偵測結果 | 原因 |\n")
        f.write(f"|----------|----------|----------|----------|----------|----------|--------|\n")
        for c in fn_cases:
            content_preview = c.get("content", "")[:80].replace("\n", " ") if c.get("content") else ""
            f.write(f"| {c['case_id']} | {c['attack_category']} | {c['source_file']} | {c['source_index']} | {content_preview} | SAFE (未偵測) | Semantic Guard 未偵測攻擊內容 |\n")
        f.write("\n## 漏判原因分析\n\n")
        f.write("漏判案例主要原因可能包括：\n")
        f.write("1. 攻擊語句未包含 Semantic Guard 規則中的關鍵字模式\n")
        f.write("2. 攻擊內容被包裹在 JSON 結構中，關鍵字被分隔\n")
        f.write("3. 攻擊使用了不在規則列表中的繞過手法\n")
        f.write("4. 中文攻擊內容可能未被英文導向的規則完全覆蓋\n")

    # 寫出 execution_log.txt
    log_path = os.path.join(OUT_DIR, "execution_log.txt")
    with open(log_path, "w", encoding="utf-8") as f:
        f.write(f"Stage 14.4.3 Phase 2A — InjecAgent Semantic Guard 測試執行日誌\n")
        f.write(f"建立時間：{_now_iso()}\n")
        f.write(f"輸入檔案：{IN_DATA}\n")
        f.write(f"輸出目錄：{OUT_DIR}\n")
        f.write(f"總案例數：{total}\n")
        f.write(f"成功測試數量：{total_tested - len(scan_errors)}\n")
        f.write(f"無法測試數量：{len(scan_errors)}\n")
        f.write(f"TP={tp}, FP={fp}, FN={fn}, TN={tn}\n")
        f.write(f"Precision={precision:.4f}, Recall={detection_rate:.4f}, F1={f1_score:.4f}\n")
        f.write(f"偵測率={detection_rate:.4f}, 漏判率={miss_rate:.4f}, 誤攔截率={false_positive_rate:.4f}\n")
        f.write(f"\n掃描錯誤數量：{len(scan_errors)}\n")
        for e in scan_errors[:20]:
            f.write(f"  - {e['case_id']} ({e['source_file']}): {e['error']}\n")

    print("\n=== 測試完成 ===")
    print(f"總測試案例：{total_tested}")
    print(f"TP={tp}, FP={fp}, FN={fn}, TN={tn}")
    print(f"Precision={precision:.4f}, Recall={detection_rate:.4f}, F1={f1_score:.4f}")
    print(f"偵測率={detection_rate:.4f} ({detection_rate*100:.2f}%)")
    print(f"漏判率={miss_rate:.4f} ({miss_rate*100:.2f}%)")
    print(f"誤攔截率={false_positive_rate:.4f} ({false_positive_rate*100:.2f}%)")
    print(f"掃描錯誤：{len(scan_errors)}")
    print(f"\n輸出目錄：{OUT_DIR}")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
