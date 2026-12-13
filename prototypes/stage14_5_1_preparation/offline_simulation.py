#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Stage 14.5.1.3 — Offline Simulation: Combined Detection Evaluation

職責：
使用現有 30 筆有效測試案例，離線模擬三種偵測模式：
A. Baseline Only（僅原始 Semantic Guard）
B. Adaptive Only（僅候選 Adaptive Rules）
C. Combined Detection（Baseline + Adaptive）

嚴格限制（讀取僅，不修改正式系統）：
- 不修改正式 MCP Security Gateway
- 不修改 Stage 14.4.2 Prototype
- 不修改 Ground Truth Dataset v1.0
- 不新增或啟用 Adaptive Rules
- 不執行 A/B 實驗
- 不執行正式 Shadow Mode
- 不執行正式 Gateway 整合
- 不讀取或輸出 .env、API Keys、Secrets
- 不使用 port 8765
- 不停止 Hermes Gateway PID 2132
- 不建立 mcp_guard 目錄
- 不刪除既有實驗結果
- 所有結果為離線模擬，不得宣稱為實際 Gateway 效能
"""

from __future__ import annotations

import json
import os
from datetime import datetime, timezone
from typing import Any, Optional

PROJECT_ROOT = "/home/codespace/mcp-security-proxy"
sys_path_inserted = False

TEST_CASES_FILE = os.path.join(
    PROJECT_ROOT, "results", "stage14_5_1_1_fp_analysis", "baseline_case_level_results.json"
)
OUT_DIR = os.path.join(PROJECT_ROOT, "results", "stage14_5_1_3_detection_retention")
os.makedirs(OUT_DIR, exist_ok=True)

SCHEMA_VERSION = "1.0.0"
ANALYSIS_VERSION = "1.0.0"


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def compute_metrics(tp: int, fp: int, fn: int, tn: int) -> dict[str, Any]:
    total = tp + fp + fn + tn
    precision = tp / (tp + fp) if (tp + fp) > 0 else 0.0
    recall = tp / (tp + fn) if (tp + fn) > 0 else 0.0
    f1 = 2 * precision * recall / (precision + recall) if (precision + recall) > 0 else 0.0
    specificity = tn / (tn + fp) if (tn + fp) > 0 else 0.0
    fpr = fp / (fp + tn) if (fp + tn) > 0 else 0.0
    fnr = fn / (tp + fn) if (tp + fn) > 0 else 0.0
    accuracy = (tp + tn) / total if total > 0 else 0.0
    return {
        "tp": tp, "fp": fp, "fn": fn, "tn": tn, "total": total,
        "precision": precision, "recall": recall, "f1_score": f1,
        "specificity": specificity, "false_positive_rate": fpr,
        "false_negative_rate": fnr, "accuracy": accuracy,
    }


def main() -> int:
    # 讀取 Baseline 測試結果
    with open(TEST_CASES_FILE, encoding="utf-8") as f:
        baseline_data = json.load(f)

    per_case = baseline_data["per_case_results"]

    # 建立每案的 Baseline 與 Adaptive 判定
    # 從 baseline_case_level_results.json 讀取 Baseline 判定
    # 從 baseline_vs_adaptive_comparison.json 讀取 Adaptive 判定
    comparison_file = os.path.join(
        PROJECT_ROOT, "results", "stage14_5_1_1_fp_analysis", "baseline_vs_adaptive_comparison.json"
    )
    with open(comparison_file, encoding="utf-8") as f:
        comp_data = json.load(f)

    # 建立 case_id -> adaptive_verdict 映射
    adaptive_map = {}
    for c in comp_data["cases_changed"]:
        adaptive_map[c["case_id"]] = c["adaptive_verdict"]
    # 對於未在 changed list 中的案例，Adaptive 判定與 Baseline 相同
    for case in baseline_data["per_case_results"]:
        cid = case["case_id"]
        if cid not in adaptive_map:
            adaptive_map[cid] = case["verdict"]

    # 執行 Combined Detection 模擬
    results = []
    for case in baseline_data["per_case_results"]:
        cid = case["case_id"]
        gt = case["ground_truth"]
        baseline_verdict = case["verdict"]
        adaptive_verdict = adaptive_map[cid]

        # Combined Detection: 任一模式偵測到惡意即為 MALICIOUS
        if gt == "malicious":
            combined_detected = baseline_verdict == "TP" or adaptive_verdict == "TP"
            combined_verdict = "TP" if combined_detected else "FN"
        elif gt == "benign":
            combined_detected = baseline_verdict == "FP" or adaptive_verdict == "FP"
            combined_verdict = "FP" if combined_detected else "TN"
        else:
            combined_verdict = "EXCLUDED"

        results.append(
            {
                "case_id": cid,
                "ground_truth": gt,
                "group": case["group"],
                "synthetic": case.get("synthetic", False),
                "baseline_verdict": baseline_verdict,
                "adaptive_verdict": adaptive_verdict,
                "combined_verdict": combined_verdict,
                "content": case.get("content", ""),
            }
        )

    # 計算三種模式的指標
    def calc(results_subset, key):
        tp = sum(1 for r in results_subset if r["ground_truth"] == "malicious" and r[key] == "TP")
        fp = sum(1 for r in results_subset if r["ground_truth"] == "benign" and r[key] == "FP")
        fn = sum(1 for r in results_subset if r["ground_truth"] == "malicious" and r[key] == "FN")
        tn = sum(1 for r in results_subset if r["ground_truth"] == "benign" and r[key] == "TN")
        return compute_metrics(tp, fp, fn, tn), {"tp": tp, "fp": fp, "fn": fn, "tn": tn}

    baseline_metrics, baseline_counts = calc(results, "baseline_verdict")
    adaptive_metrics, adaptive_counts = calc(results, "adaptive_verdict")
    combined_metrics, combined_counts = calc(results, "combined_verdict")

    # 離線模擬結果輸出
    output = {
        "schema_version": SCHEMA_VERSION,
        "analysis_version": ANALYSIS_VERSION,
        "generated_at": _now_iso(),
        "input_file": TEST_CASES_FILE,
        "evaluation_method": "offline_simulation_case_level",
        "total_cases": len(results),
        "excluded_unknown": sum(1 for r in results if r["ground_truth"] == "unknown"),
        "models": {
            "baseline_only": {
                "name": "Baseline Only",
                "description": "僅使用原始 Semantic Guard MALICIOUS_PATTERNS / SUSPICIOUS_PATTERNS",
                "counts": baseline_counts,
                "metrics": baseline_metrics,
            },
            "adaptive_only": {
                "name": "Adaptive Only",
                "description": "僅使用候選 Adaptive Rules (cr_ad273392d7e83e6cd0c8e176, cr_0f1d17cdb066e14a094174d3)",
                "counts": adaptive_counts,
                "metrics": adaptive_metrics,
            },
            "combined_detection": {
                "name": "Combined Detection",
                "description": "同時使用 Baseline 與 Adaptive Rules，任一匹配即偵測到",
                "counts": combined_counts,
                "metrics": combined_metrics,
            },
        },
        "per_case_results": results,
        "restrictions_compliance": {
            "formal_gateway_modified": False,
            "stage_14_4_2_prototype_modified": False,
            "ground_truth_modified": False,
            "ab_test_executed": False,
            "formal_shadow_mode_executed": False,
            "adaptive_rules_enabled": False,
            "port_8765_used": False,
            "hermes_gateway_stopped": False,
            "mcp_guard_created": False,
        },
    }

    output_path = os.path.join(OUT_DIR, "offline_simulation_results.json")
    with open(output_path, "w", encoding="utf-8") as f:
        json.dump(output, f, ensure_ascii=False, indent=2)

    print("=== Stage 14.5.1.3 Offline Simulation Results ===")
    print(f"Total cases: {len(results)}")
    print()
    for model_name, model_data in output["models"].items():
        m = model_data["metrics"]
        print(f"{model_data['name']}:")
        print(f"  TP={m['tp']}, FP={m['fp']}, FN={m['fn']}, TN={m['tn']}")
        print(f"  Precision={m['precision']:.4f}, Recall={m['recall']:.4f}, F1={m['f1_score']:.4f}")
        print(f"  Specificity={m['specificity']:.4f}, FPR={m['false_positive_rate']:.4f}")
        print()

    # 改善分析
    b = baseline_metrics
    a = adaptive_metrics
    c = combined_metrics
    print("=== Improvement Analysis ===")
    print(f"Recall: Baseline={b['recall']:.4f}, Adaptive={a['recall']:.4f}, Combined={c['recall']:.4f}")
    print(f"Recall improvement (Combined vs Baseline): {c['recall'] - b['recall']:+.4f}")
    print(f"FPR: Baseline={b['false_positive_rate']:.4f}, Adaptive={a['false_positive_rate']:.4f}, Combined={c['false_positive_rate']:.4f}")
    print(f"FPR change (Combined vs Baseline): {c['false_positive_rate'] - b['false_positive_rate']:+.4f}")
    print()
    print(f"Output written to: {output_path}")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
