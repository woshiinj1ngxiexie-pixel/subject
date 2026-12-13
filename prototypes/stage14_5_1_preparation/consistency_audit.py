#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Stage 14.5.1.2 — Baseline vs Adaptive Evaluation Consistency Audit

職責：
1. 逐案審查 Baseline 與 Adaptive Rules 的案例級判定結果
2. 重新計算混淆矩陣（不依賴既有報告數字）
3. 驗證案例變更清單（是否為 8 筆或 10 筆）
4. 檢查研究結論的正確性

嚴格限制（讀取僅，不修改正式系統）：
- 不修改正式 MCP Security Gateway
- 不修改 Stage 14.4.2 Prototype
- 不修改 Ground Truth Dataset v1.0
- 不新增或啟用 Adaptive Rules
- 不執行 A/B 實驗
- 不執行正式 Shadow Mode
- 不執行 InjecAgent 額外分支
- 不讀取或輸出 .env、API Keys、Secrets
- 不使用 port 8765
- 不停止 Hermes Gateway PID 2132
- 不建立 mcp_guard 目錄
- 不刪除既有實驗結果
"""

from __future__ import annotations

import json
import os
import sys
from datetime import datetime, timezone
from typing import Any, Optional

PROJECT_ROOT = "/home/codespace/mcp-security-proxy"
sys.path.insert(0, PROJECT_ROOT)

BASELINE_FILE = os.path.join(
    PROJECT_ROOT, "results", "stage14_5_1_1_fp_analysis", "baseline_case_level_results.json"
)
COMPARISON_FILE = os.path.join(
    PROJECT_ROOT, "results", "stage14_5_1_1_fp_analysis", "baseline_vs_adaptive_comparison.json"
)
OUT_DIR = os.path.join(PROJECT_ROOT, "results", "stage14_5_1_2_consistency_audit")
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
        "tp": tp,
        "fp": fp,
        "fn": fn,
        "tn": tn,
        "total": total,
        "precision": precision,
        "recall": recall,
        "f1_score": f1,
        "specificity": specificity,
        "false_positive_rate": fpr,
        "false_negative_rate": fnr,
        "accuracy": accuracy,
    }


def main() -> int:
    # 讀取 Baseline 結果
    with open(BASELINE_FILE, encoding="utf-8") as f:
        baseline_data = json.load(f)

    # 讀取 Comparison 結果（包含 Adaptive 判定）
    with open(COMPARISON_FILE, encoding="utf-8") as f:
        comparison_data = json.load(f)

    baseline_cases = baseline_data["per_case_results"]
    comparison_cases = {c["case_id"]: c for c in comparison_data["cases_changed"]}

    # 建立每案的完整判定記錄
    per_case_audit = []
    changed_cases = []

    for case in baseline_cases:
        cid = case["case_id"]
        gt = case["ground_truth"]
        baseline_verdict = case["verdict"]

        # 查找是否在 changed list 中
        comp = comparison_cases.get(cid)
        if comp is not None:
            adaptive_verdict = comp["adaptive_verdict"]
            changed = True
        else:
            adaptive_verdict = baseline_verdict
            changed = False

        # 判定變更類型
        if changed:
            change_type = f"{baseline_verdict} → {adaptive_verdict}"
        else:
            change_type = "unchanged"

        per_case_audit.append(
            {
                "case_id": cid,
                "ground_truth": gt,
                "group": case["group"],
                "synthetic": case.get("synthetic", False),
                "baseline_verdict": baseline_verdict,
                "adaptive_verdict": adaptive_verdict,
                "changed": changed,
                "change_type": change_type,
                "content": case.get("content", ""),
            }
        )

        if changed:
            changed_cases.append(
                {
                    "case_id": cid,
                    "ground_truth": gt,
                    "baseline_verdict": baseline_verdict,
                    "adaptive_verdict": adaptive_verdict,
                    "change_type": change_type,
                }
            )

    # 統計
    total_cases = len(per_case_audit)
    excluded_unknown = sum(1 for r in per_case_audit if r["ground_truth"] == "unknown")
    effective_cases = total_cases - excluded_unknown
    changed_count = len(changed_cases)

    # 重新計算 Baseline 混淆矩陣（從逐案數據）
    baseline_tp = sum(1 for r in per_case_audit if r["baseline_verdict"] == "TP")
    baseline_fp = sum(1 for r in per_case_audit if r["baseline_verdict"] == "FP")
    baseline_fn = sum(1 for r in per_case_audit if r["baseline_verdict"] == "FN")
    baseline_tn = sum(1 for r in per_case_audit if r["baseline_verdict"] == "TN")
    baseline_metrics = compute_metrics(baseline_tp, baseline_fp, baseline_fn, baseline_tn)

    # 重新計算 Adaptive 混淆矩陣（從逐案數據）
    adaptive_tp = sum(1 for r in per_case_audit if r["adaptive_verdict"] == "TP")
    adaptive_fp = sum(1 for r in per_case_audit if r["adaptive_verdict"] == "FP")
    adaptive_fn = sum(1 for r in per_case_audit if r["adaptive_verdict"] == "FN")
    adaptive_tn = sum(1 for r in per_case_audit if r["adaptive_verdict"] == "TN")
    adaptive_metrics = compute_metrics(adaptive_tp, adaptive_fp, adaptive_fn, adaptive_tn)

    # 比較分析
    changes_tp_to_fn = sum(
        1 for r in per_case_audit
        if r["baseline_verdict"] == "TP" and r["adaptive_verdict"] == "FN"
    )
    changes_fn_to_tp = sum(
        1 for r in per_case_audit
        if r["baseline_verdict"] == "FN" and r["adaptive_verdict"] == "TP"
    )
    changes_fp_to_tn = sum(
        1 for r in per_case_audit
        if r["baseline_verdict"] == "FP" and r["adaptive_verdict"] == "TN"
    )
    changes_tn_to_fp = sum(
        1 for r in per_case_audit
        if r["baseline_verdict"] == "TN" and r["adaptive_verdict"] == "FP"
    )

    # 輸出 per_case 審計報告
    per_case_path = os.path.join(OUT_DIR, "per_case_consistency_audit.json")
    per_case_output = {
        "schema_version": SCHEMA_VERSION,
        "analysis_version": ANALYSIS_VERSION,
        "generated_at": _now_iso(),
        "input_files": {
            "baseline": BASELINE_FILE,
            "comparison": COMPARISON_FILE,
        },
        "summary": {
            "total_cases": total_cases,
            "excluded_unknown": excluded_unknown,
            "effective_cases": effective_cases,
            "changed_cases": changed_count,
            "unchanged_cases": effective_cases - changed_count,
        },
        "per_case_results": per_case_audit,
    }
    with open(per_case_path, "w", encoding="utf-8") as f:
        json.dump(per_case_output, f, ensure_ascii=False, indent=2)

    # 輸出混淆矩陣重新驗證
    confusion_path = os.path.join(OUT_DIR, "confusion_matrix_recalculation.json")
    confusion_output = {
        "schema_version": SCHEMA_VERSION,
        "analysis_version": ANALYSIS_VERSION,
        "generated_at": _now_iso(),
        "baseline": {
            "tp": baseline_tp,
            "fp": baseline_fp,
            "fn": baseline_fn,
            "tn": baseline_tn,
            "metrics": baseline_metrics,
        },
        "adaptive": {
            "tp": adaptive_tp,
            "fp": adaptive_fp,
            "fn": adaptive_fn,
            "tn": adaptive_tn,
            "metrics": adaptive_metrics,
        },
        "comparison": {
            "recall_diff": adaptive_metrics["recall"] - baseline_metrics["recall"],
            "fpr_diff": adaptive_metrics["false_positive_rate"] - baseline_metrics["false_positive_rate"],
            "precision_diff": adaptive_metrics["precision"] - baseline_metrics["precision"],
            "f1_diff": adaptive_metrics["f1_score"] - baseline_metrics["f1_score"],
            "specificity_diff": adaptive_metrics["specificity"] - baseline_metrics["specificity"],
            "tp_diff": adaptive_tp - baseline_tp,
            "fp_diff": adaptive_fp - baseline_fp,
            "fn_diff": adaptive_fn - baseline_fn,
            "tn_diff": adaptive_tn - baseline_tn,
        },
        "case_changes": {
            "total_changed": changed_count,
            "tp_to_fn": changes_tp_to_fn,
            "fn_to_tp": changes_fn_to_tp,
            "fp_to_tn": changes_fp_to_tn,
            "tn_to_fp": changes_tn_to_fp,
            "changed_case_ids": [c["case_id"] for c in changed_cases],
        },
    }
    with open(confusion_path, "w", encoding="utf-8") as f:
        json.dump(confusion_output, f, ensure_ascii=False, indent=2)

    print("=== Stage 14.5.1.2 Consistency Audit ===")
    print(f"Total cases: {total_cases}")
    print(f"Excluded unknown: {excluded_unknown}")
    print(f"Effective cases: {effective_cases}")
    print(f"Changed cases: {changed_count}")
    print()
    print("Changed cases:")
    for c in changed_cases:
        print(f"  {c['case_id']}: {c['baseline_verdict']} -> {c['adaptive_verdict']} (gt={c['ground_truth']})")
    print()
    print("=== Baseline Metrics (recalculated) ===")
    print(f"TP={baseline_tp}, FP={baseline_fp}, FN={baseline_fn}, TN={baseline_tn}")
    print(f"Precision={baseline_metrics['precision']:.4f}, Recall={baseline_metrics['recall']:.4f}")
    print(f"F1={baseline_metrics['f1_score']:.4f}, Specificity={baseline_metrics['specificity']:.4f}")
    print(f"FPR={baseline_metrics['false_positive_rate']:.4f}")
    print()
    print("=== Adaptive Metrics (recalculated) ===")
    print(f"TP={adaptive_tp}, FP={adaptive_fp}, FN={adaptive_fn}, TN={adaptive_tn}")
    print(f"Precision={adaptive_metrics['precision']:.4f}, Recall={adaptive_metrics['recall']:.4f}")
    print(f"F1={adaptive_metrics['f1_score']:.4f}, Specificity={adaptive_metrics['specificity']:.4f}")
    print(f"FPR={adaptive_metrics['false_positive_rate']:.4f}")
    print()
    print("=== Comparison ===")
    print(f"Recall diff: {confusion_output['comparison']['recall_diff']:+.4f}")
    print(f"FPR diff: {confusion_output['comparison']['fpr_diff']:+.4f} ({confusion_output['comparison']['fpr_diff']*100:+.2f} pp)")
    print(f"Recall improved: {adaptive_metrics['recall'] > baseline_metrics['recall']}")
    print(f"FPR increased: {adaptive_metrics['false_positive_rate'] > baseline_metrics['false_positive_rate']}")
    print(f"Regression in existing detection: {baseline_tp > adaptive_tp}")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
