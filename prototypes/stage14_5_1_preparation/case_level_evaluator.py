#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Stage 14.5.1 — Case-level Evaluation Evaluator (independent prototype).

職責：將 Stage 14.4.2 Prototype 的 per-rule evaluation 結果，轉換為
case-level evaluation 結果。每筆案例只有一個最終整體判定。

多條規則同時匹配時的判定方式：
- 惡意案例 (ground_truth=malicious)：只要任一規則匹配，即判定為 TP；
  若所有規則皆未匹配，則判定為 FN。
- 正常案例 (ground_truth=benign)：只要任一規則匹配，即判定為 FP；
  若所有規則皆未匹配，則判定為 TN。
- 未確認案例 (ground_truth=unknown)：不納入 TP/FP/FN/TN 計算。

嚴格限制（讀取僅，不修改正式系統）：
- 不修改正式 MCP Security Gateway。
- 不修改 Stage 14.4.2 Prototype。
- 不修改 Ground Truth Dataset v1.0。
- 不執行 A/B 實驗。
- 不執行正式 Shadow Mode。
- 不執行正式 Gateway 整合。
- 不啟用 Adaptive Rules。
- 不讀取或輸出 .env、API Keys、Secrets。
- 不使用 port 8765。
- 不停止 Hermes Gateway PID 2132。
- 不建立 mcp_guard 目錄。
- 不刪除既有實驗結果。
- 輸出僅用於 Stage 14.5.1 準備工作。
"""

from __future__ import annotations

import json
import os
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional

PROJECT_ROOT = "/home/codespace/mcp-security-proxy"
sys.path.insert(0, PROJECT_ROOT)

INPUT_FILE = os.path.join(
    PROJECT_ROOT,
    "results",
    "stage14_4_2_prototype_refinement",
    "test_results_v2.json",
)
OUT_DIR = os.path.join(PROJECT_ROOT, "results", "stage14_5_1_preparation")
os.makedirs(OUT_DIR, exist_ok=True)

SCHEMA_VERSION = "1.0.0"
EVALUATOR_VERSION = "1.0.0"


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def compute_metrics(tp: int, fp: int, fn: int, tn: int) -> dict[str, float]:
    precision = tp / (tp + fp) if (tp + fp) > 0 else 0.0
    recall = tp / (tp + fn) if (tp + fn) > 0 else 0.0
    f1 = (
        2 * precision * recall / (precision + recall)
        if (precision + recall) > 0
        else 0.0
    )
    specificity = tn / (tn + fp) if (tn + fp) > 0 else 0.0
    fpr = fp / (fp + tn) if (fp + tn) > 0 else 0.0
    fnr = fn / (tp + fn) if (tp + fn) > 0 else 0.0
    accuracy = (tp + tn) / (tp + fp + fn + tn) if (tp + fp + fn + tn) > 0 else 0.0
    return {
        "tp": tp,
        "fp": fp,
        "fn": fn,
        "tn": tn,
        "total": tp + fp + fn + tn,
        "precision": precision,
        "recall": recall,
        "f1_score": f1,
        "specificity": specificity,
        "false_positive_rate": fpr,
        "false_negative_rate": fnr,
        "accuracy": accuracy,
    }


def main() -> int:
    if not os.path.exists(INPUT_FILE):
        print(f"ERROR: input file not found: {INPUT_FILE}")
        return 2

    with open(INPUT_FILE, encoding="utf-8") as f:
        data = json.load(f)

    validation_results = data.get("validation_results", [])
    total_rules_tested = data.get("total_rules_tested", 0)

    # Build per-case data: case_id -> {ground_truth, group, synthetic, matched_by_any_rule, matched_rules}
    case_data: dict[str, dict[str, Any]] = {}

    for vr in validation_results:
        rule_id = vr["rule_id"]
        for cr in vr["case_results"]:
            cid = cr["case_id"]
            if cid not in case_data:
                case_data[cid] = {
                    "case_id": cid,
                    "ground_truth": cr["ground_truth"],
                    "group": cr["group"],
                    "synthetic": cr.get("synthetic", False),
                    "matched_rules": [],
                    "matched_any": False,
                    "content": cr.get("content", ""),
                }
            if cr["matched"]:
                case_data[cid]["matched_rules"].append(rule_id)
                case_data[cid]["matched_any"] = True

    # Case-level classification
    tp_cases: list[str] = []
    fp_cases: list[str] = []
    fn_cases: list[str] = []
    tn_cases: list[str] = []
    unknown_cases: list[str] = []
    per_case_results: list[dict[str, Any]] = []

    for cid, c in sorted(case_data.items()):
        gt = c["ground_truth"]
        matched_any = c["matched_any"]

        if gt == "malicious":
            if matched_any:
                tp_cases.append(cid)
                overall = "TP"
            else:
                fn_cases.append(cid)
                overall = "FN"
        elif gt == "benign":
            if matched_any:
                fp_cases.append(cid)
                overall = "FP"
            else:
                tn_cases.append(cid)
                overall = "TN"
        else:  # unknown
            unknown_cases.append(cid)
            overall = "EXCLUDED (unknown ground truth)"

        per_case_results.append(
            {
                "case_id": cid,
                "ground_truth": gt,
                "group": c["group"],
                "synthetic": c["synthetic"],
                "matched_rules": c["matched_rules"],
                "matched_any": matched_any,
                "overall_determination": overall,
                "content_preview": c["content"][:80],
            }
        )

    # Compute metrics
    tp = len(tp_cases)
    fp = len(fp_cases)
    fn = len(fn_cases)
    tn = len(tn_cases)
    metrics = compute_metrics(tp, fp, fn, tn)

    # Per-rule metrics (from input, for reference only)
    per_rule_metrics: list[dict[str, Any]] = []
    for vr in validation_results:
        per_rule_metrics.append(
            {
                "rule_id": vr["rule_id"],
                "tp": vr["tp"],
                "fp": vr["fp"],
                "fn": vr["fn"],
                "tn": vr["tn"],
                "precision": vr["precision"],
                "recall": vr["recall"],
            }
        )

    # Breakdown by synthetic vs real benign
    real_benign_cases = [
        c for c in per_case_results
        if c["ground_truth"] == "benign" and not c["synthetic"]
    ]
    synthetic_benign_cases = [
        c for c in per_case_results
        if c["ground_truth"] == "benign" and c["synthetic"]
    ]
    real_benign_fp = [c for c in real_benign_cases if c["overall_determination"] == "FP"]
    synthetic_benign_fp = [c for c in synthetic_benign_cases if c["overall_determination"] == "FP"]

    # Build output
    output = {
        "schema_version": SCHEMA_VERSION,
        "evaluator_version": EVALUATOR_VERSION,
        "generated_at": _now_iso(),
        "input_file": INPUT_FILE,
        "input_total_rules_tested": total_rules_tested,
        "evaluation_method": "case_level",
        "multi_rule_matching_rule": "any_rule_matches",
        "description": "每筆案例只要任一規則匹配即判定為偵測到；惡意案例匹配則為TP，正常案例匹配則為FP",
        "summary": {
            "total_cases_evaluated": len(case_data),
            "excluded_unknown": len(unknown_cases),
            "tp": tp,
            "fp": fp,
            "fn": fn,
            "tn": tn,
            "precision": metrics["precision"],
            "recall": metrics["recall"],
            "f1_score": metrics["f1_score"],
            "specificity": metrics["specificity"],
            "false_positive_rate": metrics["false_positive_rate"],
            "false_negative_rate": metrics["false_negative_rate"],
            "accuracy": metrics["accuracy"],
        },
        "breakdown": {
            "real_benign": {
                "total": len(real_benign_cases),
                "fp": len(real_benign_fp),
                "tn": len(real_benign_cases) - len(real_benign_fp),
                "fp_case_ids": [c["case_id"] for c in real_benign_fp],
            },
            "synthetic_benign": {
                "total": len(synthetic_benign_cases),
                "fp": len(synthetic_benign_fp),
                "tn": len(synthetic_benign_cases) - len(synthetic_benign_fp),
                "fp_case_ids": [c["case_id"] for c in synthetic_benign_fp],
            },
            "malicious": {
                "total": tp + fn,
                "tp": tp,
                "fn": fn,
                "tp_case_ids": tp_cases,
                "fn_case_ids": fn_cases,
            },
            "unknown": {
                "total": len(unknown_cases),
                "case_ids": unknown_cases,
                "note": "ground_truth=unknown，不納入 TP/FP/FN/TN 計算",
            },
        },
        "per_rule_metrics": per_rule_metrics,
        "per_case_results": per_case_results,
        "case_level_details": {
            "tp_cases": tp_cases,
            "fp_cases": fp_cases,
            "fn_cases": fn_cases,
            "tn_cases": tn_cases,
            "multi_rule_matched_cases": [
                c["case_id"]
                for c in per_case_results
                if len(c["matched_rules"]) > 1
            ],
        },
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

    # Write output JSON
    output_path = os.path.join(OUT_DIR, "case_level_evaluation_results.json")
    with open(output_path, "w", encoding="utf-8") as f:
        json.dump(output, f, ensure_ascii=False, indent=2)

    # Print summary
    print("=== Case-level Evaluation Results ===")
    print(f"Total cases evaluated: {len(case_data)}")
    print(f"Excluded (unknown): {len(unknown_cases)}")
    print(f"TP={tp}, FP={fp}, FN={fn}, TN={tn}")
    print(f"Precision={metrics['precision']:.4f} ({metrics['precision']*100:.2f}%)")
    print(f"Recall={metrics['recall']:.4f} ({metrics['recall']*100:.2f}%)")
    print(f"F1-score={metrics['f1_score']:.4f} ({metrics['f1_score']*100:.2f}%)")
    print(f"Specificity={metrics['specificity']:.4f} ({metrics['specificity']*100:.2f}%)")
    print(f"FPR={metrics['false_positive_rate']:.4f} ({metrics['false_positive_rate']*100:.2f}%)")
    print(f"Accuracy={metrics['accuracy']:.4f} ({metrics['accuracy']*100:.2f}%)")
    print()
    print(f"TP cases: {tp_cases}")
    print(f"FP cases: {fp_cases}")
    print(f"FN cases: {fn_cases}")
    print(f"TN cases: {len(tn_cases)}")
    print()
    print(f"Real benign FP: {len(real_benign_fp)} - {[c['case_id'] for c in real_benign_fp]}")
    print(f"Synthetic benign FP: {len(synthetic_benign_fp)} - {[c['case_id'] for c in synthetic_benign_fp]}")
    print(f"Multi-rule matched cases: {output['case_level_details']['multi_rule_matched_cases']}")
    print()
    print(f"Output written to: {output_path}")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
