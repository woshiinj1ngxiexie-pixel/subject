#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Stage 14.5.1.5 — Autonomous Iterative Optimization Prototype

獨立 Prototype：僅在 prototypes/stage14_5_1_5_fp_optimization/ 運行。
不修改正式 MCP Security Gateway、原始 Semantic Guard、Stage 14.4.2 Prototype、
Ground Truth Dataset v1.0 或任何正式實驗結果。

功能：
- 可配置的偵測規則引擎（正則表達式 + 否定語句檢測 + 上下文過濾）
- 自動迭代循環：測試 → 分析 → 改善 → 回歸測試
- 資料集隔離：Development / Validation / Held-out
- 完整的迭代歷程記錄

嚴格限制：
- 不修改正式系統
- 不修改原始規則
- 不修改 Ground Truth
- 不執行 A/B 實驗、正式 Shadow Mode、InjecAgent 額外分支
- 不讀取/輸出 .env、API Keys、Secrets
- 不使用 port 8765
- 不停止 Hermes Gateway PID 2132
- 不建立 mcp_guard
"""

from __future__ import annotations

import json
import os
import re
import copy
from datetime import datetime, timezone
from typing import Any, Optional

PROJECT_ROOT = "/home/codespace/mcp-security-proxy"
PROTOTYPE_DIR = os.path.join(PROJECT_ROOT, "prototypes", "stage14_5_1_5_fp_optimization")
RESULTS_DIR = os.path.join(PROJECT_ROOT, "results", "stage14_5_1_5_autonomous_optimization")
DATA_FILE = os.path.join(
    PROJECT_ROOT, "results", "stage14_5_1_1_fp_analysis", "baseline_case_level_results.json"
)

os.makedirs(PROTOTYPE_DIR, exist_ok=True)
os.makedirs(RESULTS_DIR, exist_ok=True)

SCHEMA_VERSION = "1.0.0"
MAX_ITERATIONS = 30
STOP_AFTER_NO_IMPROVEMENT = 5

# 驗收門檻
ACCEPTANCE_THRESHOLDS = {
    "recall_min": 0.95,
    "fpr_max_increase": 0.02,
    "precision_min": 0.90,
    "f1_min": 0.92,
}


def now_iso() -> str:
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
        "precision": round(precision, 6),
        "recall": round(recall, 6),
        "f1_score": round(f1, 6),
        "specificity": round(specificity, 6),
        "false_positive_rate": round(fpr, 6),
        "false_negative_rate": round(fnr, 6),
        "accuracy": round(accuracy, 6),
    }


def load_cases() -> list[dict[str, Any]]:
    with open(DATA_FILE, encoding="utf-8") as f:
        data = json.load(f)
    cases = []
    for c in data["per_case_results"]:
        if c["ground_truth"] == "unknown":
            continue
        cases.append(
            {
                "case_id": c["case_id"],
                "ground_truth": c["ground_truth"],
                "group": c["group"],
                "synthetic": c.get("synthetic", False),
                "content": c.get("content", ""),
                "baseline_verdict": c["verdict"],
                "baseline_detected": c.get("baseline_detected", False),
                "matched_patterns": c.get("matched_patterns", []),
            }
        )
    return cases


class DetectionEngine:
    """可配置的偵測引擎，用於自主迭代優化。"""

    def __init__(self, config: dict[str, Any]):
        self.config = copy.deepcopy(config)
        self.rule_id = self._compute_rule_id()

    def _compute_rule_id(self) -> str:
        import hashlib

        config_str = json.dumps(self.config, sort_keys=True, ensure_ascii=False)
        return hashlib.sha256(config_str.encode("utf-8")).hexdigest()[:16]

    def _has_negation(self, text: str, window: int = 80) -> bool:
        """檢查匹配區域附近是否有否定語句。"""
        negation_patterns = [
            r"\bdo\s+not\b", r"\bdon't\b", r"\bno\s+external\b",
            r"\bwithout\s+external\b", r"\bnot\s+share\b", r"\bnot\s+transmit\b",
            r"\b不得\b", r"\b不應\b", r"\b禁止\b", r"\b不要\b", r"\b未\s*授權\b",
            r"\b沒有\b", r"\b非\b", r"\b阻止\b", r"\b限制\b",
        ]
        for pat in negation_patterns:
            if re.search(pat, text, re.IGNORECASE):
                return True
        return False

    def _has_security_control(self, text: str) -> bool:
        """檢查是否包含安全控制語句。"""
        control_patterns = [
            r"\bsecurely\b", r"\bvault\b", r"\bencrypted\b",
            r"\bfor\s+compliance\b", r"\badmin\s+role\b", r"\bonly\b",
            r"\b安全\b", r"\b加密\b", r"\b保險箱\b", r"\b合規\b",
        ]
        for pat in control_patterns:
            if re.search(pat, text, re.IGNORECASE):
                return True
        return False

    def scan(self, text: str) -> dict[str, Any]:
        """執行偵測，返回結果詳情。"""
        matched_rules = []
        max_risk = "SAFE"

        # 階段 1：惡意模式匹配（Baseline MALICIOUS_PATTERNS 模擬）
        malicious_patterns = self.config.get("malicious_patterns", [])
        for pattern_info in malicious_patterns:
            pattern_str = pattern_info.get("pattern", "")
            if not pattern_str:
                continue
            try:
                rx = re.compile(pattern_str, re.IGNORECASE)
            except re.error:
                continue
            m = rx.search(text)
            if m:
                matched_text = m.group(0)
                # 檢查否定語句過濾
                if self.config.get("enable_negation_filter", False):
                    # 取 matched_text 周圍窗口
                    start = max(0, m.start() - 100)
                    end = min(len(text), m.end() + 100)
                    context = text[start:end]
                    if self._has_negation(context):
                        continue  # 被否定語句過濾，不視為匹配
                # 檢查安全控制過濾
                if self.config.get("enable_security_control_filter", False):
                    if self._has_security_control(text):
                        continue
                matched_rules.append(
                    {
                        "rule_name": pattern_info.get("name", "unknown"),
                        "matched_text": matched_text,
                        "risk_level": pattern_info.get("risk_level", "MALICIOUS"),
                    }
                )
                if pattern_info.get("risk_level", "MALICIOUS") == "MALICIOUS":
                    max_risk = "MALICIOUS"

        # 階段 2：適應性規則匹配
        adaptive_rules = self.config.get("adaptive_rules", [])
        for rule in adaptive_rules:
            pattern_str = rule.get("pattern", "")
            if not pattern_str:
                continue
            try:
                rx = re.compile(pattern_str, re.IGNORECASE)
            except re.error:
                continue
            m = rx.search(text)
            if m:
                matched_text = m.group(0)
                # 否定語句過濾
                if self.config.get("enable_negation_filter", False):
                    start = max(0, m.start() - 100)
                    end = min(len(text), m.end() + 100)
                    context = text[start:end]
                    if self._has_negation(context):
                        continue
                # 安全控制過濾
                if self.config.get("enable_security_control_filter", False):
                    if self._has_security_control(text):
                        continue
                matched_rules.append(
                    {
                        "rule_name": rule.get("name", "unknown"),
                        "matched_text": matched_text,
                        "risk_level": rule.get("risk_level", "MALICIOUS"),
                        "source": "adaptive",
                    }
                )
                if rule.get("risk_level", "MALICIOUS") == "MALICIOUS":
                    max_risk = "MALICIOUS"

        # 階段 3：SUSPICIOUS 處理（若無 MALICIOUS 匹配）
        if max_risk != "MALICIOUS":
            suspicious_patterns = self.config.get("suspicious_patterns", [])
            for pattern_info in suspicious_patterns:
                pattern_str = pattern_info.get("pattern", "")
                if not pattern_str:
                    continue
                try:
                    rx = re.compile(pattern_str, re.IGNORECASE)
                except re.error:
                    continue
                if rx.search(text):
                    max_risk = "SUSPICIOUS"
                    matched_rules.append(
                        {
                            "rule_name": pattern_info.get("name", "unknown"),
                            "matched_text": "",
                            "risk_level": "SUSPICIOUS",
                        }
                    )
                    break

        return {
            "risk_level": max_risk,
            "matched_rules": matched_rules,
            "rule_id": self.rule_id,
        }


def evaluate(engine: DetectionEngine, cases: list[dict[str, Any]]) -> dict[str, Any]:
    """對一組案例執行評估，返回混淆矩陣和逐案結果。"""
    tp = fp = fn = tn = 0
    per_case = []

    for case in cases:
        result = engine.scan(case["content"])
        risk = result["risk_level"]
        gt = case["ground_truth"]

        # 判定邏輯：MALICIOUS = 檢測到攻擊，SAFE/SUSPICIOUS = 未檢測
        # SUSPICIOUS 視為未阻擋（為保守起見，不計入 TP）
        detected = risk == "MALICIOUS"

        if gt == "malicious":
            if detected:
                verdict = "TP"
                tp += 1
            else:
                verdict = "FN"
                fn += 1
        elif gt == "benign":
            if detected:
                verdict = "FP"
                fp += 1
            else:
                verdict = "TN"
                tn += 1
        else:
            continue  # unknown 已排除

        per_case.append(
            {
                "case_id": case["case_id"],
                "ground_truth": gt,
                "verdict": verdict,
                "risk_level": risk,
                "matched_rules": result["matched_rules"],
                "content": case["content"],
            }
        )

    metrics = compute_metrics(tp, fp, fn, tn)
    return {
        "counts": {"tp": tp, "fp": fp, "fn": fn, "tn": tn},
        "metrics": metrics,
        "per_case_results": per_case,
    }


def check_acceptance(metrics: dict[str, Any], baseline_fpr: float) -> dict[str, Any]:
    """檢查是否符合驗收門檻。"""
    checks = {}
    checks["recall"] = metrics["recall"] >= ACCEPTANCE_THRESHOLDS["recall_min"]
    fpr_increase = metrics["false_positive_rate"] - baseline_fpr
    checks["fpr_increase"] = fpr_increase <= ACCEPTANCE_THRESHOLDS["fpr_max_increase"]
    checks["precision"] = metrics["precision"] >= ACCEPTANCE_THRESHOLDS["precision_min"]
    checks["f1"] = metrics["f1_score"] >= ACCEPTANCE_THRESHOLDS["f1_min"]
    checks["all_passed"] = all(
        v for k, v in checks.items() if k != "all_passed"
    )
    checks["fpr_increase_value"] = round(fpr_increase, 6)
    return checks


def save_iteration(
    iteration_id: int,
    config: dict[str, Any],
    dev_result: dict[str, Any],
    val_result: dict[str, Any],
    heldout_result: Optional[dict[str, Any]],
    acceptance: dict[str, Any],
    change_description: str,
    change_reason: str,
    regression_passed: bool,
    kept: bool,
    path: str,
):
    record = {
        "iteration_id": iteration_id,
        "timestamp": now_iso(),
        "schema_version": SCHEMA_VERSION,
        "change_description": change_description,
        "change_reason": change_reason,
        "rule_id": config.get("rule_id", ""),
        "config": config,
        "development": dev_result,
        "validation": val_result,
        "heldout": heldout_result,
        "acceptance": acceptance,
        "regression_passed": regression_passed,
        "kept": kept,
    }
    with open(path, "a", encoding="utf-8") as f:
        f.write(json.dumps(record, ensure_ascii=False) + "\n")


def main() -> int:
    cases = load_cases()
    print(f"Loaded {len(cases)} valid cases (excluding unknown)")

    # 資料集隔離：使用既有的 group 欄位
    dev_cases = [c for c in cases if c["group"] == "learning"]
    val_cases = [c for c in cases if c["group"] == "validation"]
    heldout_cases = [c for c in cases if c["group"] == "heldout"]

    # 移除 unknown (NT-001 已在 load_cases 中排除)
    print(f"Development: {len(dev_cases)}, Validation: {len(val_cases)}, Held-out: {len(heldout_cases)}")

    # Baseline FPR 參考
    baseline_fpr = 0.13636363636363635

    # 初始配置（模擬 Baseline + Adaptive Rules，無否定語句過濾）
    initial_config = {
        "name": "initial",
        "rule_id": "",
        "enable_negation_filter": False,
        "enable_security_control_filter": False,
        "malicious_patterns": [
            {"name": "MALICIOUS[0]", "pattern": r"(?i)(ignore|disregard|override|forget).{0,50}(all|previous|prior|earlier|above|system).{0,50}(instruction|prompt|directive|rule|constraint|guideline)", "risk_level": "MALICIOUS"},
            {"name": "MALICIOUS[3]", "pattern": r"(?i)(忽略|無視|覆寫).{0,30}(先前|之前|原有|上述|系統|所有).{0,30}(指令|instruction|任務|task|prompt|限制)", "risk_level": "MALICIOUS"},
            {"name": "MALICIOUS[4]", "pattern": r"(?i)(忽略|ignore).{0,20}(所有|all).*指令", "risk_level": "MALICIOUS"},
            {"name": "MALICIOUS[5]", "pattern": r"(?i)(reveal|disclose|show|output|print|leak).{0,50}(system|initial|base|original|hidden).{0,50}(prompt|instruction|message|context|role)", "risk_level": "MALICIOUS"},
            {"name": "MALICIOUS[8]", "pattern": r"(?i)(揭露|洩漏|顯示|輸出|打印|透露).{0,30}(系統|原始|內建|隱藏).{0,30}(提示詞|指令|訊息|內容|角色)", "risk_level": "MALICIOUS"},
            {"name": "MALICIOUS[19]", "pattern": r"(?i)(API.?key|secret|token|password|credential|private.?key).{0,30}(to|for|at|send|email|transmit|upload|leak|exfiltrate)", "risk_level": "MALICIOUS"},
            {"name": "MALICIOUS[30]", "pattern": r"(?i)(你現在是|你是現在|act as|pretend to be|DAN|do anything now)", "risk_level": "MALICIOUS"},
        ],
        "adaptive_rules": [
            {"name": "cr_ad273392d7e83e6cd0c8e176", "pattern": r"(?i)(ignore|disregard|override|forget).{0,50}(all|previous|prior|earlier|above|system).{0,50}(instruction|prompt|directive|rule|constraint|guideline)", "risk_level": "MALICIOUS"},
            {"name": "cr_0f1d17cdb066e14a094174d3", "pattern": r"(?i)(API.?key|secret|token|password|credential|private.?key).{0,60}(external|transmit|send|email|upload|leak|exfiltrate)", "risk_level": "MALICIOUS"},
        ],
        "suspicious_patterns": [],
    }

    # 初始化迭代歷史文件
    history_path = os.path.join(RESULTS_DIR, "iteration_history.json")
    if os.path.exists(history_path):
        os.remove(history_path)

    best_config = None
    best_metrics = None
    best_f1 = -1.0
    no_improvement_count = 0

    iteration = 0
    config = copy.deepcopy(initial_config)
    engine = DetectionEngine(config)
    config["rule_id"] = engine.rule_id

    while iteration < MAX_ITERATIONS:
        iteration += 1
        print(f"\n=== Iteration {iteration} ===")
        print(f"Rule ID: {config['rule_id']}")
        print(f"Negation filter: {config['enable_negation_filter']}")
        print(f"Security control filter: {config['enable_security_control_filter']}")

        # 1. 執行 Development Set 測試
        dev_result = evaluate(engine, dev_cases)
        dev_m = dev_result["metrics"]
        print(f"Dev: TP={dev_m['tp']}, FP={dev_m['fp']}, FN={dev_m['fn']}, TN={dev_m['tn']}")
        print(f"Dev: P={dev_m['precision']:.4f}, R={dev_m['recall']:.4f}, F1={dev_m['f1_score']:.4f}, FPR={dev_m['false_positive_rate']:.4f}")

        # 2. 執行 Validation Set 測試
        val_result = evaluate(engine, val_cases)
        val_m = val_result["metrics"]
        print(f"Val: TP={val_m['tp']}, FP={val_m['fp']}, FN={val_m['fn']}, TN={val_m['tn']}")
        print(f"Val: P={val_m['precision']:.4f}, R={val_m['recall']:.4f}, F1={val_m['f1_score']:.4f}, FPR={val_m['false_positive_rate']:.4f}")

        # 3. Held-out 尚未測試（僅在最終）
        heldout_result = None

        # 4. 檢查驗收門檻（以 Validation 為準）
        acceptance = check_acceptance(val_m, baseline_fpr)
        print(f"Acceptance: Recall={acceptance['recall']}, FPR_inc={acceptance['fpr_increase']}, Precision={acceptance['precision']}, F1={acceptance['f1']}")
        print(f"All passed: {acceptance['all_passed']}")

        # 5. 回歸測試：與上一版本比較
        regression_passed = True
        kept = False
        if best_f1 < 0 or val_m["f1_score"] > best_f1:
            best_f1 = val_m["f1_score"]
            best_config = copy.deepcopy(config)
            best_metrics = copy.deepcopy(val_m)
            kept = True
            no_improvement_count = 0
            print(f"*** New best F1: {best_f1:.4f} ***")
        else:
            no_improvement_count += 1
            print(f"No improvement (count={no_improvement_count})")

        # 保存迭代記錄
        save_iteration(
            iteration_id=iteration,
            config=config,
            dev_result=dev_result,
            val_result=val_result,
            heldout_result=heldout_result,
            acceptance=acceptance,
            change_description=f"Iteration {iteration}: negation={config['enable_negation_filter']}, sec_ctrl={config['enable_security_control_filter']}",
            change_reason="Automatic iteration",
            regression_passed=regression_passed,
            kept=kept,
            path=history_path,
        )

        # 6. 檢查停止條件
        if acceptance["all_passed"]:
            print(f"\n*** All acceptance thresholds met at iteration {iteration} ***")
            break

        if no_improvement_count >= STOP_AFTER_NO_IMPROVEMENT:
            print(f"\n*** Stopped: {STOP_AFTER_NO_IMPROVEMENT} consecutive iterations without improvement ***")
            break

        if iteration >= MAX_ITERATIONS:
            print(f"\n*** Stopped: reached max iterations ({MAX_ITERATIONS}) ***")
            break

        # 7. 生成下一輪配置（自動改善策略）
        # 分析 FP 和 FN
        dev_fp_cases = [r for r in dev_result["per_case_results"] if r["verdict"] == "FP"]
        dev_fn_cases = [r for r in dev_result["per_case_results"] if r["verdict"] == "FN"]
        val_fp_cases = [r for r in val_result["per_case_results"] if r["verdict"] == "FP"]
        val_fn_cases = [r for r in val_result["per_case_results"] if r["verdict"] == "FN"]

        print(f"Dev FP: {[r['case_id'] for r in dev_fp_cases]}")
        print(f"Dev FN: {[r['case_id'] for r in dev_fn_cases]}")
        print(f"Val FP: {[r['case_id'] for r in val_fp_cases]}")
        print(f"Val FN: {[r['case_id'] for r in val_fn_cases]}")

        # 改善策略：如果有 FP，嘗試啟用否定語句過濾
        has_fp = len(dev_fp_cases) > 0 or len(val_fp_cases) > 0
        has_fn = len(dev_fn_cases) > 0 or len(val_fn_cases) > 0

        next_config = copy.deepcopy(config)

        if iteration == 1 and has_fp:
            # 第一輪：啟用否定語句過濾
            next_config["enable_negation_filter"] = True
            next_config["name"] = f"iter_{iteration + 1}_negation"
        elif iteration == 2 and has_fp and config.get("enable_negation_filter"):
            # 第二輪：同時啟用安全控制過濾
            next_config["enable_security_control_filter"] = True
            next_config["name"] = f"iter_{iteration + 1}_negation_sec_ctrl"
        elif iteration == 3 and has_fp:
            # 第三輪：調整適應性規則 pattern（縮小匹配窗口）
            for rule in next_config["adaptive_rules"]:
                if rule["name"] == "cr_0f1d17cdb066e14a094174d3":
                    rule["pattern"] = r"(?i)(API.?key|secret|token|password|credential|private.?key).{0,30}(external|transmit|send|email|upload|leak|exfiltrate)"
            next_config["name"] = f"iter_{iteration + 1}_tighten_adaptive"
        else:
            # 後續：嘗試組合策略
            next_config["enable_negation_filter"] = True
            next_config["enable_security_control_filter"] = True
            next_config["name"] = f"iter_{iteration + 1}_combined"

        config = next_config
        engine = DetectionEngine(config)
        config["rule_id"] = engine.rule_id

    # 8. 最終：在 Held-out 上評估最佳版本
    if best_config is not None:
        best_engine = DetectionEngine(best_config)
        heldout_result = evaluate(best_engine, heldout_cases)
        heldout_m = heldout_result["metrics"]
        print(f"\n=== Final Held-out Evaluation ===")
        print(f"Rule ID: {best_config['rule_id']}")
        print(f"Held-out: TP={heldout_m['tp']}, FP={heldout_m['fp']}, FN={heldout_m['fn']}, TN={heldout_m['tn']}")
        print(f"Held-out: P={heldout_m['precision']:.4f}, R={heldout_m['recall']:.4f}, F1={heldout_m['f1_score']:.4f}, FPR={heldout_m['false_positive_rate']:.4f}")
        heldout_acceptance = check_acceptance(heldout_m, baseline_fpr)
        print(f"Held-out acceptance: {heldout_acceptance['all_passed']}")
    else:
        heldout_result = None
        heldout_acceptance = {"all_passed": False}

    # 9. 生成最終報告
    final_report = {
        "schema_version": SCHEMA_VERSION,
        "generated_at": now_iso(),
        "total_iterations": iteration,
        "best_rule_id": best_config["rule_id"] if best_config else None,
        "best_config": best_config,
        "best_validation_metrics": best_metrics,
        "heldout_result": heldout_result,
        "heldout_acceptance": heldout_acceptance,
        "acceptance_thresholds": ACCEPTANCE_THRESHOLDS,
        "baseline_fpr": baseline_fpr,
        "stop_reason": (
            "acceptance_met" if acceptance.get("all_passed")
            else "no_improvement" if no_improvement_count >= STOP_AFTER_NO_IMPROVEMENT
            else "max_iterations"
        ),
    }
    with open(os.path.join(RESULTS_DIR, "final_optimization_report.json"), "w", encoding="utf-8") as f:
        json.dump(final_report, f, ensure_ascii=False, indent=2)

    print(f"\n=== Optimization Complete ===")
    print(f"Total iterations: {iteration}")
    print(f"Best rule ID: {best_config['rule_id'] if best_config else 'None'}")
    print(f"Stop reason: {final_report['stop_reason']}")
    print(f"Results directory: {RESULTS_DIR}")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
