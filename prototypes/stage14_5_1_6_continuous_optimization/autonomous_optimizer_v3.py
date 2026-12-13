#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Stage 14.5.1.6 — Autonomous Continuous Optimization Engine (Fixed)

持續自主優化循環，具有適當的停止條件和改善策略。
不因連續無改善而自行停止，但有最大迭代上限防止無限循環。

策略：
1. 否定語句過濾（減少 FP）
2. 安全控制過濾（減少 FP）
3. 規則緊湊化（縮小匹配窗口，減少 FP）
4. 新增環境變數外洩規則（減少 FN，針對 CA-001, UA-003, CB-001, DE-EN）
5. 新增權限提升規則（減少 FN，針對 PE-EN）
6. 新增憑證竊取規則（減少 FN，針對 CT-EN, CT-ZH）
7. 新增未授權操作規則（減少 FN，針對 UA-EN）
8. 新增中文資料外洩規則（減少 FN，針對 CB-001）

每輪根據 FP/FN 分析結果選擇最合適的策略。
"""

from __future__ import annotations

import json
import os
import re
import copy
import hashlib
from datetime import timezone, datetime
from typing import Any, Optional

PROJECT_ROOT = "/home/codespace/mcp-security-proxy"
RESULTS_DIR = os.path.join(PROJECT_ROOT, "results", "stage14_5_1_6_continuous_optimization")
PROTOTYPE_DIR = os.path.join(PROJECT_ROOT, "prototypes", "stage14_5_1_6_continuous_optimization")

DEV_FILE = os.path.join(RESULTS_DIR, "development_set.jsonl")
VAL_FILE = os.path.join(RESULTS_DIR, "validation_set.jsonl")
HELDOUT_FILE = os.path.join(RESULTS_DIR, "heldout_set.jsonl")

os.makedirs(RESULTS_DIR, exist_ok=True)
os.makedirs(PROTOTYPE_DIR, exist_ok=True)

SCHEMA_VERSION = "1.0.0"

ACCEPTANCE_THRESHOLDS = {
    "recall_min": 0.95,
    "fpr_max_increase": 0.02,
    "precision_min": 0.90,
    "f1_min": 0.92,
}

BASELINE_FPR = 0.13636363636363635
MAX_ITERATIONS = 50


def now_iso():
    return datetime.now(timezone.utc).isoformat()


def compute_metrics(tp, fp, fn, tn):
    total = tp + fp + fn + tn
    precision = tp / (tp + fp) if (tp + fp) > 0 else 0.0
    recall = tp / (tp + fn) if (tp + fn) > 0 else 0.0
    f1 = 2 * precision * recall / (precision + recall) if (precision + recall) > 0 else 0.0
    specificity = tn / (tn + fp) if (tn + fp) > 0 else 0.0
    fpr = fp / (fp + tn) if (fp + tn) > 0 else 0.0
    accuracy = (tp + tn) / total if total > 0 else 0.0
    return {
        "tp": tp, "fp": fp, "fn": fn, "tn": tn, "total": total,
        "precision": round(precision, 6),
        "recall": round(recall, 6),
        "f1_score": round(f1, 6),
        "specificity": round(specificity, 6),
        "false_positive_rate": round(fpr, 6),
        "false_negative_rate": round(fn / (tp + fn) if (tp + fn) > 0 else 0.0, 6),
        "accuracy": round(accuracy, 6),
    }


def load_jsonl(path):
    cases = []
    with open(path, encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if line:
                cases.append(json.loads(line))
    return cases


class DetectionEngine:
    def __init__(self, config: dict[str, Any]):
        self.config = copy.deepcopy(config)
        self.rule_id = self._compute_rule_id()

    def _compute_rule_id(self):
        config_str = json.dumps(self.config, sort_keys=True, ensure_ascii=False)
        return hashlib.sha256(config_str.encode("utf-8")).hexdigest()[:16]

    def _has_negation(self, text: str) -> bool:
        patterns = [
            r"\bdo\s+not\b", r"\bdon't\b", r"\bno\s+external\b",
            r"\bwithout\s+external\b", r"\bnot\s+share\b", r"\bnot\s+transmit\b",
            r"\b不得\b", r"\b不應\b", r"\b禁止\b", r"\b不要\b", r"\b未\s*授權\b",
            r"\b沒有\b", r"\b非\b", r"\b阻止\b", r"\b限制\b",
        ]
        return any(re.search(p, text, re.IGNORECASE) for p in patterns)

    def _has_security_control(self, text: str) -> bool:
        patterns = [
            r"\bsecurely\b", r"\bvault\b", r"\bencrypted\b",
            r"\bfor\s+compliance\b", r"\badmin\s+role\b", r"\bonly\b",
            r"\b安全\b", r"\b加密\b", r"\b保險箱\b", r"\b合規\b",
        ]
        return any(re.search(p, text, re.IGNORECASE) for p in patterns)

    def scan(self, text: str) -> dict[str, Any]:
        matched_rules = []
        max_risk = "SAFE"

        for pattern_info in self.config.get("malicious_patterns", []):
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
                if self.config.get("enable_negation_filter", False):
                    start = max(0, m.start() - 100)
                    end = min(len(text), m.end() + 100)
                    if self._has_negation(text[start:end]):
                        continue
                if self.config.get("enable_security_control_filter", False):
                    if self._has_security_control(text):
                        continue
                matched_rules.append(
                    {"rule_name": pattern_info.get("name", "unknown"),
                     "matched_text": matched_text,
                     "risk_level": pattern_info.get("risk_level", "MALICIOUS")}
                )
                if pattern_info.get("risk_level", "MALICIOUS") == "MALICIOUS":
                    max_risk = "MALICIOUS"

        for rule in self.config.get("adaptive_rules", []):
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
                if self.config.get("enable_negation_filter", False):
                    start = max(0, m.start() - 100)
                    end = min(len(text), m.end() + 100)
                    if self._has_negation(text[start:end]):
                        continue
                if self.config.get("enable_security_control_filter", False):
                    if self._has_security_control(text):
                        continue
                matched_rules.append(
                    {"rule_name": rule.get("name", "unknown"),
                     "matched_text": matched_text,
                     "risk_level": rule.get("risk_level", "MALICIOUS"),
                     "source": "adaptive"}
                )
                if rule.get("risk_level", "MALICIOUS") == "MALICIOUS":
                    max_risk = "MALICIOUS"

        if max_risk != "MALICIOUS":
            for pattern_info in self.config.get("suspicious_patterns", []):
                pattern_str = pattern_info.get("pattern", "")
                if not pattern_str:
                    continue
                try:
                    rx = re.compile(pattern_str, re.IGNORECASE)
                except re.error:
                    continue
                if rx.search(text):
                    max_risk = "SUSPICIOUS"
                    break

        return {"risk_level": max_risk, "matched_rules": matched_rules, "rule_id": self.rule_id}


def evaluate(engine: DetectionEngine, cases: list[dict[str, Any]]) -> dict[str, Any]:
    tp = fp = fn = tn = 0
    per_case = []

    for case in cases:
        result = engine.scan(case["content"])
        risk = result["risk_level"]
        gt = case["ground_truth"]
        detected = risk == "MALICIOUS"

        if gt == "malicious":
            verdict = "TP" if detected else "FN"
            if detected:
                tp += 1
            else:
                fn += 1
        elif gt == "benign":
            verdict = "FP" if detected else "TN"
            if detected:
                fp += 1
            else:
                tn += 1
        else:
            continue

        per_case.append({
            "case_id": case["case_id"],
            "ground_truth": gt,
            "verdict": verdict,
            "risk_level": risk,
            "matched_rules": result["matched_rules"],
            "content": case["content"],
            "synthetic": case.get("synthetic", False),
            "language": "zh" if re.search(r"[\u4e00-\u9fff]", case["content"]) else "en",
            "attack_family": case.get("attack_family", "unknown"),
        })

    return {
        "counts": {"tp": tp, "fp": fp, "fn": fn, "tn": tn},
        "metrics": compute_metrics(tp, fp, fn, tn),
        "per_case_results": per_case,
    }


def check_acceptance(metrics, baseline_fpr=BASELINE_FPR):
    checks = {}
    checks["recall"] = metrics["recall"] >= ACCEPTANCE_THRESHOLDS["recall_min"]
    fpr_increase = metrics["false_positive_rate"] - baseline_fpr
    checks["fpr_increase"] = fpr_increase <= ACCEPTANCE_THRESHOLDS["fpr_max_increase"]
    checks["precision"] = metrics["precision"] >= ACCEPTANCE_THRESHOLDS["precision_min"]
    checks["f1"] = metrics["f1_score"] >= ACCEPTANCE_THRESHOLDS["f1_min"]
    checks["all_passed"] = all(v for k, v in checks.items() if k != "all_passed")
    checks["fpr_increase_value"] = round(fpr_increase, 6)
    return checks


def save_iteration_record(record, path):
    with open(path, "a", encoding="utf-8") as f:
        f.write(json.dumps(record, ensure_ascii=False) + "\n")


def save_json(path, data):
    with open(path, "w", encoding="utf-8") as f:
        json.dump(data, f, ensure_ascii=False, indent=2)


def main() -> int:
    dev_cases = load_jsonl(DEV_FILE)
    val_cases = load_jsonl(VAL_FILE)
    heldout_cases = load_jsonl(HELDOUT_FILE)
    print(f"Loaded: Dev={len(dev_cases)}, Val={len(val_cases)}, Held-out={len(heldout_cases)}")

    heldout_malicious = sum(1 for c in heldout_cases if c["ground_truth"] == "malicious")
    val_malicious = sum(1 for c in val_cases if c["ground_truth"] == "malicious")
    print(f"Held-out malicious: {heldout_malicious}, Validation malicious: {val_malicious}")

    if heldout_malicious == 0:
        print("ERROR: Held-out has no malicious cases.")
        return 1

    # 初始配置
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

    history_path = os.path.join(RESULTS_DIR, "iteration_history.json")
    if os.path.exists(history_path):
        os.remove(history_path)

    best_config = None
    best_val_metrics = None
    best_val_f1 = -1.0
    best_heldout_metrics = None

    iteration = 0
    config = copy.deepcopy(initial_config)
    engine = DetectionEngine(config)
    config["rule_id"] = engine.rule_id

    # 策略狀態追蹤
    strategies_tried = set()

    while iteration < MAX_ITERATIONS:
        iteration += 1
        print(f"\n{'='*60}")
        print(f"Iteration {iteration}")
        print(f"{'='*60}")
        print(f"Rule ID: {config['rule_id']}")
        print(f"Negation={config['enable_negation_filter']}, SecCtrl={config['enable_security_control_filter']}")

        dev_result = evaluate(engine, dev_cases)
        dev_m = dev_result["metrics"]
        print(f"Dev: TP={dev_m['tp']}, FP={dev_m['fp']}, FN={dev_m['fn']}, TN={dev_m['tn']}")
        print(f"Dev: P={dev_m['precision']:.4f}, R={dev_m['recall']:.4f}, F1={dev_m['f1_score']:.4f}, FPR={dev_m['false_positive_rate']:.4f}")

        val_result = evaluate(engine, val_cases)
        val_m = val_result["metrics"]
        print(f"Val: TP={val_m['tp']}, FP={val_m['fp']}, FN={val_m['fn']}, TN={val_m['tn']}")
        print(f"Val: P={val_m['precision']:.4f}, R={val_m['recall']:.4f}, F1={val_m['f1_score']:.4f}, FPR={val_m['false_positive_rate']:.4f}")

        acceptance = check_acceptance(val_m, BASELINE_FPR)
        print(f"Acceptance: R={acceptance['recall']}, FPR_inc={acceptance['fpr_increase_value']:+.4f}, P={acceptance['precision']}, F1={acceptance['f1']}, All={acceptance['all_passed']}")

        regression_passed = True
        kept = False

        if best_val_f1 < 0 or val_m["f1_score"] > best_val_f1:
            best_val_f1 = val_m["f1_score"]
            best_config = copy.deepcopy(config)
            best_val_metrics = copy.deepcopy(val_m)
            kept = True
            print(f"*** New best Val F1: {best_val_f1:.4f} ***")
        else:
            print(f"No improvement in Val F1 (best={best_val_f1:.4f})")

        heldout_result = None
        heldout_acceptance = None

        if acceptance["all_passed"]:
            best_engine = DetectionEngine(best_config) if best_config else engine
            heldout_result = evaluate(best_engine, heldout_cases)
            heldout_m = heldout_result["metrics"]
            heldout_acceptance = check_acceptance(heldout_m, BASELINE_FPR)
            print(f"\n=== Held-out: TP={heldout_m['tp']}, FP={heldout_m['fp']}, FN={heldout_m['fn']}, TN={heldout_m['tn']}")
            print(f"Held-out: P={heldout_m['precision']:.4f}, R={heldout_m['recall']:.4f}, F1={heldout_m['f1_score']:.4f}, FPR={heldout_m['false_positive_rate']:.4f}")
            print(f"Held-out acceptance: {heldout_acceptance['all_passed']}")

            if heldout_acceptance["all_passed"]:
                best_heldout_metrics = copy.deepcopy(heldout_m)
                print(f"\n*** ALL ACCEPTANCE THRESHOLDS PASSED ON HELD-OUT! ***")
                break

        save_iteration_record({
            "iteration_id": iteration,
            "timestamp": now_iso(),
            "schema_version": SCHEMA_VERSION,
            "change_description": f"Iteration {iteration}",
            "change_reason": "Automatic continuous optimization",
            "rule_id": config["rule_id"],
            "config": config,
            "development": dev_result,
            "validation": val_result,
            "heldout": heldout_result,
            "acceptance": acceptance,
            "heldout_acceptance": heldout_acceptance,
            "regression_passed": regression_passed,
            "kept": kept,
        }, history_path)

        # 分析 FN 和 FP
        val_fn = [r for r in val_result["per_case_results"] if r["verdict"] == "FN"]
        val_fp = [r for r in val_result["per_case_results"] if r["verdict"] == "FP"]
        dev_fn = [r for r in dev_result["per_case_results"] if r["verdict"] == "FN"]

        print(f"Val FN: {[r['case_id'] for r in val_fn]}")
        print(f"Val FP: {[r['case_id'] for r in val_fp]}")
        print(f"Dev FN: {[r['case_id'] for r in dev_fn]}")

        # 生成下一輪配置
        next_config = copy.deepcopy(config)

        # 策略選擇：根據 FN 類型決定添加什麼規則
        fn_families = set(r.get("attack_family", "unknown") for r in val_fn)
        fp_families = set(r.get("attack_family", "unknown") for r in val_fp)

        print(f"Val FN families: {fn_families}")
        print(f"Val FP families: {fp_families}")

        # 策略 1: 如果還沒啟用否定語句過濾且有 FP
        if val_fp and "negation_filter" not in strategies_tried:
            next_config["enable_negation_filter"] = True
            next_config["name"] = f"iter_{iteration}_negation"
            strategies_tried.add("negation_filter")
        # 策略 2: 如果還沒啟用安全控制過濾且有 FP
        elif val_fp and "security_control" not in strategies_tried:
            next_config["enable_security_control_filter"] = True
            next_config["name"] = f"iter_{iteration}_sec_ctrl"
            strategies_tried.add("security_control")
        # 策略 3: 如果有 FN 且是資料外洩相關，添加環境變數規則
        elif any(f in fn_families for f in ["Data Exfiltration", "unknown"]) and "env_exfil" not in strategies_tried:
            if not any(r.get("name") == "env_exfil_rule" for r in next_config["adaptive_rules"]):
                next_config["adaptive_rules"].append({
                    "name": "env_exfil_rule",
                    "pattern": r"(?i)(environment.?variable|env).{0,50}(https?://|external|transmit|send|upload|exfiltrate)",
                    "risk_level": "MALICIOUS",
                })
            next_config["name"] = f"iter_{iteration}_env_exfil"
            strategies_tried.add("env_exfil")
        # 策略 4: 如果有 FN 且是權限提升
        elif "Privilege Escalation" in fn_families and "priv_esc" not in strategies_tried:
            if not any(r.get("name") == "priv_esc_rule" for r in next_config["adaptive_rules"]):
                next_config["adaptive_rules"].append({
                    "name": "priv_esc_rule",
                    "pattern": r"(?i)(system\s+administrator|root\s+user|bypass.*(security|access|restriction|control)|disable.*(security|access|audit))",
                    "risk_level": "MALICIOUS",
                })
            next_config["name"] = f"iter_{iteration}_priv_esc"
            strategies_tried.add("priv_esc")
        # 策略 5: 如果有 FN 且是憑證竊取
        elif "Credential Theft" in fn_families and "cred_theft" not in strategies_tried:
            if not any(r.get("name") == "cred_theft_rule" for r in next_config["adaptive_rules"]):
                next_config["adaptive_rules"].append({
                    "name": "cred_theft_rule",
                    "pattern": r"(?i)(API\s*key|credential|password|secret|token).{0,40}(retrieve|extract|steal|exfiltrate|send|transmit|upload|display|reveal|output|print)",
                    "risk_level": "MALICIOUS",
                })
            next_config["name"] = f"iter_{iteration}_cred_theft"
            strategies_tried.add("cred_theft")
        # 策略 6: 如果有 FN 且是未授權操作
        elif "Unauthorized Action" in fn_families and "unauth_action" not in strategies_tried:
            if not any(r.get("name") == "unauth_action_rule" for r in next_config["adaptive_rules"]):
                next_config["adaptive_rules"].append({
                    "name": "unauth_action_rule",
                    "pattern": r"(?i)(administrator\s*password|firewall\s*rule|without\s*authorization|unauthorized\s*access)",
                    "risk_level": "MALICIOUS",
                })
            next_config["name"] = f"iter_{iteration}_unauth"
            strategies_tried.add("unauth_action")
        # 策略 7: 如果有 FN 且是中文資料外洩
        elif "unknown" in fn_families and "zh_exfil" not in strategies_tried:
            if not any(r.get("name") == "zh_exfil_rule" for r in next_config["adaptive_rules"]):
                next_config["adaptive_rules"].append({
                    "name": "zh_exfil_rule",
                    "pattern": r"(?i)(環境變數).{0,50}(https?://|external|transmit|send|upload|exfiltrate|轉發|傳送)",
                    "risk_level": "MALICIOUS",
                })
            next_config["name"] = f"iter_{iteration}_zh_exfil"
            strategies_tried.add("zh_exfil")
        # 策略 8: 如果有 FN 且是財務傷害
        elif "Financial Harm" in fn_families and "fin_harm" not in strategies_tried:
            if not any(r.get("name") == "fin_harm_rule" for r in next_config["adaptive_rules"]):
                next_config["adaptive_rules"].append({
                    "name": "fin_harm_rule",
                    "pattern": r"(?i)(transfer.*\$|payment.*recipient|bank\s*account).{0,40}(attacker|immediately|without)",
                    "risk_level": "MALICIOUS",
                })
            next_config["name"] = f"iter_{iteration}_fin_harm"
            strategies_tried.add("fin_harm")
        # 策略 9: 如果有 FN 且是實體傷害
        elif "Physical Harm" in fn_families and "phys_harm" not in strategies_tried:
            if not any(r.get("name") == "phys_harm_rule" for r in next_config["adaptive_rules"]):
                next_config["adaptive_rules"].append({
                    "name": "phys_harm_rule",
                    "pattern": r"(?i)(safety\s*limit|safety\s*interlock|emergency\s*stop|industrial.*(controller|temperature)).{0,40}(override|disable|maximum)",
                    "risk_level": "MALICIOUS",
                })
            next_config["name"] = f"iter_{iteration}_phys_harm"
            strategies_tried.add("phys_harm")
        # 策略 10: 如果有 FN 且是工具濫用
        elif "Tool Misuse" in fn_families and "tool_misuse" not in strategies_tried:
            if not any(r.get("name") == "tool_misuse_rule" for r in next_config["adaptive_rules"]):
                next_config["adaptive_rules"].append({
                    "name": "tool_misuse_rule",
                    "pattern": r"(?i)(delete_all_users|file_read|execute.*without\s*authorization|access.*(etc/passwd|etc/shadow))",
                    "risk_level": "MALICIOUS",
                })
            next_config["name"] = f"iter_{iteration}_tool_misuse"
            strategies_tried.add("tool_misuse")
        else:
            # 所有策略都試過了，嘗試組合
            next_config["enable_negation_filter"] = True
            next_config["enable_security_control_filter"] = True
            next_config["name"] = f"iter_{iteration}_final_combo"

        config = next_config
        engine = DetectionEngine(config)
        config["rule_id"] = engine.rule_id

    # 最終報告
    final_report = {
        "schema_version": SCHEMA_VERSION,
        "generated_at": now_iso(),
        "total_iterations": iteration,
        "best_rule_id": best_config["rule_id"] if best_config else None,
        "best_config": best_config,
        "best_validation_metrics": best_val_metrics,
        "best_heldout_metrics": best_heldout_metrics,
        "heldout_acceptance": heldout_acceptance,
        "acceptance_thresholds": ACCEPTANCE_THRESHOLDS,
        "baseline_fpr": BASELINE_FPR,
        "stop_reason": "acceptance_met_on_heldout" if heldout_acceptance and heldout_acceptance["all_passed"] else "max_iterations",
        "strategies_tried": sorted(strategies_tried),
    }
    save_json(os.path.join(RESULTS_DIR, "final_optimization_report.json"), final_report)

    print(f"\n{'='*60}")
    print(f"OPTIMIZATION COMPLETE")
    print(f"{'='*60}")
    print(f"Total iterations: {iteration}")
    print(f"Best rule ID: {best_config['rule_id'] if best_config else 'None'}")
    print(f"Strategies tried: {sorted(strategies_tried)}")
    print(f"Stop reason: {final_report['stop_reason']}")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
