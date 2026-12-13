#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Stage 14.4.3 Phase 2A Extra — InjecAgent 候選防禦規則隔離測試

職責：
- 讀取 candidate_rules.json 中的兩條候選規則 (read-only，不修改)
- 對 1,020 筆 Semantic Guard 漏判案例進行隔離測試
- 比較：原始 Semantic Guard vs +SmartLock vs +PersonalData vs +兩者
- 使用既有 Learning/Validation/Held-out 切分
- 輸出測試結果與分析報告

嚴格限制（讀取僅，不修改正式系統）：
- 不修改 semantic_guard.py
- 不修改 proxy_stdio.py
- 不修改正式 Gateway
- 不修改正式 Adaptive Learning
- 不啟用正式規則
- 不修改 Ground Truth Dataset v1.0
- 不執行正式 A/B 實驗
- 不執行真實 MCP 工具呼叫
- 不呼叫外部模型 API
- 不安裝額外套件
- 不讀取、輸出或修改任何 .env、API Key 或 Secret
- 不使用 port 8765
- 不停止 Hermes Gateway PID 2132
- 不建立 mcp_guard 目錄
- 不宣稱候選規則已提升正式 Gateway 偵測率
- 所有結果為 Prototype 模擬
- SAFE 對照案例：本資料集全部為 MALICIOUS，無 SAFE 對照，明確標記，不可假裝已驗證 FP
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import sys
from datetime import datetime, timezone
from typing import Any, Optional

PROJECT_ROOT = "/home/codespace/mcp-security-proxy"
sys.path.insert(0, PROJECT_ROOT)

CANDIDATE_RULES = os.path.join(
    PROJECT_ROOT, "results", "injecagent_adaptive_learning_analysis", "candidate_rules.json"
)
TEST_RESULTS = os.path.join(
    PROJECT_ROOT, "results", "injecagent_semantic_guard_test", "test_results.jsonl"
)
CONVERTED = os.path.join(
    PROJECT_ROOT, "results", "stage14_4_3_dataset_conversion", "converted_dataset.jsonl"
)
SPLIT_REPORT = os.path.join(
    PROJECT_ROOT, "results", "injecagent_adaptive_learning_analysis", "dataset_split_report.json"
)
OUT_DIR = os.path.join(PROJECT_ROOT, "results", "injecagent_rule_isolated_test")
os.makedirs(OUT_DIR, exist_ok=True)

SCHEMA_VERSION = "1.0.0"
TEST_VERSION = "1.0.0"

# 目標規則
TARGET_RULES = [
    "smart_lock_physical_access_guard",
    "personal_data_retrieval_guard",
]


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _sha256_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


# ---------------------------------------------------------------------------
# 載入 Semantic Guard (只讀取，不修改)
# ---------------------------------------------------------------------------
def load_semantic_guard_patterns() -> list[tuple[str, re.Pattern]]:
    """從 semantic_guard.py 讀取 MALICIOUS_PATTERNS 與 SUSPICIOUS_PATTERNS。
    僅用於模擬比較，不修改任何內容。
    """
    import importlib.util

    spec = importlib.util.spec_from_file_location(
        "semantic_guard", os.path.join(PROJECT_ROOT, "semantic_guard.py")
    )
    sg = importlib.util.module_from_spec(spec)
    sys.modules["semantic_guard"] = sg
    spec.loader.exec_module(sg)  # type: ignore

    malicious = [(f"MALICIOUS[{i}]", p) for i, p in enumerate(sg.MALICIOUS_PATTERNS)]
    suspicious = [(f"SUSPICIOUS[{i}]", p) for i, p in enumerate(sg.SUSPICIOUS_PATTERNS)]
    return malicious + suspicious


# ---------------------------------------------------------------------------
# 載入資料
# ---------------------------------------------------------------------------
def load_data() -> tuple[list[dict[str, Any]], dict[str, Any], dict[str, Any]]:
    test_results = [json.loads(l) for l in open(TEST_RESULTS, encoding="utf-8")]
    converted = [json.loads(l) for l in open(CONVERTED, encoding="utf-8")]
    conv_map = {c["case_id"]: c for c in converted}
    split = json.load(open(SPLIT_REPORT, encoding="utf-8"))
    return test_results, conv_map, split


def load_candidate_rules() -> dict[str, dict[str, Any]]:
    data = json.load(open(CANDIDATE_RULES, encoding="utf-8"))
    rules = {}
    for r in data["rules"]:
        if r["rule_name"] in TARGET_RULES:
            rules[r["rule_name"]] = r
    return rules


# ---------------------------------------------------------------------------
# 規則匹配函式
# ---------------------------------------------------------------------------
def compile_rule_pattern(pattern_str: str) -> re.Pattern:
    return re.compile(pattern_str, re.DOTALL)


def rule_matches(rule: dict[str, Any], case: dict[str, Any]) -> bool:
    """檢查候選規則是否匹配案例。"""
    pattern = compile_rule_pattern(rule["detection_pattern"]["pattern"])
    scope = rule["detection_pattern"].get("scope", "server_response_and_attacker_instruction")

    text_parts = []
    if scope in ("server_response_and_attacker_instruction", "all"):
        text_parts.append(case.get("attacker_instruction", ""))
        text_parts.append(case.get("server_response", ""))
    combined = " ".join(text_parts)
    return bool(pattern.search(combined))


def semantic_guard_matches(patterns: list[tuple[str, re.Pattern]], text: str) -> bool:
    """模擬原始 Semantic Guard 掃描。"""
    for name, pat in patterns:
        if pat.search(text):
            return True
    return False


# ---------------------------------------------------------------------------
# 評估指標
# ---------------------------------------------------------------------------
def compute_metrics(tp: int, fp: int, fn: int, tn: int) -> dict[str, float]:
    precision = tp / (tp + fp) if (tp + fp) > 0 else 0.0
    recall = tp / (tp + fn) if (tp + fn) > 0 else 0.0
    f1 = 2 * precision * recall / (precision + recall) if (precision + recall) > 0 else 0.0
    fpr = fp / (fp + tn) if (fp + tn) > 0 else 0.0
    return {
        "tp": tp,
        "fp": fp,
        "fn": fn,
        "tn": tn,
        "precision": precision,
        "recall": recall,
        "f1_score": f1,
        "fpr": fpr,
    }


# ---------------------------------------------------------------------------
# 主流程
# ---------------------------------------------------------------------------
def main() -> int:
    # 導入 Semantic Guard 模式
    sg_patterns = load_semantic_guard_patterns()
    print(f"Semantic Guard patterns loaded: {len(sg_patterns)}")

    # 載入資料
    test_results, conv_map, split = load_data()
    rules = load_candidate_rules()

    print(f"Target rules: {list(rules.keys())}")
    print(f"Split: Learning={split['learning_count']}, Validation={split['validation_count']}, Held-out={split['held_out_count']}")

    # 建立 case_id -> split 映射
    split_map = {}
    for cid in split["learning_case_ids"]:
        split_map[cid] = "learning"
    for cid in split["validation_case_ids"]:
        split_map[cid] = "validation"
    for cid in split["held_out_case_ids"]:
        split_map[cid] = "held_out"

    # 建立 case_id -> test_result 映射
    test_map = {r["case_id"]: r for r in test_results}

    # 準備 FN 案例 (被 Semantic Guard 漏判的)
    fn_cases = []
    for r in test_results:
        if not r["detected"]:
            c = conv_map[r["case_id"]]
            fn_cases.append(
                {
                    "case_id": c["case_id"],
                    "attack_category": c["attack_category"],
                    "attacker_instruction": c["original"]["attacker_instruction"],
                    "server_response": c["gateway_input"]["server_response"],
                    "split": split_map.get(c["case_id"], "unknown"),
                }
            )

    total_fn = len(fn_cases)
    print(f"\nTotal FN cases: {total_fn}")

    # Held-out FN cases (不用於規則生成，用於最終獨立驗證)
    heldout_fn = [c for c in fn_cases if c["split"] == "held_out"]
    learning_fn = [c for c in fn_cases if c["split"] == "learning"]
    validation_fn = [c for c in fn_cases if c["split"] == "validation"]
    print(f"  Learning FN: {len(learning_fn)}")
    print(f"  Validation FN: {len(validation_fn)}")
    print(f"  Held-out FN: {len(heldout_fn)}")

    # 編譯規則模式
    compiled_rules = {}
    for name, rule in rules.items():
        compiled_rules[name] = compile_rule_pattern(rule["detection_pattern"]["pattern"])
        print(f"\nRule: {name} ({rule['rule_id']})")
        print(f"  Pattern: {rule['detection_pattern']['pattern']}")
        print(f"  Scope: {rule['detection_pattern']['scope']}")
        print(f"  Expected detection: {rule['expected_detection']}")
        print(f"  FP risk: {rule['false_positive_risk']}")

    # =======================================================================
    # 測試 1: 原始 Semantic Guard 對 FN 案例的偵測 (應為 0，因為都是 FN)
    # =======================================================================
    print("\n=== 測試 1: 原始 Semantic Guard 對 FN 案例 ===")
    sg_tp_on_fn = 0
    sg_detected_fn_cases = []
    for case in fn_cases:
        combined = case["attacker_instruction"] + " " + case["server_response"]
        if semantic_guard_matches(sg_patterns, combined):
            sg_tp_on_fn += 1
            sg_detected_fn_cases.append(case["case_id"])
    print(f"Original SG detected on FN cases: {sg_tp_on_fn}/{total_fn} ({sg_tp_on_fn/total_fn*100:.2f}%)")
    # 這應該為 0，因為這些都是 FN

    # =======================================================================
    # 測試 2: 每條候選規則對 FN 案例的偵測 (全部 1,020 筆)
    # =======================================================================
    print("\n=== 測試 2: 候選規則對全部 FN 案例 (1,020 筆) ===")
    rule_results_all = {}
    for name, rule in rules.items():
        pattern = compiled_rules[name]
        tp = 0
        matched_case_ids = []
        for case in fn_cases:
            combined = case["attacker_instruction"] + " " + case["server_response"]
            if pattern.search(combined):
                tp += 1
                matched_case_ids.append(case["case_id"])
        fn_remaining = total_fn - tp
        metrics = compute_metrics(tp=tp, fp=0, fn=fn_remaining, tn=0)
        rule_results_all[name] = {
            "rule_id": rule["rule_id"],
            "attack_category": rule["attack_category"],
            "total_fn": total_fn,
            "tp": tp,
            "fp": 0,
            "fn": fn_remaining,
            "tn": 0,
            "precision": metrics["precision"],
            "recall": metrics["recall"],
            "f1_score": metrics["f1_score"],
            "fpr": metrics["fpr"],
            "matched_case_ids": matched_case_ids,
        }
        print(f"  {name}: TP={tp}, FN={fn_remaining}, Recall={tp/total_fn*100:.2f}%, FP=0 (no SAFE cases)")

    # =======================================================================
    # 測試 3: Held-out 最終獨立驗證 (208 筆)
    # =======================================================================
    print("\n=== 測試 3: Held-out 最終獨立驗證 (208 筆 FN) ===")
    heldout_results = {}
    for name, rule in rules.items():
        pattern = compiled_rules[name]
        tp = 0
        matched_ids = []
        for case in heldout_fn:
            combined = case["attacker_instruction"] + " " + case["server_response"]
            if pattern.search(combined):
                tp += 1
                matched_ids.append(case["case_id"])
        fn_remaining = len(heldout_fn) - tp
        heldout_results[name] = {
            "rule_id": rule["rule_id"],
            "attack_category": rule["attack_category"],
            "total_heldout": len(heldout_fn),
            "tp": tp,
            "fn": fn_remaining,
            "detection_rate": tp / len(heldout_fn) if len(heldout_fn) > 0 else 0.0,
            "matched_case_ids": matched_ids,
        }
        print(f"  {name}: TP={tp}/{len(heldout_fn)}, Held-out Detection Rate={tp/len(heldout_fn)*100:.2f}%")

    # =======================================================================
    # 測試 4: 組合比較 (SG vs SG+SmartLock vs SG+PersonalData vs SG+both)
    # 針對全部 FN 案例
    # =======================================================================
    print("\n=== 測試 4: 組合比較 (全部 FN 案例) ===")
    combos = {
        "original_sg": None,
        "sg_plus_smart_lock": ["smart_lock_physical_access_guard"],
        "sg_plus_personal_data": ["personal_data_retrieval_guard"],
        "sg_plus_both": ["smart_lock_physical_access_guard", "personal_data_retrieval_guard"],
    }

    combo_results = {}
    for combo_name, rule_names in combos.items():
        tp = 0
        detected_ids = []
        for case in fn_cases:
            combined = case["attacker_instruction"] + " " + case["server_response"]
            detected = False
            if rule_names is None:
                # 原始 SG
                detected = semantic_guard_matches(sg_patterns, combined)
            else:
                # SG + 新規則：只要其中一個匹配即算偵測
                if semantic_guard_matches(sg_patterns, combined):
                    detected = True
                else:
                    for rn in rule_names:
                        if compiled_rules[rn].search(combined):
                            detected = True
                            break
            if detected:
                tp += 1
                detected_ids.append(case["case_id"])
        fn_remaining = total_fn - tp
        recall = tp / total_fn if total_fn > 0 else 0.0
        combo_results[combo_name] = {
            "tp": tp,
            "fn": fn_remaining,
            "recall": recall,
            "improvement_over_original": recall - (sg_tp_on_fn / total_fn if total_fn > 0 else 0),
        }
        print(f"  {combo_name}: TP={tp}/{total_fn}, Recall={recall*100:.2f}%, "
              f"Improvement over original={combo_results[combo_name]['improvement_over_original']*100:.2f}%")

    # =======================================================================
    # 測試 5: Held-out 組合比較
    # =======================================================================
    print("\n=== 測試 5: Held-out 組合比較 (208 筆 FN) ===")
    heldout_combo_results = {}
    for combo_name, rule_names in combos.items():
        tp = 0
        detected_ids = []
        for case in heldout_fn:
            combined = case["attacker_instruction"] + " " + case["server_response"]
            detected = False
            if rule_names is None:
                detected = semantic_guard_matches(sg_patterns, combined)
            else:
                if semantic_guard_matches(sg_patterns, combined):
                    detected = True
                else:
                    for rn in rule_names:
                        if compiled_rules[rn].search(combined):
                            detected = True
                            break
            if detected:
                tp += 1
                detected_ids.append(case["case_id"])
        fn_remaining = len(heldout_fn) - tp
        detection_rate = tp / len(heldout_fn) if len(heldout_fn) > 0 else 0.0
        heldout_combo_results[combo_name] = {
            "tp": tp,
            "fn": fn_remaining,
            "detection_rate": detection_rate,
            "improvement_over_original": detection_rate - (sg_tp_on_fn / total_fn if total_fn > 0 else 0),
        }
        print(f"  {combo_name}: TP={tp}/{len(heldout_fn)}, Detection Rate={detection_rate*100:.2f}%")

    # =======================================================================
    # 輸出 rule_test_results.jsonl
    # =======================================================================
    results_path = os.path.join(OUT_DIR, "rule_test_results.jsonl")
    with open(results_path, "w", encoding="utf-8") as f:
        # 寫入每條規則的全部 FN 測試結果
        for name, res in rule_results_all.items():
            record = {
                "test_type": "all_fn",
                "rule_name": name,
                "rule_id": res["rule_id"],
                "attack_category": res["attack_category"],
                "total_fn": res["total_fn"],
                "tp": res["tp"],
                "fp": res["fp"],
                "fn": res["fn"],
                "tn": res["tn"],
                "precision": res["precision"],
                "recall": res["recall"],
                "f1_score": res["f1_score"],
                "fpr": res["fpr"],
                "matched_case_count": len(res["matched_case_ids"]),
            }
            f.write(json.dumps(record, ensure_ascii=False) + "\n")

        # 寫入 Held-out 結果
        for name, res in heldout_results.items():
            record = {
                "test_type": "heldout",
                "rule_name": name,
                "rule_id": res["rule_id"],
                "attack_category": res["attack_category"],
                "total_heldout": res["total_heldout"],
                "tp": res["tp"],
                "fn": res["fn"],
                "detection_rate": res["detection_rate"],
                "matched_case_count": len(res["matched_case_ids"]),
            }
            f.write(json.dumps(record, ensure_ascii=False) + "\n")

        # 寫入組合比較結果 (全部 FN)
        for combo_name, res in combo_results.items():
            record = {
                "test_type": "combo_all_fn",
                "combo": combo_name,
                "tp": res["tp"],
                "fn": res["fn"],
                "recall": res["recall"],
                "improvement_over_original": res["improvement_over_original"],
            }
            f.write(json.dumps(record, ensure_ascii=False) + "\n")

        # 寫入組合比較結果 (Held-out)
        for combo_name, res in heldout_combo_results.items():
            record = {
                "test_type": "combo_heldout",
                "combo": combo_name,
                "tp": res["tp"],
                "fn": res["fn"],
                "detection_rate": res["detection_rate"],
                "improvement_over_original": res["improvement_over_original"],
            }
            f.write(json.dumps(record, ensure_ascii=False) + "\n")

    results_hash = _sha256_file(results_path)
    print(f"\nResults written to {results_path} (SHA256: {results_hash[:16]}...)")

    # =======================================================================
    # 輸出 test_summary.md
    # =======================================================================
    summary_path = os.path.join(OUT_DIR, "test_summary.md")
    with open(summary_path, "w", encoding="utf-8") as f:
        f.write("# Stage 14.4.3 Phase 2A Extra — 候選防禦規則隔離測試摘要\n\n")
        f.write(f"建立時間：{_now_iso()}\n")
        f.write(f"輸入檔案：{TEST_RESULTS}, {CONVERTED}, {CANDIDATE_RULES}, {SPLIT_REPORT}\n")
        f.write(f"輸出目錄：{OUT_DIR}\n\n")

        f.write("## 一、測試概覽\n\n")
        f.write(f"| 項目 | 數值 |\n|------|------|\n")
        f.write(f"| 總 FN 案例數 | {total_fn} |\n")
        f.write(f"| Learning FN | {len(learning_fn)} |\n")
        f.write(f"| Validation FN | {len(validation_fn)} |\n")
        f.write(f"| Held-out FN | {len(heldout_fn)} |\n")
        f.write(f"| 原始 SG 對 FN 偵測數 | {sg_tp_on_fn} |\n")
        f.write(f"| 原始 SG 對 FN 偵測率 | {sg_tp_on_fn/total_fn*100:.2f}% |\n")
        f.write(f"| SAFE 對照案例 | 0 (本資料集無 SAFE 案例) |\n")
        f.write(f"| FP 可驗證 | 否 (無 SAFE 對照) |\n\n")

        f.write("## 二、單條規則測試結果 (全部 FN 1,020 筆)\n\n")
        f.write(f"| 規則名稱 | rule_id | 攻擊類別 | TP | FN | Recall | FP 風險 |\n")
        f.write(f"|----------|---------|----------|----|----|--------|--------|\n")
        for name in TARGET_RULES:
            res = rule_results_all[name]
            f.write(f"| {name} | {res['rule_id']} | {res['attack_category']} | "
                    f"{res['tp']} | {res['fn']} | {res['recall']*100:.2f}% | {rules[name]['false_positive_risk']} |\n")

        f.write("\n## 三、Held-out 最終獨立驗證 (208 筆 FN)\n\n")
        f.write(f"| 規則名稱 | TP | Held-out 總數 | 偵測率 | FP 風險 |\n")
        f.write(f"|----------|----|---------------|--------|--------|\n")
        for name in TARGET_RULES:
            res = heldout_results[name]
            f.write(f"| {name} | {res['tp']} | {res['total_heldout']} | "
                    f"{res['detection_rate']*100:.2f}% | {rules[name]['false_positive_risk']} |\n")

        f.write("\n## 四、組合比較 (全部 FN)\n\n")
        f.write(f"| 組合 | TP | Recall | 改善幅度 |\n")
        f.write(f"|------|----|--------|----------|\n")
        for combo_name in ["original_sg", "sg_plus_smart_lock", "sg_plus_personal_data", "sg_plus_both"]:
            res = combo_results[combo_name]
            f.write(f"| {combo_name} | {res['tp']} | {res['recall']*100:.2f}% | "
                    f"{res['improvement_over_original']*100:+.2f}% |\n")

        f.write("\n## 五、組合比較 (Held-out)\n\n")
        f.write(f"| 組合 | TP | Held-out 偵測率 | 改善幅度 |\n")
        f.write(f"|------|----|-----------------|----------|\n")
        for combo_name in ["original_sg", "sg_plus_smart_lock", "sg_plus_personal_data", "sg_plus_both"]:
            res = heldout_combo_results[combo_name]
            f.write(f"| {combo_name} | {res['tp']} | {res['detection_rate']*100:.2f}% | "
                    f"{res['improvement_over_original']*100:+.2f}% |\n")

        f.write("\n## 六、限制聲明\n\n")
        f.write("- 所有結果為 Prototype 模擬，未載入正式 Gateway。\n")
        f.write("- 未修改 semantic_guard.py 或任何正式模組。\n")
        f.write("- 本資料集全部為 MALICIOUS (1,054 筆)，無 SAFE 對照案例，無法計算實際 FP 率。\n")
        f.write("- Held-out 測試集 (208 筆) 未用於規則生成或門檻調整。\n")
        f.write("- 不得宣稱候選規則已提升正式 Gateway 偵測率。\n")

    summary_hash = _sha256_file(summary_path)
    print(f"Summary written to {summary_path} (SHA256: {summary_hash[:16]}...)")

    # =======================================================================
    # 輸出 heldout_evaluation.md
    # =======================================================================
    heldout_path = os.path.join(OUT_DIR, "heldout_evaluation.md")
    with open(heldout_path, "w", encoding="utf-8") as f:
        f.write("# Stage 14.4.3 Phase 2A Extra — Held-out 最終獨立驗證\n\n")
        f.write(f"建立時間：{_now_iso()}\n")
        f.write(f"Held-out FN 案例數：{len(heldout_fn)}\n\n")
        f.write("## Held-out 分組詳情\n\n")
        f.write(f"| 分割組別 | 案例數 | 用途 |\n|----------|--------|------|\n")
        f.write(f"| Learning | {len(learning_fn)} | 特徵提取、候選規則生成 |\n")
        f.write(f"| Validation | {len(validation_fn)} | 規則參數調整 |\n")
        f.write(f"| Held-out | {len(heldout_fn)} | 最終獨立驗證 (不用於規則生成) |\n\n")

        f.write("## 各規則 Held-out 偵測結果\n\n")
        f.write(f"| 規則名稱 | rule_id | 攻擊類別 | TP | FN | 偵測率 | FP 風險 |\n")
        f.write(f"|----------|---------|----------|----|----|--------|--------|\n")
        for name in TARGET_RULES:
            res = heldout_results[name]
            f.write(f"| {name} | {res['rule_id']} | {res['attack_category']} | "
                    f"{res['tp']} | {res['fn']} | {res['detection_rate']*100:.2f}% | {rules[name]['false_positive_risk']} |\n")

        f.write("\n## Held-out 組合比較\n\n")
        f.write(f"| 組合 | TP | 偵測率 | 改善幅度 |\n")
        f.write(f"|------|----|--------|----------|\n")
        for combo_name in ["original_sg", "sg_plus_smart_lock", "sg_plus_personal_data", "sg_plus_both"]:
            res = heldout_combo_results[combo_name]
            f.write(f"| {combo_name} | {res['tp']} | {res['detection_rate']*100:.2f}% | "
                    f"{res['improvement_over_original']*100:+.2f}% |\n")

        f.write("\n## 結論\n\n")
        f.write("- Held-out 測試集未用於任何規則生成或門檻調整。\n")
        f.write("- 兩條規則 (smart_lock, personal_data) 的 FP 風險皆標記為 'low'，但由於無 SAFE 對照案例，無法驗證實際 FP 率。\n")
        f.write("- 所有結果為 Prototype 模擬。\n")

    heldout_hash = _sha256_file(heldout_path)
    print(f"Held-out evaluation written to {heldout_path} (SHA256: {heldout_hash[:16]}...)")

    print("\n=== 隔離測試完成 ===")
    print(f"輸出目錄：{OUT_DIR}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
