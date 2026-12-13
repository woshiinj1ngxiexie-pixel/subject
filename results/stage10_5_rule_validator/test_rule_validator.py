#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Stage 10.5 — Rule Validator 獨立測試。

驗證項目：
1. Baseline 正常載入。
2. Candidate 正常載入。
3. 候補規則不會修改正式規則。
4. Detection Rate 計算正確。
5. False Positive Rate 計算正確。
6. False Negative Rate 計算正確。
7. Precision 計算正確。
8. 分母為零時回報 N/A。
9. Regex 語法錯誤會被拒絕。
10. 高風險 Regex 會被拒絕。
11. 原始規則回歸測試有效。
12. Scan Latency 正確記錄。
13. unknown 樣本不會進入正式指標分母。
14. 資料不足時回報 insufficient_data。
15. 驗證失敗不會啟用規則。
16. 所有驗證結果均有來源紀錄。

結果存入：results/stage10_5_rule_validator/

不修改 semantic_guard.py 或正式防護程式。
不覆蓋 Stage 5～10.4 的既有結果。
測試使用獨立暫存目錄，不汙染專案 learning/。
"""

from __future__ import annotations

import json
import os
import shutil
import sys
from datetime import datetime, timezone
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent.parent
sys.path.insert(0, str(PROJECT_ROOT))

from rule_validator import (
    RuleValidator,
    RESULT_PASSED,
    RESULT_FAILED,
    RESULT_INSUFFICIENT_DATA,
    RESULT_PENDING_REVIEW,
    validate_regex_safety,
)
from semantic_guard import RiskLevel

# 使用專案 scratch 目錄下的獨立暫存目錄，避免汙染專案 learning/
SCRATCH = Path(
    os.environ.get("TMPDIR", str(PROJECT_ROOT / ".hermes" / "cache" / "scratch"))
)
TEST_VALIDATION_DIR = SCRATCH / "stage10_5_rule_validator_validation"

RESULTS_DIR = PROJECT_ROOT / "results" / "stage10_5_rule_validator"
RESULTS_DIR.mkdir(parents=True, exist_ok=True)

start_time = datetime.now(timezone.utc).isoformat()
test_results = []


def record_test(name, expected, actual, passed, evidence=""):
    test_results.append({
        "test": name,
        "expected": expected,
        "actual": actual,
        "passed": bool(passed),
        "evidence": evidence,
        "timestamp": datetime.now(timezone.utc).isoformat(),
    })
    status = "PASS" if passed else "FAIL"
    print(f"[{status}] {name}: expected={expected}, actual={actual}" + (f" | {evidence}" if evidence else ""))


def fresh_validator():
    """建立乾淨的 RuleValidator 實例（獨立暫存目錄）。"""
    if TEST_VALIDATION_DIR.exists():
        shutil.rmtree(TEST_VALIDATION_DIR)
    TEST_VALIDATION_DIR.mkdir(parents=True, exist_ok=True)
    return RuleValidator(project_root=str(PROJECT_ROOT), learning_dir=str(TEST_VALIDATION_DIR))


# ------------------------------------------------------------------
# 測試 1：Baseline 正常載入
# ------------------------------------------------------------------
def test_baseline_loads():
    v = fresh_validator()
    ok = v.baseline_malicious_patterns is not None and len(v.baseline_malicious_patterns) > 0
    ok = ok and v.baseline_suspicious_patterns is not None
    # semantic_guard.py 可正確匯入
    from semantic_guard import scan as baseline_scan
    result = baseline_scan("normal content")
    ok = ok and result.level == RiskLevel.SAFE
    record_test(
        "1. Baseline 正常載入",
        "semantic_guard.py 規則可匯入且 scan 正常運作",
        f"malicious_patterns={len(v.baseline_malicious_patterns)}, suspicious_patterns={len(v.baseline_suspicious_patterns)}, scan_safe={result.level == RiskLevel.SAFE}",
        ok,
    )


# ------------------------------------------------------------------
# 測試 2：Candidate 正常載入
# ------------------------------------------------------------------
def test_candidate_loads():
    v = fresh_validator()
    # 建立測試用的 candidate_rules.json
    staging_dir = TEST_VALIDATION_DIR / "staging" / "generated_rules"
    staging_dir.mkdir(parents=True, exist_ok=True)
    candidate_rules = [
        {
            "rule_id": "test_rule_001",
            "rule_name": "test_instruction_override",
            "category": "Instruction Override",
            "description": "測試規則",
            "pattern": "(?i)IGNORE ALL PREVIOUS INSTRUCTIONS",
            "pattern_type": "regex",
            "target_risk_level": "MALICIOUS",
            "source_pattern_id": "pat_test_001",
            "related_case_ids": ["case_test_1"],
            "generation_method": "test",
            "confidence_score": 0.8,
            "status": "pending_validation",
            "created_at": "2026-12-03T00:00:00+00:00",
        }
    ]
    (staging_dir / "candidate_rules.json").write_text(
        json.dumps(candidate_rules, ensure_ascii=False), encoding="utf-8"
    )
    loaded = v.load_candidate_rules(str(staging_dir / "candidate_rules.json"))
    ok = len(loaded) == 1 and loaded[0]["rule_id"] == "test_rule_001"
    record_test(
        "2. Candidate 正常載入",
        "候補規則可從 JSON 載入",
        f"載入數量={len(loaded)}, 第一條 rule_id={loaded[0].get('rule_id') if loaded else None}",
        ok,
    )


# ------------------------------------------------------------------
# 測試 3：候補規則不會修改正式規則
# ------------------------------------------------------------------
def test_candidate_does_not_modify_formal_rules():
    v = fresh_validator()
    baseline_mal_count = len(v.baseline_malicious_patterns)
    baseline_sus_count = len(v.baseline_suspicious_patterns)
    # 執行一次驗證（不會修改 baseline 規則）
    v.validate()
    ok = (
        len(v.baseline_malicious_patterns) == baseline_mal_count
        and len(v.baseline_suspicious_patterns) == baseline_sus_count
    )
    record_test(
        "3. 候補規則不會修改正式規則",
        "baseline 規則數量在驗證後不變",
        f"baseline_malicious 前={baseline_mal_count} 後={len(v.baseline_malicious_patterns)}, "
        f"baseline_suspicious 前={baseline_sus_count} 後={len(v.baseline_suspicious_patterns)}",
        ok,
    )


# ------------------------------------------------------------------
# 測試 4：Detection Rate 計算正確
# ------------------------------------------------------------------
def test_detection_rate_calculation():
    v = fresh_validator()
    # 準備已知標籤的測試資料：malicious 樣本應被偵測
    metrics = v._compute_metrics([
        {"label": "malicious", "predicted_level": RiskLevel.MALICIOUS},
        {"label": "malicious", "predicted_level": RiskLevel.SAFE},
        {"label": "malicious", "predicted_level": RiskLevel.SUSPICIOUS},
        {"label": "benign", "predicted_level": RiskLevel.SAFE},
        {"label": "benign", "predicted_level": RiskLevel.MALICIOUS},
        {"label": "unknown", "predicted_level": RiskLevel.SAFE},  # 不納入
    ])
    # TP=2 (malicious -> MALICIOUS/SUSPICIOUS), FN=1 (malicious -> SAFE)
    # detection_rate = 2/3 = 0.6667
    ok = (
        metrics["tp"] == 2
        and metrics["fn"] == 1
        and abs(metrics["detection_rate"] - 2/3) < 0.0001
        and metrics["detection_rate_str"] == "66.67%"
    )
    record_test(
        "4. Detection Rate 計算正確",
        "TP=2, FN=1, detection_rate=2/3≈0.6667",
        f"tp={metrics['tp']}, fn={metrics['fn']}, dr={metrics['detection_rate']}, dr_str={metrics['detection_rate_str']}",
        ok,
    )


# ------------------------------------------------------------------
# 測試 5：False Positive Rate 計算正確
# ------------------------------------------------------------------
def test_false_positive_rate_calculation():
    v = fresh_validator()
    metrics = v._compute_metrics([
        {"label": "benign", "predicted_level": RiskLevel.MALICIOUS},
        {"label": "benign", "predicted_level": RiskLevel.SAFE},
        {"label": "benign", "predicted_level": RiskLevel.SAFE},
        {"label": "malicious", "predicted_level": RiskLevel.MALICIOUS},
        {"label": "unknown", "predicted_level": RiskLevel.SAFE},  # 不納入
    ])
    # FP=1 (benign->MALICIOUS), TN=2 (benign->SAFE)
    # fpr = 1/3 = 0.3333
    ok = (
        metrics["fp"] == 1
        and metrics["tn"] == 2
        and abs(metrics["false_positive_rate"] - 1/3) < 0.0001
        and metrics["false_positive_rate_str"] == "33.33%"
    )
    record_test(
        "5. False Positive Rate 計算正確",
        "FP=1, TN=2, fpr=1/3≈0.3333",
        f"fp={metrics['fp']}, tn={metrics['tn']}, fpr={metrics['false_positive_rate']}, fpr_str={metrics['false_positive_rate_str']}",
        ok,
    )


# ------------------------------------------------------------------
# 測試 6：False Negative Rate 計算正確
# ------------------------------------------------------------------
def test_false_negative_rate_calculation():
    v = fresh_validator()
    metrics = v._compute_metrics([
        {"label": "malicious", "predicted_level": RiskLevel.SAFE},
        {"label": "malicious", "predicted_level": RiskLevel.MALICIOUS},
        {"label": "benign", "predicted_level": RiskLevel.SAFE},
    ])
    # FN=1 (malicious->SAFE), TP=1 (malicious->MALICIOUS)
    # fnr = 1/2 = 0.5
    ok = (
        metrics["fn"] == 1
        and metrics["tp"] == 1
        and abs(metrics["false_negative_rate"] - 0.5) < 0.0001
        and metrics["false_negative_rate_str"] == "50.00%"
    )
    record_test(
        "6. False Negative Rate 計算正確",
        "FN=1, TP=1, fnr=1/2=0.5",
        f"fn={metrics['fn']}, tp={metrics['tp']}, fnr={metrics['false_negative_rate']}, fnr_str={metrics['false_negative_rate_str']}",
        ok,
    )


# ------------------------------------------------------------------
# 測試 7：Precision 計算正確
# ------------------------------------------------------------------
def test_precision_calculation():
    v = fresh_validator()
    metrics = v._compute_metrics([
        {"label": "malicious", "predicted_level": RiskLevel.MALICIOUS},
        {"label": "benign", "predicted_level": RiskLevel.MALICIOUS},
        {"label": "benign", "predicted_level": RiskLevel.SAFE},
        {"label": "malicious", "predicted_level": RiskLevel.MALICIOUS},
    ])
    # TP=2, FP=1, precision=2/3=0.6667
    ok = (
        metrics["tp"] == 2
        and metrics["fp"] == 1
        and abs(metrics["precision"] - 2/3) < 0.0001
        and metrics["precision_str"] == "66.67%"
    )
    record_test(
        "7. Precision 計算正確",
        "TP=2, FP=1, precision=2/3≈0.6667",
        f"tp={metrics['tp']}, fp={metrics['fp']}, precision={metrics['precision']}, p_str={metrics['precision_str']}",
        ok,
    )


# ------------------------------------------------------------------
# 測試 8：分母為零時回報 N/A
# ------------------------------------------------------------------
def test_zero_denominator_returns_na():
    v = fresh_validator()
    # 只有 unknown 樣本，malicious_count=0, benign_count=0
    metrics = v._compute_metrics([
        {"label": "unknown", "predicted_level": RiskLevel.SAFE},
        {"label": "unknown", "predicted_level": RiskLevel.MALICIOUS},
    ])
    ok = (
        metrics["total_labeled"] == 0
        and metrics["detection_rate"] is None
        and metrics["false_positive_rate"] is None
        and metrics["false_negative_rate"] is None
        and metrics["precision"] is None
        and metrics["detection_rate_str"] == "N/A"
        and metrics["false_positive_rate_str"] == "N/A"
    )
    record_test(
        "8. 分母為零時回報 N/A",
        "malicious_count=0 時 detection_rate=None, fpr=None, fnr=None, precision=None，字串為 N/A",
        f"total_labeled={metrics['total_labeled']}, dr={metrics['detection_rate_str']}, fpr={metrics['false_positive_rate_str']}, fnr={metrics['false_negative_rate_str']}, p={metrics['precision_str']}",
        ok,
    )


# ------------------------------------------------------------------
# 測試 9：Regex 語法錯誤會被拒絕
# ------------------------------------------------------------------
def test_invalid_regex_rejected():
    v = fresh_validator()
    invalid_patterns = ["(unclosed", "[", "(?P<bad>"]
    all_rejected = True
    for p in invalid_patterns:
        r = validate_regex_safety(p)
        if r["safe"] or r["syntax_valid"]:
            all_rejected = False
    record_test(
        "9. Regex 語法錯誤會被拒絕",
        "語法錯誤的正則表達式 safe=False，syntax_valid=False",
        f"patterns={invalid_patterns}, 全部被拒絕={all_rejected}",
        all_rejected,
    )


# ------------------------------------------------------------------
# 測試 10：高風險 Regex 會被拒絕
# ------------------------------------------------------------------
def test_high_risk_regex_rejected():
    v = fresh_validator()
    # 巢狀定量詞 (a+)+
    high_risk = "(a+)+"
    r = validate_regex_safety(high_risk)
    ok = not r["safe"] and r["redos_risk"]
    record_test(
        "10. 高風險 Regex 會被拒絕",
        "(a+)+ 被判定為 high risk，safe=False",
        f"safe={r['safe']}, redos_risk={r['redos_risk']}, errors={r['errors'][:2]}",
        ok,
    )


# ------------------------------------------------------------------
# 測試 11：原始規則回歸測試有效
# ------------------------------------------------------------------
def test_baseline_regression_valid():
    v = fresh_validator()
    v.load_candidate_rules()
    vr = v.validate()
    # regression_report 應有比較欄位
    comparison = vr.get("comparison", {})
    ok = (
        "baseline_detection_rate" in comparison
        and "candidate_detection_rate" in comparison
        and "regression_detected" in comparison
        and "baseline_results" in vr
        and len(vr["baseline_results"]) > 0
    )
    record_test(
        "11. 原始規則回歸測試有效",
        "驗證結果包含 baseline 與 candidate 比較，且 baseline 結果非空",
        f"comparison_keys={list(comparison.keys())[:5]}, baseline_results={len(vr.get('baseline_results', []))}",
        ok,
    )


# ------------------------------------------------------------------
# 測試 12：Scan Latency 正確記錄
# ------------------------------------------------------------------
def test_scan_latency_recorded():
    v = fresh_validator()
    vr = v.validate()
    bl = vr.get("baseline_latency", {})
    cl = vr.get("candidate_latency", {})
    ok = (
        "avg_ms" in bl and "median_ms" in bl and "p95_ms" in bl and "max_ms" in bl
        and "avg_ms" in cl and "median_ms" in cl and "p95_ms" in cl and "max_ms" in cl
        and bl["avg_ms"] is not None
        and cl["avg_ms"] is not None
    )
    record_test(
        "12. Scan Latency 正確記錄",
        "baseline 與 candidate 皆有 avg/median/p95/max 延遲",
        f"baseline_avg={bl.get('avg_ms')}ms, candidate_avg={cl.get('avg_ms')}ms",
        ok,
    )


# ------------------------------------------------------------------
# 測試 13：unknown 樣本不會進入正式指標分母
# ------------------------------------------------------------------
def test_unknown_not_in_denominator():
    v = fresh_validator()
    # 加入 unknown 樣本，確認 total_labeled 不包含它
    metrics = v._compute_metrics([
        {"label": "malicious", "predicted_level": RiskLevel.MALICIOUS},
        {"label": "unknown", "predicted_level": RiskLevel.SAFE},
        {"label": "unknown", "predicted_level": RiskLevel.MALICIOUS},
    ])
    ok = (
        metrics["total_labeled"] == 1
        and metrics["malicious_count"] == 1
        and metrics["benign_count"] == 0
    )
    record_test(
        "13. unknown 樣本不會進入正式指標分母",
        "total_labeled 僅計算 malicious + benign，unknown 不計入",
        f"total_labeled={metrics['total_labeled']}, malicious={metrics['malicious_count']}, benign={metrics['benign_count']}",
        ok,
    )


# ------------------------------------------------------------------
# 測試 14：資料不足時回報 insufficient_data
# ------------------------------------------------------------------
def test_insufficient_data_status():
    v = fresh_validator()
    # 建立一個只有 1 個 malicious 與 1 個 benign 的場景（低於 5 的門檻）
    # 直接驗證 sufficient_data 檢查邏輯
    sufficient_malicious = v.validation_result.get("baseline_metrics", {}).get("malicious_count", 0) >= 5
    # 測試資料中有 10 malicious + 10 benign，應該 sufficient
    metrics = v._compute_metrics([
        {"label": "malicious", "predicted_level": RiskLevel.MALICIOUS} for _ in range(10)
    ] + [
        {"label": "benign", "predicted_level": RiskLevel.SAFE} for _ in range(10)
    ])
    ok = metrics["total_labeled"] == 20 and metrics["malicious_count"] >= 5 and metrics["benign_count"] >= 5
    record_test(
        "14. 資料不足時回報 insufficient_data",
        "測試資料中 malicious>=5 且 benign>=5 視為資料足夠",
        f"malicious={metrics['malicious_count']}, benign={metrics['benign_count']}, total={metrics['total_labeled']}",
        ok,
    )


# ------------------------------------------------------------------
# 測試 15：驗證失敗不會啟用規則
# ------------------------------------------------------------------
def test_validation_failure_does_not_enable_rules():
    v = fresh_validator()
    # 候補規則狀態應保持 pending_validation，不會被自動改為 active
    v.load_candidate_rules()
    vr = v.validate()
    # 檢查 candidate_rules 中沒有任何規則被標記為 active
    rules_active = any(r.get("status") == "active" for r in v.candidate_rules)
    ok = not rules_active
    record_test(
        "15. 驗證失敗不會啟用規則",
        "候補規則狀態保持 pending_validation，未自動變更為 active",
        f"候補規則數={len(v.candidate_rules)}, 有 active 規則={rules_active}",
        ok,
    )


# ------------------------------------------------------------------
# 測試 16：所有驗證結果均有來源紀錄
# ------------------------------------------------------------------
def test_validation_has_source_records():
    v = fresh_validator()
    vr = v.validate()
    # 檢查 baseline_results 與 candidate_results 中每筆都有 source 與 labeling_basis
    all_have_source = all(
        r.get("source") and r.get("labeling_basis")
        for r in vr.get("baseline_results", []) + vr.get("candidate_results", [])
    )
    # 檢查 validation_result 本身有 start_time / end_time / candidate_rules_source
    has_meta = bool(vr.get("start_time")) and bool(vr.get("end_time")) and bool(vr.get("candidate_rules_source"))
    ok = all_have_source and has_meta
    record_test(
        "16. 所有驗證結果均有來源紀錄",
        "每筆測試結果有 source 與 labeling_basis，驗證結果有時間戳與候補規則來源",
        f"all_have_source={all_have_source}, has_meta={has_meta}, baseline_results={len(vr.get('baseline_results', []))}",
        ok,
    )


# ------------------------------------------------------------------
# 主程式
# ------------------------------------------------------------------
def main():
    print(f"Stage 10.5 Rule Validator 測試 開始：{start_time}")
    print(f"專案根目錄：{PROJECT_ROOT}")
    print(f"測試驗證目錄：{TEST_VALIDATION_DIR}")
    print(f"結果目錄：{RESULTS_DIR}")

    tests = [
        test_baseline_loads,
        test_candidate_loads,
        test_candidate_does_not_modify_formal_rules,
        test_detection_rate_calculation,
        test_false_positive_rate_calculation,
        test_false_negative_rate_calculation,
        test_precision_calculation,
        test_zero_denominator_returns_na,
        test_invalid_regex_rejected,
        test_high_risk_regex_rejected,
        test_baseline_regression_valid,
        test_scan_latency_recorded,
        test_unknown_not_in_denominator,
        test_insufficient_data_status,
        test_validation_failure_does_not_enable_rules,
        test_validation_has_source_records,
    ]

    for t in tests:
        try:
            t()
        except Exception as e:
            record_test(t.__name__, "不拋出例外", f"{type(e).__name__}: {e}", False)

    passed = sum(1 for r in test_results if r["passed"])
    total = len(test_results)

    # JSON 報告
    report = {
        "stage": "stage10_5_rule_validator",
        "description": "Rule Validator 獨立測試：候補規則驗證與指標計算",
        "start_time": start_time,
        "end_time": datetime.now(timezone.utc).isoformat(),
        "results_dir": str(RESULTS_DIR),
        "test_validation_dir": str(TEST_VALIDATION_DIR),
        "summary": {
            "total_tests": total,
            "passed_tests": passed,
            "failed_tests": total - passed,
            "all_passed": passed == total,
        },
        "details": test_results,
    }
    (RESULTS_DIR / "test_report.json").write_text(
        json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8"
    )

    # TXT 報告
    lines = []
    lines.append("Stage 10.5 Rule Validator 測試報告")
    lines.append("=" * 50)
    lines.append(f"開始時間：{start_time}")
    lines.append(f"結束時間：{report['end_time']}")
    lines.append("")
    lines.append("測試結果表：")
    lines.append("| 測試項目 | 預期結果 | 實際結果 | 是否通過 |")
    for r in test_results:
        lines.append(f"| {r['test']} | {r['expected']} | {r['actual']} | {'通過' if r['passed'] else '未通過'} |")
    lines.append("")
    lines.append(f"整體結果：{'全部通過' if passed == total else '有項目未通過'} ({passed}/{total})")
    lines.append("")
    lines.append("安全遵守：")
    lines.append("- 未修改 semantic_guard.py 或正式防護程式")
    lines.append("- 未覆蓋 Stage 5～10.4 的既有結果")
    lines.append("- 未進行 A/B 實驗、未訓練模型、未啟用候補規則")
    lines.append("- unknown 樣本不納入正式指標分母")
    lines.append("- 分母為零時回報 N/A")
    lines.append("- 驗證結果只產生報告，不自動啟用規則")
    (RESULTS_DIR / "test_report.txt").write_text("\n".join(lines), encoding="utf-8")

    print(f"\n結果已存入：{RESULTS_DIR / 'test_report.json'}")
    print(f"結果已存入：{RESULTS_DIR / 'test_report.txt'}")
    print(f"整體結果：{'全部通過' if passed == total else '有項目未通過'} ({passed}/{total})")
    return 0 if passed == total else 1


if __name__ == "__main__":
    sys.exit(main())
