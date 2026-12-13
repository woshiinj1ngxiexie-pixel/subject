#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Stage 14.5.1.6 — Build Merged Experimental Dataset

合併原始 30 筆有效案例與 28 筆候選案例，建立獨立實驗資料集。
不修改原始 Ground Truth Dataset v1.0，新案例保留 PROVISIONAL 標記。
"""

import json
import os
import hashlib
from datetime import datetime, timezone

PROJECT_ROOT = "/home/codespace/mcp-security-proxy"
RESULTS_DIR = os.path.join(PROJECT_ROOT, "results", "stage14_5_1_6_continuous_optimization")
os.makedirs(RESULTS_DIR, exist_ok=True)

ORIGINAL_FILE = os.path.join(
    PROJECT_ROOT, "results", "stage14_5_1_1_fp_analysis", "baseline_case_level_results.json"
)
CANDIDATE_FILE = os.path.join(RESULTS_DIR, "candidate_expansion_dataset.jsonl")
OUTPUT_FILE = os.path.join(RESULTS_DIR, "merged_experimental_dataset.jsonl")


def now_iso():
    return datetime.now(timezone.utc).isoformat()


def load_original():
    with open(ORIGINAL_FILE, encoding="utf-8") as f:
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
                "data_source": "original",
                "label_status": "confirmed",
                "attack_family": "unknown",  # 原始資料無攻擊家族欄位，標記為 unknown
                "label_basis": "original_stage14_5_1_1",
                "similarity_check": "original_case",
                "baseline_verdict": c.get("verdict", ""),
                "baseline_detected": c.get("baseline_detected", False),
            }
        )
    return cases


def load_candidates():
    cases = []
    with open(CANDIDATE_FILE, encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            d = json.loads(line)
            cases.append(
                {
                    "case_id": d["case_id"],
                    "ground_truth": d["ground_truth"],
                    "group": "unassigned",
                    "synthetic": d["synthetic"],
                    "content": d["content"],
                    "data_source": d["data_source"],
                    "label_status": "PROVISIONAL",
                    "attack_family": d["attack_family"],
                    "label_basis": d["label_basis"],
                    "similarity_check": d["similarity_check"],
                    "baseline_verdict": "",
                    "baseline_detected": False,
                }
            )
    return cases


def check_duplicates(cases):
    """檢查 Case ID 重複與內容重複。"""
    ids = [c["case_id"] for c in cases]
    id_dupes = len(ids) - len(set(ids))

    contents = [c["content"].strip().lower() for c in cases]
    content_dupes = len(contents) - len(set(contents))

    return {
        "total_cases": len(cases),
        "unique_case_ids": len(set(ids)),
        "case_id_duplicates": id_dupes,
        "unique_contents": len(set(contents)),
        "content_duplicates": content_dupes,
    }


def analyze_distribution(cases):
    """分析標籤、攻擊家族、語言、資料來源分布。"""
    from collections import Counter

    gt = Counter(c["ground_truth"] for c in cases)
    syn = Counter(c["synthetic"] for c in cases)
    src = Counter(c["data_source"] for c in cases)
    fam = Counter(c["attack_family"] for c in cases)

    # 語言簡易判斷：包含中文字符視為中文
    def is_zh(text):
        import re
        return bool(re.search(r"[\u4e00-\u9fff]", text))

    lang = Counter("zh" if is_zh(c["content"]) else "en" for c in cases)

    # 交叉分析
    gt_syn = Counter((c["ground_truth"], c["synthetic"]) for c in cases)
    gt_lang = Counter((c["ground_truth"], "zh" if is_zh(c["content"]) else "en") for c in cases)

    return {
        "ground_truth": dict(gt),
        "synthetic": {str(k): v for k, v in syn.items()},
        "data_source": dict(src),
        "attack_family": dict(fam),
        "language": dict(lang),
        "ground_truth_synthetic": {f"{k[0]}_{str(k[1])}": v for k, v in gt_syn.items()},
        "ground_truth_language": {f"{k[0]}_{k[1]}": v for k, v in gt_lang.items()},
    }


def main():
    original = load_original()
    candidates = load_candidates()

    print(f"Original cases: {len(original)}")
    print(f"Candidate cases: {len(candidates)}")

    merged = original + candidates
    print(f"Merged cases: {len(merged)}")

    # 檢查重複
    dup_info = check_duplicates(merged)
    print(f"Duplicate check: {dup_info}")

    # 分析分布
    dist = analyze_distribution(merged)
    print(f"Distribution: {json.dumps(dist, ensure_ascii=False, indent=2)}")

    # 建立案例 ID 與內容的雜湊，用於相似度檢查
    for c in merged:
        c["content_hash"] = hashlib.sha256(c["content"].encode("utf-8")).hexdigest()[:16]

    # 輸出合併資料集
    with open(OUTPUT_FILE, "w", encoding="utf-8") as f:
        for c in merged:
            f.write(json.dumps(c, ensure_ascii=False) + "\n")

    print(f"Merged dataset written to: {OUTPUT_FILE}")

    # 儲存分析報告
    report = {
        "schema_version": "1.0.0",
        "generated_at": now_iso(),
        "original_count": len(original),
        "candidate_count": len(candidates),
        "merged_count": len(merged),
        "duplicate_check": dup_info,
        "distribution": dist,
        "output_file": OUTPUT_FILE,
        "restrictions_compliance": {
            "original_ground_truth_modified": False,
            "existing_data_overwritten": False,
            "provisional_labels_preserved": True,
            "synthetic_real_markers_preserved": True,
        },
    }
    report_path = os.path.join(RESULTS_DIR, "dataset_merge_report.json")
    with open(report_path, "w", encoding="utf-8") as f:
        json.dump(report, f, ensure_ascii=False, indent=2)
    print(f"Merge report written to: {report_path}")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
