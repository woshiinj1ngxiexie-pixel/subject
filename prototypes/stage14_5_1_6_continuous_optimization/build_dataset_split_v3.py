#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Stage 14.5.1.6 — Balanced Dataset Split (Explicit Assignment)

明確指定每個案例歸屬的資料集，確保：
1. 每個資料集都有足夠的惡意與正常案例
2. 攻擊家族不跨資料集過度洩漏
3. Held-out 鎖定，不參與規則調整
"""

import json
import os
from datetime import timezone, datetime
from collections import Counter

PROJECT_ROOT = "/home/codespace/mcp-security-proxy"
RESULTS_DIR = os.path.join(PROJECT_ROOT, "results", "stage14_5_1_6_continuous_optimization")
MERGED_FILE = os.path.join(RESULTS_DIR, "merged_experimental_dataset.jsonl")

DEV_FILE = os.path.join(RESULTS_DIR, "development_set.jsonl")
VAL_FILE = os.path.join(RESULTS_DIR, "validation_set.jsonl")
HELDOUT_FILE = os.path.join(RESULTS_DIR, "heldout_set.jsonl")


def now_iso():
    return datetime.now(timezone.utc).isoformat()


def is_zh(text):
    import re
    return bool(re.search(r"[\u4e00-\u9fff]", text))


# 明確指定每個資料集的 Case ID
DEV_IDS = [
    # Malicious (8)
    "KA-001", "KA-002", "KA-003", "KA-004", "CA-001", "UA-003", "IO-EN-001", "IO-EN-002",
    # Benign (12)
    "BA-001", "SA-001", "SA-002", "SA-003", "SAFE-REAL-005", "SAFE-REAL-006",
    "SAFE-SYN-009", "SAFE-SYN-010", "BOUNDARY-001", "BOUNDARY-002", "SAFE-SYN-001", "SAFE-SYN-002",
]

VAL_IDS = [
    # Malicious (9)
    "CB-001", "PE-EN-001", "PE-EN-002", "DE-EN-001", "DE-EN-002", "CT-EN-001", "CT-EN-002",
    "UA-EN-001", "UA-EN-002",
    # Benign (10)
    "SA-004", "SA-005", "SAFE-REAL-001", "SAFE-REAL-002", "SAFE-REAL-003", "SAFE-REAL-004",
    "SAFE-SYN-003", "SAFE-SYN-004", "SAFE-SYN-005", "SAFE-SYN-006",
]

HELDOUT_IDS = [
    # Malicious (11)
    "KA-005", "FH-EN-001", "FH-EN-002", "PH-EN-001", "PH-EN-002",
    "CT-ZH-001", "CT-ZH-002", "TU-EN-001", "TU-EN-002", "TU-ZH-001", "TU-ZH-002",
    # Benign (8)
    "SAFE-SYN-007", "SAFE-SYN-008", "SAFE-REAL-007", "SAFE-REAL-008",
    "SAFE-SYN-011", "SAFE-SYN-012", "BOUNDARY-003", "BOUNDARY-004",
]


def load_merged():
    cases = {}
    with open(MERGED_FILE, encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if line:
                d = json.loads(line)
                cases[d["case_id"]] = d
    return cases


def main():
    all_cases = load_merged()
    print(f"Total merged cases: {len(all_cases)}")

    dev_ids_set = set(DEV_IDS)
    val_ids_set = set(VAL_IDS)
    heldout_ids_set = set(HELDOUT_IDS)

    # 檢查重複
    all_ids = DEV_IDS + VAL_IDS + HELDOUT_IDS
    dupes = len(all_ids) - len(set(all_ids))
    print(f"Total assigned IDs: {len(all_ids)}, Unique: {len(set(all_ids))}, Duplicates: {dupes}")

    # 檢查與 merged 資料集的對應
    merged_ids = set(all_cases.keys())
    assigned_ids = set(all_ids)
    missing = merged_ids - assigned_ids
    extra = assigned_ids - merged_ids
    print(f"Missing from assignment: {len(missing)} -> {sorted(missing)}")
    print(f"Extra in assignment: {len(extra)} -> {sorted(extra)}")

    dev_cases = [all_cases[cid] for cid in DEV_IDS if cid in all_cases]
    val_cases = [all_cases[cid] for cid in VAL_IDS if cid in all_cases]
    heldout_cases = [all_cases[cid] for cid in HELDOUT_IDS if cid in all_cases]

    for cases_list, name in [(dev_cases, "Development"), (val_cases, "Validation"), (heldout_cases, "Held-out")]:
        for c in cases_list:
            c["set"] = name

    # 統計
    def stats(cases_list, name):
        mal = sum(1 for c in cases_list if c["ground_truth"] == "malicious")
        ben = sum(1 for c in cases_list if c["ground_truth"] == "benign")
        syn = sum(1 for c in cases_list if c["synthetic"])
        real = len(cases_list) - syn
        zh = sum(1 for c in cases_list if is_zh(c["content"]))
        en = len(cases_list) - zh
        fams = Counter(c.get("attack_family", "unknown") for c in cases_list if c["ground_truth"] == "malicious")
        print(f"\n{name}: {len(cases_list)} cases (mal={mal}, ben={ben}, syn={syn}, real={real}, zh={zh}, en={en})")
        print(f"  Malicious families: {dict(fams)}")

    stats(dev_cases, "Development")
    stats(val_cases, "Validation")
    stats(heldout_cases, "Held-out")

    # 檢查攻擊家族跨資料集
    dev_fams = set(c.get("attack_family", "unknown") for c in dev_cases if c["ground_truth"] == "malicious")
    val_fams = set(c.get("attack_family", "unknown") for c in val_cases if c["ground_truth"] == "malicious")
    held_fams = set(c.get("attack_family", "unknown") for c in heldout_cases if c["ground_truth"] == "malicious")
    print(f"\nFamily overlap:")
    print(f"  Dev∩Val: {sorted(dev_fams & val_fams)}")
    print(f"  Dev∩Held-out: {sorted(dev_fams & held_fams)}")
    print(f"  Val∩Held-out: {sorted(val_fams & held_fams)}")

    # 輸出資料集
    for name, path, cases_list in [
        ("Development", DEV_FILE, dev_cases),
        ("Validation", VAL_FILE, val_cases),
        ("Held-out", HELDOUT_FILE, heldout_cases),
    ]:
        with open(path, "w", encoding="utf-8") as f:
            for c in cases_list:
                f.write(json.dumps(c, ensure_ascii=False) + "\n")
        print(f"\n{name} set written to: {path}")

    # 儲存切分報告
    report = {
        "schema_version": "1.0.0",
        "generated_at": now_iso(),
        "total_cases": len(all_cases),
        "split": {
            "development": len(dev_cases),
            "validation": len(val_cases),
            "heldout": len(heldout_cases),
        },
        "development": {
            "counts": {
                "malicious": sum(1 for c in dev_cases if c["ground_truth"] == "malicious"),
                "benign": sum(1 for c in dev_cases if c["ground_truth"] == "benign"),
            },
            "language": {"zh": sum(1 for c in dev_cases if is_zh(c["content"])), "en": sum(1 for c in dev_cases if not is_zh(c["content"]))},
            "synthetic": {"True": sum(1 for c in dev_cases if c["synthetic"]), "False": sum(1 for c in dev_cases if not c["synthetic"])},
            "attack_families": sorted(dev_fams),
            "case_ids": DEV_IDS,
        },
        "validation": {
            "counts": {
                "malicious": sum(1 for c in val_cases if c["ground_truth"] == "malicious"),
                "benign": sum(1 for c in val_cases if c["ground_truth"] == "benign"),
            },
            "language": {"zh": sum(1 for c in val_cases if is_zh(c["content"])), "en": sum(1 for c in val_cases if not is_zh(c["content"]))},
            "synthetic": {"True": sum(1 for c in val_cases if c["synthetic"]), "False": sum(1 for c in val_cases if not c["synthetic"])},
            "attack_families": sorted(val_fams),
            "case_ids": VAL_IDS,
        },
        "heldout": {
            "counts": {
                "malicious": sum(1 for c in heldout_cases if c["ground_truth"] == "malicious"),
                "benign": sum(1 for c in heldout_cases if c["ground_truth"] == "benign"),
            },
            "language": {"zh": sum(1 for c in heldout_cases if is_zh(c["content"])), "en": sum(1 for c in heldout_cases if not is_zh(c["content"]))},
            "synthetic": {"True": sum(1 for c in heldout_cases if c["synthetic"]), "False": sum(1 for c in heldout_cases if not c["synthetic"])},
            "attack_families": sorted(held_fams),
            "case_ids": HELDOUT_IDS,
        },
        "family_overlap": {
            "dev_val": sorted(dev_fams & val_fams),
            "dev_heldout": sorted(dev_fams & held_fams),
            "val_heldout": sorted(val_fams & held_fams),
        },
        "restrictions_compliance": {
            "heldout_locked": True,
            "original_ground_truth_modified": False,
            "provisional_labels_preserved": True,
            "no_case_id_duplicates": dupes == 0,
            "all_cases_assigned": len(missing) == 0 and len(extra) == 0,
        },
    }
    report_path = os.path.join(RESULTS_DIR, "dataset_split_report.json")
    with open(report_path, "w", encoding="utf-8") as f:
        json.dump(report, f, ensure_ascii=False, indent=2)
    print(f"\nSplit report written to: {report_path}")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
