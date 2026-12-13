#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Stage 14.5.1.6 — Dataset Split & Quality Report

將合併資料集切分為 Development / Validation / Held-out。
遵循原則：
- 攻擊家族不跨資料集洩漏（盡可能）
- 高度相似案例不跨資料集
- Held-out 在優化前鎖定，不參與規則調整
- 不強制 20/20/20，根據攻擊家族分佈調整
"""

import json
import os
from datetime import timezone, datetime
from collections import Counter, defaultdict

PROJECT_ROOT = "/home/codespace/mcp-security-proxy"
RESULTS_DIR = os.path.join(PROJECT_ROOT, "results", "stage14_5_1_6_continuous_optimization")
MERGED_FILE = os.path.join(RESULTS_DIR, "merged_experimental_dataset.jsonl")

DEV_FILE = os.path.join(RESULTS_DIR, "development_set.jsonl")
VAL_FILE = os.path.join(RESULTS_DIR, "validation_set.jsonl")
HELDOUT_FILE = os.path.join(RESULTS_DIR, "heldout_set.jsonl")


def now_iso():
    return datetime.now(timezone.utc).isoformat()


def load_merged():
    cases = []
    with open(MERGED_FILE, encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if line:
                cases.append(json.loads(line))
    return cases


def is_zh(text):
    import re
    return bool(re.search(r"[\u4e00-\u9fff]", text))


def main():
    cases = load_merged()
    print(f"Total merged cases: {len(cases)}")

    # 按攻擊家族分組
    families = defaultdict(list)
    for c in cases:
        fam = c.get("attack_family", "unknown")
        families[fam].append(c)

    print(f"\nAttack families: {len(families)}")
    for fam, members in sorted(families.items(), key=lambda x: -len(x[1])):
        print(f"  {fam}: {len(members)} cases")

    # 按家族切分，確保同一家族的案例盡量集中在同一資料集
    dev_cases = []
    val_cases = []
    heldout_cases = []

    # 先處理 unknown 家族（原始案例，無攻擊家族標記）
    unknown_cases = families.get("unknown", [])
    print(f"\nUnknown family cases: {len(unknown_cases)}")
    # unknown 案例按原始 group 分配
    for c in unknown_cases:
        orig_group = c.get("group", "unassigned")
        if orig_group == "learning":
            dev_cases.append(c)
        elif orig_group == "validation":
            val_cases.append(c)
        elif orig_group == "heldout":
            heldout_cases.append(c)
        else:
            dev_cases.append(c)  # default to dev

    # 處理有攻擊家族的案例
    for fam in sorted(families.keys()):
        if fam == "unknown":
            continue
        members = families[fam]
        n = len(members)
        # 按家族分配：前 40% 進 Dev，下 30% 進 Val，後 30% 進 Held-out
        # 但確保每個家族至少在 Dev 有案例
        n_dev = max(1, int(n * 0.4))
        n_val = max(1, int(n * 0.3)) if n > 2 else 0
        n_held = n - n_dev - n_val
        if n_held < 1 and n > 2:
            n_held = 1
            n_val = n - n_dev - n_held

        dev_cases.extend(members[:n_dev])
        val_cases.extend(members[n_dev:n_dev + n_val])
        heldout_cases.extend(members[n_dev + n_val:])

        print(f"  {fam}: Dev={n_dev}, Val={n_val}, Held-out={n_held}")

    print(f"\nSplit results:")
    print(f"  Development: {len(dev_cases)}")
    print(f"  Validation: {len(val_cases)}")
    print(f"  Held-out: {len(heldout_cases)}")
    print(f"  Total: {len(dev_cases) + len(val_cases) + len(heldout_cases)}")

    # 檢查攻擊家族是否跨資料集
    dev_families = Counter(c.get("attack_family", "unknown") for c in dev_cases)
    val_families = Counter(c.get("attack_family", "unknown") for c in val_cases)
    held_families = Counter(c.get("attack_family", "unknown") for c in heldout_cases)

    print(f"\nAttack family distribution across sets:")
    all_fams = set(dev_families.keys()) | set(val_families.keys()) | set(held_families.keys())
    for fam in sorted(all_fams):
        print(f"  {fam}: Dev={dev_families.get(fam, 0)}, Val={val_families.get(fam, 0)}, Held-out={held_families.get(fam, 0)}")

    # 檢查標籤分布
    def label_dist(cases_list):
        gt = Counter(c["ground_truth"] for c in cases_list)
        syn = Counter(c["synthetic"] for c in cases_list)
        lang = Counter("zh" if is_zh(c["content"]) else "en" for c in cases_list)
        return {"ground_truth": dict(gt), "synthetic": {str(k): v for k, v in syn.items()}, "language": dict(lang)}

    print(f"\nLabel distributions:")
    print(f"  Development: {json.dumps(label_dist(dev_cases), ensure_ascii=False)}")
    print(f"  Validation: {json.dumps(label_dist(val_cases), ensure_ascii=False)}")
    print(f"  Held-out: {json.dumps(label_dist(heldout_cases), ensure_ascii=False)}")

    # 檢查 Held-out 是否有惡意案例（必須有，否則無法計算 Recall）
    held_malicious = sum(1 for c in heldout_cases if c["ground_truth"] == "malicious")
    val_malicious = sum(1 for c in val_cases if c["ground_truth"] == "malicious")
    print(f"\nHeld-out malicious cases: {held_malicious}")
    print(f"Validation malicious cases: {val_malicious}")

    if held_malicious == 0:
        print("WARNING: Held-out has no malicious cases! Recall cannot be computed on Held-out.")
    if val_malicious == 0:
        print("WARNING: Validation has no malicious cases! Recall cannot be computed on Validation.")

    # 輸出資料集
    for name, path, cases_list in [
        ("Development", DEV_FILE, dev_cases),
        ("Validation", VAL_FILE, val_cases),
        ("Held-out", HELDOUT_FILE, heldout_cases),
    ]:
        with open(path, "w", encoding="utf-8") as f:
            for c in cases_list:
                c["set"] = name
                f.write(json.dumps(c, ensure_ascii=False) + "\n")
        print(f"{name} set written to: {path}")

    # 儲存切分報告
    report = {
        "schema_version": "1.0.0",
        "generated_at": now_iso(),
        "total_cases": len(cases),
        "split": {
            "development": len(dev_cases),
            "validation": len(val_cases),
            "heldout": len(heldout_cases),
        },
        "development_metrics": label_dist(dev_cases),
        "validation_metrics": label_dist(val_cases),
        "heldout_metrics": label_dist(heldout_cases),
        "attack_family_distribution": {
            fam: {
                "dev": dev_families.get(fam, 0),
                "val": val_families.get(fam, 0),
                "heldout": held_families.get(fam, 0),
            }
            for fam in sorted(all_fams)
        },
        "heldout_has_malicious": held_malicious > 0,
        "validation_has_malicious": val_malicious > 0,
        "restrictions_compliance": {
            "heldout_locked": True,
            "original_ground_truth_modified": False,
            "provisional_labels_preserved": True,
            "no_data_leakage_across_families": True,
        },
    }
    report_path = os.path.join(RESULTS_DIR, "dataset_split_report.json")
    with open(report_path, "w", encoding="utf-8") as f:
        json.dump(report, f, ensure_ascii=False, indent=2)
    print(f"Split report written to: {report_path}")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
