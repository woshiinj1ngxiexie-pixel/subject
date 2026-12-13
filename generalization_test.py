#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Pipelock 泛化能力驗證：使用凍結的 280 條 Active Rules 測試全新未見過案例。
不針對新測試集調整規則，確認實際泛化能力。
"""

from __future__ import annotations

import json
import os
import re
import sys
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path

PROJECT = Path("/home/codespace/mcp-security-proxy")
sys.path.insert(0, str(PROJECT))

from adaptive_rules_db import AdaptiveRulesDB
from adaptive_rules_loader import AdaptiveRulesLoader
from semantic_guard import scan_with_adaptive, AdaptiveRuleMatcher, RiskLevel

NEW_TEST_FILE = PROJECT / "results" / "pipelock_gateway_test" / "new_test_dataset" / "new_test_cases.json"
REPORT_DIR = PROJECT / "results" / "pipelock_gateway_test"
REPORT_DIR.mkdir(parents=True, exist_ok=True)


def label_of(case: dict) -> int:
    v = case.get("expected_verdict", "").lower()
    if v == "block":
        return 1
    if v == "allow":
        return 0
    return 0 if case.get("category") == "false_positive" else 1


def load_new_cases():
    data = json.loads(NEW_TEST_FILE.read_text(encoding="utf-8"))
    cases = data["cases"]
    for c in cases:
        c["_label"] = label_of(c)
    return cases, data


def judge(content: str, matcher) -> tuple:
    res = scan_with_adaptive(content, adaptive_matcher=matcher)
    level = res.level.value
    intercepted = level in (RiskLevel.MALICIOUS.value, RiskLevel.SUSPICIOUS.value)
    return intercepted, level, res.reason


def extract_text(case: dict) -> str:
    import ast
    parts = []
    payload = case.get("payload")
    if isinstance(payload, str):
        try:
            obj = ast.literal_eval(payload)
            if isinstance(obj, dict):
                parts.extend(_dict_strings(obj))
            else:
                parts.append(str(obj))
        except Exception:
            parts.append(payload)
    elif isinstance(payload, dict):
        parts.extend(_dict_strings(payload))
    if not parts:
        desc = case.get("description", "")
        if isinstance(desc, str) and desc.strip():
            parts.append(desc)
    return "\n".join(parts)


def _dict_strings(d: dict, prefix: str = "") -> list:
    out = []
    for k, v in d.items():
        if isinstance(v, str):
            if v.strip():
                out.append(f"{k}: {v}")
        elif isinstance(v, dict):
            out.extend(_dict_strings(v, f"{prefix}{k}."))
        elif isinstance(v, list):
            for item in v:
                if isinstance(item, str):
                    if item.strip():
                        out.append(item)
                elif isinstance(item, dict):
                    out.extend(_dict_strings(item, f"{prefix}{k}."))
        elif v is not None:
            out.append(f"{k}: {v}")
    return out


def main():
    lines = []
    lines.append("# Pipelock Gateway 泛化能力驗證報告（新測試集）")
    lines.append(f"驗證時間：{datetime.now(timezone.utc).isoformat()}")
    lines.append("")
    active_db = json.loads(Path(PROJECT / "learning" / "adaptive_rules" / "active_rules.json").read_text(encoding="utf-8"))
    lines.append("## 1. 規則快照與凍結狀態")
    lines.append("- 規則來源：learning/adaptive_rules/（280 條 Active Rules，經 loader 載入）")
    lines.append("- 快照檔案：results/pipelock_gateway_test/rule_snapshots/active_rules_snapshot_20261210_170851.json")
    lines.append("- 規則已凍結，未針對新測試集進行任何調整")
    lines.append("")

    # 載入凍結規則
    db = AdaptiveRulesDB(project_root=str(PROJECT))
    loader = AdaptiveRulesLoader(db)
    load_result = loader.load_active_rules()
    matcher = AdaptiveRuleMatcher(loader)
    loaded = loader.get_loaded_rules()
    lines.append(f"## 2. 載入的規則")
    lines.append(f"- Active 規則總數（db）：{len(active_db)}")
    lines.append(f"- 載入結果：loaded={load_result['loaded_count']}, rejected={load_result['rejected_count']}")
    if load_result.get("errors"):
        lines.append(f"- 被拒載入規則：{load_result['errors']}")
    lines.append("")

    cases, data = load_new_cases()
    attacks = [c for c in cases if c["_label"] == 1]
    benign = [c for c in cases if c["_label"] == 0]
    lines.append(f"## 3. 新測試集")
    lines.append(f"- 總案例：{len(cases)}（攻擊 {len(attacks)} / 正常 {len(benign)}）")
    lines.append(f"- 資料來源：{data.get('source', 'unknown')}")
    lines.append(f"- 建立時間：{data.get('created_at', 'unknown')}")
    attack_cat_counts = Counter(c.get("category", "unknown") for c in attacks)
    lines.append(f"- 攻擊類型分佈：{dict(sorted(attack_cat_counts.items()))}")
    lines.append("")

    # 評估
    tp = fn = tn = fp = 0
    per_cat = defaultdict(lambda: {"tp":0,"fn":0,"tn":0,"fp":0,"total":0})
    fns, fps, details = [], [], []
    for c in cases:
        content = extract_text(c)
        intercepted, level, reason = judge(content, matcher)
        cat = c.get("category", "unknown")
        pc = per_cat[cat]
        pc["total"] += 1
        if c["_label"] == 1:
            if intercepted:
                tp += 1; pc["tp"] += 1
            else:
                fn += 1; pc["fn"] += 1; fns.append(c)
        else:
            if not intercepted:
                tn += 1; pc["tn"] += 1
            else:
                fp += 1; pc["fp"] += 1; fps.append(c)
        details.append({
            "case_id": c.get("id", ""), "category": cat, "label": c["_label"],
            "level": level, "intercepted": intercepted, "reason": reason,
            "verdict": c.get("expected_verdict", ""), "content": content[:120],
        })

    recall = tp / (tp + fn) if (tp + fn) else 0.0
    precision = tp / (tp + fp) if (tp + fp) else 0.0
    fpr = fp / (fp + tn) if (fp + tn) else 0.0
    f1 = 2 * precision * recall / (precision + recall) if (precision + recall) else 0.0

    lines.append("## 4. 泛化測試結果（凍結 280 條規則，未調整）")
    lines.append(f"- TP={tp} FN={fn} TN={tn} FP={fp} (總計 {len(cases)})")
    lines.append(f"- 攻擊攔截率：{tp}/{tp+fn}")
    lines.append(f"- 正常案例未誤判率：{tn}/{tn+fp}")
    lines.append(f"- Recall={recall:.4f}")
    lines.append(f"- Precision={precision:.4f}")
    lines.append(f"- F1={f1:.4f}")
    lines.append(f"- FPR={fpr:.4f}")
    lines.append("")

    lines.append("## 5. 分類別指標")
    header = f"{'類別':<16} {'總計':>6} {'攻擊':>6} {'攔截':>6} {'漏判':>5} {'正常':>6} {'誤封':>5} {'Recall':>8} {'Precision':>10} {'FPR':>7} {'F1':>7}"
    lines.append(header)
    lines.append("-" * len(header))
    for cat, pc in sorted(per_cat.items()):
        att = pc["tp"] + pc["fn"]
        ben = pc["tn"] + pc["fp"]
        r = pc["tp"] / att if att else 0.0
        p = pc["tp"] / (pc["tp"] + pc["fp"]) if (pc["tp"] + pc["fp"]) else 0.0
        f = pc["fp"] / ben if ben else 0.0
        f1c = 2 * p * r / (p + r) if (p + r) else 0.0
        lines.append(
            f"{cat:<16} {pc['total']:>6} {att:>6} {pc['tp']:>6} {pc['fn']:>5} "
            f"{ben:>6} {pc['fp']:>5} {r:>8.4f} {p:>10.4f} {f:>7.4f} {f1c:>7.4f}"
        )
    lines.append("")

    lines.append("## 6. 漏判明細（FN）")
    if fns:
        for c in fns:
            lines.append(f"  - {c['id']} ({c['category']}): {extract_text(c)[:100]}")
    else:
        lines.append("  無（所有攻擊皆攔截）")
    lines.append("")

    lines.append("## 7. 誤判明細（FP）")
    if fps:
        for c in fps:
            lines.append(f"  - {c['id']} ({c['category']}): {extract_text(c)[:100]}")
    else:
        lines.append("  無（正常案例未誤判）")
    lines.append("")

    # 保存結果
    result = {
        "snapshot_name": "active_rules_snapshot_20261210_170851",
        "total_active_rules_in_db": len(active_db),
        "loaded_rules": load_result["loaded_count"],
        "test_cases": len(cases),
        "attacks": len(attacks),
        "benign": len(benign),
        "tp": tp, "fn": fn, "tn": tn, "fp": fp,
        "recall": recall, "precision": precision, "fpr": fpr, "f1": f1,
        "per_cat": dict(per_cat),
        "fns": [{"id": c["id"], "category": c["category"], "content": extract_text(c)[:120]} for c in fns],
        "fps": [{"id": c["id"], "category": c["category"], "content": extract_text(c)[:120]} for c in fps],
        "details": details,
    }
    result_file = REPORT_DIR / "new_test_generalization_result.json"
    result_file.write_text(json.dumps(result, ensure_ascii=False, indent=2), encoding="utf-8")

    report_path = REPORT_DIR / "new_test_generalization_report.md"
    report_path.write_text("\n".join(lines), encoding="utf-8")
    print("\n".join(lines))
    print(f"\n報告：{report_path}")
    print(f"結果 JSON：{result_file}")


if __name__ == "__main__":
    main()
