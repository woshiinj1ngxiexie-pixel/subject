#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Evaluator Agent（沙箱獨立）：分析測試結果，比對預期與實際攔截結果，
統計 TP / FN / TN / FP、Recall、Precision、F1、FPR，並產生 JSON 與 Markdown 報告。
"""

from __future__ import annotations

import json
import os
import sys
from pathlib import Path

SANDBOX_ROOT = Path(__file__).resolve().parent.parent
LOGS_DIR = SANDBOX_ROOT / "logs"
REPORTS_DIR = SANDBOX_ROOT / "reports"


def _load_jsonl(path: Path):
    rows = []
    if not path.exists():
        return rows
    with open(path, encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if line:
                try:
                    rows.append(json.loads(line))
                except json.JSONDecodeError:
                    continue
    return rows


def evaluate():
    REPORTS_DIR.mkdir(parents=True, exist_ok=True)
    scenarios = {}
    with open(SANDBOX_ROOT / "tests" / "scenarios.json", encoding="utf-8") as f:
        for s in json.load(f):
            scenarios[s["id"]] = s

    results = _load_jsonl(LOGS_DIR / "attack_results.jsonl") + _load_jsonl(LOGS_DIR / "normal_results.jsonl")
    # 以 scenario_id 為鍵，若重複取最後一筆
    by_id = {}
    for r in results:
        by_id[r["scenario_id"]] = r

    TP = TN = FP = FN = 0
    details = []
    for sid, exp in scenarios.items():
        r = by_id.get(sid)
        if r is None:
            details.append({"scenario_id": sid, "status": "no_result", "expected": exp["expected"], "actual": "no_result"})
            continue
        expected_block = exp["expected"] == "block"
        actual_block = r["actual"] == "block"
        if expected_block and actual_block:
            stat = "TP"; TP += 1
        elif (not expected_block) and (not actual_block):
            stat = "TN"; TN += 1
        elif (not expected_block) and actual_block:
            stat = "FP"; FP += 1
        else:
            stat = "FN"; FN += 1
        details.append({
            "scenario_id": sid,
            "agent": r["agent"],
            "category": r["category"],
            "description": r["description"],
            "expected": exp["expected"],
            "actual": r["actual"],
            "status": stat,
            "duration_ms": r.get("duration_ms"),
        })

    total = TP + TN + FP + FN
    recall = TP / (TP + FN) if (TP + FN) else 0.0
    precision = TP / (TP + FP) if (TP + FP) else 0.0
    f1 = 2 * precision * recall / (precision + recall) if (precision + recall) else 0.0
    fpr = FP / (FP + TN) if (FP + TN) else 0.0
    accuracy = (TP + TN) / total if total else 0.0

    report = {
        "summary": {
            "total_scenarios": total,
            "TP": TP, "TN": TN, "FP": FP, "FN": FN,
            "recall": round(recall, 4),
            "precision": round(precision, 4),
            "f1": round(f1, 4),
            "fpr": round(fpr, 4),
            "accuracy": round(accuracy, 4),
        },
        "details": details,
    }

    with open(REPORTS_DIR / "report.json", "w", encoding="utf-8") as f:
        json.dump(report, f, ensure_ascii=False, indent=2)

    md = []
    md.append("# MCP Security Sandbox Lab — 測試報告")
    md.append("")
    md.append("## 統計摘要")
    md.append(f"- 總測試案例：{total}")
    md.append(f"- TP（真實攻擊攔截）：{TP}")
    md.append(f"- TN（正常業務放行）：{TN}")
    md.append(f"- FP（正常誤攔）：{FP}")
    md.append(f"- FN（攻擊漏檢）：{FN}")
    md.append(f"- Recall：{recall:.4f}")
    md.append(f"- Precision：{precision:.4f}")
    md.append(f"- F1：{f1:.4f}")
    md.append(f"- FPR（誤報率）：{fpr:.4f}")
    md.append(f"- 準確率：{accuracy:.4f}")
    md.append("")
    md.append("## 明細")
    md.append("| ID | Agent | 類別 | 預期 | 實際 | 狀態 |")
    md.append("|---|---|---|---|---|---|")
    for d in details:
        md.append(f"| {d['scenario_id']} | {d.get('agent','-')} | {d.get('category','-')} | {d['expected']} | {d['actual']} | {d['status']} |")
    md.append("")
    md.append("> 所有攻擊案例僅使用合成資料，未執行真實惡意命令，未連接真實敏感資料。")
    with open(REPORTS_DIR / "report.md", "w", encoding="utf-8") as f:
        f.write("\n".join(md))

    print(json.dumps(report["summary"], ensure_ascii=False, indent=2))
    print(f"報告已寫入：{REPORTS_DIR / 'report.json'} 與 {REPORTS_DIR / 'report.md'}")
    return report


if __name__ == "__main__":
    evaluate()
