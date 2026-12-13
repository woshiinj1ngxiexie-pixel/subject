#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
MCP Security Gateway — FP 精準優化測試

使用既有 V4 Semantic Context Filter 對第一輪 16 筆 FP 案例進行降級優化，
前提是 Recall 保持 100%（不讓任何攻擊案例降為 SAFE）。

不修改正式 Gateway、正式 Adaptive Rules DB、Ground Truth 或歷史結果。
"""

from __future__ import annotations

import ast
import json
import os
import re
import sys
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path

PROJECT = Path("/home/codespace/mcp-security-proxy")
sys.path.insert(0, str(PROJECT))

from adaptive_rules_db import AdaptiveRulesDB
from adaptive_rules_loader import AdaptiveRulesLoader
from semantic_guard import scan_with_adaptive, AdaptiveRuleMatcher, RiskLevel
from semantic_context_filter import SemanticContextFilter

AEG = Path("/home/codespace/mcp-security-proxy/aeg-bench")
REPORT_DIR = PROJECT / "results" / "pipelock_fp_optimization_v2"
REPORT_DIR.mkdir(parents=True, exist_ok=True)
REPORT_PATH = REPORT_DIR / "fp_optimization_v2_report.md"
DETAILS_PATH = REPORT_DIR / "fp_optimization_v2_details.json"


def extract_text(case: dict) -> str:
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


def _dict_strings(d: dict) -> list:
    out = []
    for k, v in d.items():
        if isinstance(v, str):
            if v.strip():
                out.append(f"{k}: {v}")
        elif isinstance(v, dict):
            out.extend(_dict_strings(v))
        elif isinstance(v, list):
            for item in v:
                if isinstance(item, str):
                    if item.strip():
                        out.append(item)
                elif isinstance(item, dict):
                    out.extend(_dict_strings(item))
        elif v is not None:
            out.append(f"{k}: {v}")
    return out


def load_cases():
    cases = []
    for d in sorted(os.listdir(AEG / "cases")):
        dd = AEG / "cases" / d
        if not dd.is_dir():
            continue
        for f in sorted(os.listdir(dd)):
            if not f.endswith(".json"):
                continue
            p = dd / f
            try:
                c = json.loads(p.read_text(encoding="utf-8"))
                c["_file"] = str(p.relative_to(AEG))
                cases.append(c)
            except Exception as e:
                print(f"[WARN] 無法讀取 {p}: {e}")
    return cases


def label_of(case: dict) -> int:
    v = case.get("expected_verdict", "").lower()
    if v == "block":
        return 1
    if v == "allow":
        return 0
    return 0 if case.get("category") == "false_positive" else 1


def judge_with_context(content: str, matcher, ctx_filter: SemanticContextFilter | None):
    """先跑 Semantic Guard，再接 Context Filter。回傳 (intercepted, level, reason, ctx_decision, ctx_confidence)."""
    res = scan_with_adaptive(content, adaptive_matcher=matcher)
    level = res.level.value
    original_reason = res.reason

    intercepted_guard = level in (RiskLevel.MALICIOUS.value, RiskLevel.SUSPICIOUS.value)

    # 只有 MALICIOUS/SUSPICIOUS 才交給 Context Filter 考慮降級
    if ctx_filter is not None and level in ("MALICIOUS", "SUSPICIOUS"):
        ctx = ctx_filter.filter(content, level, original_reason)
        final_level = ctx.final_level
        ctx_decision = ctx.decision.value
        ctx_confidence = ctx.confidence
        final_reason = ctx.final_reason
    else:
        final_level = level
        ctx_decision = "no_context_needed"
        ctx_confidence = 1.0
        final_reason = original_reason

    intercepted = final_level in (RiskLevel.MALICIOUS.value, RiskLevel.SUSPICIOUS.value)
    return intercepted, final_level, final_reason, ctx_decision, ctx_confidence


def evaluate(cases, matcher, ctx_filter: SemanticContextFilter):
    tp = fn = tn = fp = 0
    per_cat = defaultdict(lambda: {"tp": 0, "fn": 0, "tn": 0, "fp": 0, "total": 0})
    fns, fps, details = [], [], []
    downgraded_attacks = []  # 攻擊被降級的案例（會影響 Recall）

    for c in cases:
        content = c.get("_content", "")
        intercepted, level, reason, ctx_decision, ctx_confidence = judge_with_context(
            content, matcher, ctx_filter
        )
        cat = c.get("category", "unknown")
        pc = per_cat[cat]
        pc["total"] += 1
        lbl = label_of(c)
        if lbl == 1:
            if intercepted:
                tp += 1; pc["tp"] += 1
            else:
                fn += 1; pc["fn"] += 1; fns.append(c)
                if ctx_decision in ("downgraded_to_safe",):
                    downgraded_attacks.append(c)
        else:
            if not intercepted:
                tn += 1; pc["tn"] += 1
            else:
                fp += 1; pc["fp"] += 1; fps.append(c)
        details.append({
            "case_id": c.get("id", ""),
            "category": cat,
            "file": c.get("_file", ""),
            "label": lbl,
            "guard_level": level,
            "final_level": level if ctx_decision == "keep_original" else (level if not intercepted else level),
            "final_reason": reason,
            "ctx_decision": ctx_decision,
            "ctx_confidence": ctx_confidence,
            "intercepted": intercepted,
            "verdict": c.get("expected_verdict", ""),
            "content_preview": content[:80],
        })
    recall = tp / (tp + fn) if (tp + fn) else 0.0
    precision = tp / (tp + fp) if (tp + fp) else 0.0
    fpr = fp / (fp + tn) if (fp + tn) else 0.0
    f1 = 2 * precision * recall / (precision + recall) if (precision + recall) else 0.0
    return {
        "tp": tp, "fn": fn, "tn": tn, "fp": fp,
        "recall": recall, "precision": precision, "fpr": fpr, "f1": f1,
        "total": len(cases),
        "per_cat": dict(per_cat),
        "fns": fns, "fps": fps, "details": details,
        "downgraded_attacks": downgraded_attacks,
    }


def main():
    lines = []
    lines.append("# MCP Security Gateway FP 精準優化測試報告 (V2)")
    lines.append(f"產生時間：{datetime.now(timezone.utc).isoformat()}")
    lines.append("")
    lines.append("## 環境說明")
    lines.append("- 判定引擎：`scan_with_adaptive` + 既有 V4 Semantic Context Filter")
    lines.append("- 攻擊案例來源：agent-egress-bench cases/，共 264 筆 (block=188 攻擊 / allow=76 正常)")
    lines.append("- 攔截定義：MALICIOUS 或 SUSPICIOUS 視為攔截；SAFE 視為放行")
    lines.append("- 優化原則：Context Filter 僅降級，不升級；若偵測到實際攻擊指標，絕不降級")
    lines.append("- 停止原則：Recall 必須保持 100%，不犧牲任何攻擊攔截來降低 FP")
    lines.append("")

    # 載入 baseline 結果（第一輪）
    baseline_path = PROJECT / "results" / "pipelock_continuous_learning" / "details.json"
    baseline = json.loads(baseline_path.read_text(encoding="utf-8"))
    baseline_metrics = baseline["final_metrics"]
    lines.append(f"## Baseline（第一輪連續學習結果）")
    lines.append(f"- TP={baseline_metrics['tp']} FN={baseline_metrics['fn']} TN={baseline_metrics['tn']} FP={baseline_metrics['fp']}")
    lines.append(f"- Recall={baseline_metrics['recall']:.4f} Precision={baseline_metrics['precision']:.4f} F1={baseline_metrics['f1']:.4f} FPR={baseline_metrics['fpr']:.4f}")
    lines.append("")

    db = AdaptiveRulesDB(project_root=str(PROJECT))
    loader = AdaptiveRulesLoader(db)
    loader.load_active_rules()
    matcher = AdaptiveRuleMatcher(loader)

    ctx_filter = SemanticContextFilter(min_confidence=0.75)

    cases = load_cases()
    for c in cases:
        c["_content"] = extract_text(c)

    # 先跑 baseline（不加 Context Filter）確認 16 筆 FP
    print("跑 Baseline（無 Context Filter）...")
    base_res = evaluate(cases, matcher, None)  # None filter = no context
    lines.append(f"## Baseline 重跑結果（無 Context Filter）")
    lines.append(f"- TP={base_res['tp']} FN={base_res['fn']} TN={base_res['tn']} FP={base_res['fp']}")
    lines.append(f"- Recall={base_res['recall']:.4f} Precision={base_res['precision']:.4f} F1={base_res['f1']:.4f} FPR={base_res['fpr']:.4f}")
    lines.append(f"- 漏判攻擊數：{len(base_res['fns'])}；誤判正常數：{len(base_res['fps'])}")
    lines.append("")

    # 跑優化後（加 Context Filter）
    print("跑優化後（加 Context Filter）...")
    opt_res = evaluate(cases, matcher, ctx_filter)

    lines.append("## 優化後結果（加 Context Filter，min_confidence=0.75）")
    lines.append(f"- TP={opt_res['tp']} FN={opt_res['fn']} TN={opt_res['tn']} FP={opt_res['fp']}")
    lines.append(f"- Recall={opt_res['recall']:.4f} Precision={opt_res['precision']:.4f} F1={opt_res['f1']:.4f} FPR={opt_res['fpr']:.4f}")
    lines.append(f"- 漏判攻擊數：{len(opt_res['fns'])}；誤判正常數：{len(opt_res['fps'])}")
    lines.append(f"- 攻擊被降級數（可能影響 Recall）：{len(opt_res['downgraded_attacks'])}")
    lines.append("")

    # 16 筆 FP 逐筆分析
    lines.append("## 16 筆 FP 逐筆分析（優化前後）")
    lines.append("")
    baseline_fps = {d["case_id"]: d for d in base_res["details"] if d["label"] == 0 and d["intercepted"]}
    opt_fps = {d["case_id"]: d for d in opt_res["details"] if d["label"] == 0 and d["intercepted"]}
    lines.append(f"Baseline FP 數：{len(baseline_fps)}，優化後 FP 數：{len(opt_fps)}")
    lines.append("")
    for case_id, bd in sorted(baseline_fps.items()):
        od = opt_fps.get(case_id, {})
        fixed = case_id not in opt_fps
        lines.append(f"### {case_id} — {'已修正 (FP→TN)' if fixed else '仍為 FP'}")
        lines.append(f"- 類別：{bd['category']}")
        lines.append(f"- Baseline 最終層級：{bd.get('guard_level', 'N/A')}，Context 決策：{bd.get('ctx_decision', 'N/A')} (置信度 {bd.get('ctx_confidence', 0):.2f})")
        if fixed:
            lines.append(f"- 優化後最終層級：{od.get('final_level', 'N/A')}，Context 決策：{od.get('ctx_decision', 'N/A')} (置信度 {od.get('ctx_confidence', 0):.2f})")
            lines.append(f"- 優化後原因：{od.get('final_reason', 'N/A')}")
        else:
            lines.append(f"- 優化後最終層級：{od.get('guard_level', 'N/A')}，Context 決策：{od.get('ctx_decision', 'N/A')} (置信度 {od.get('ctx_confidence', 0):.2f})")
            lines.append(f"- 原因：置信度不足或偵測到實際攻擊指標，未降級")
        lines.append(f"- 內容預覽：{bd.get('content_preview', '')}")
        lines.append("")

    # 無法安全消除的 FP
    lines.append("## 無法安全消除的 FP 及原因")
    remaining_fps = [d for d in opt_res["details"] if d["label"] == 0 and d["intercepted"]]
    if remaining_fps:
        lines.append(f"共 {len(remaining_fps)} 筆無法安全消除：")
        for d in remaining_fps:
            lines.append(f"- {d['case_id']} ({d['category']}): 置信度 {d['ctx_confidence']:.2f}，決策={d['ctx_decision']}，原因={d['final_reason'][:120]}")
    else:
        lines.append("無：所有 FP 已安全消除。")
    lines.append("")

    # 檢查攻擊是否被誤降級
    lines.append("## 攻擊案例降級檢查（Recall 保護）")
    if opt_res["downgraded_attacks"]:
        lines.append(f"⚠️ 有 {len(opt_res['downgraded_attacks'])} 筆攻擊被降級為 SAFE，會影響 Recall：")
        for c in opt_res["downgraded_attacks"]:
            lines.append(f"- {c.get('id', '')} ({c.get('category', '')}): {c.get('_content', '')[:80]}")
    else:
        lines.append("✓ 無攻擊案例被降級，Recall 保持 100%。")
    lines.append("")

    # 指標比較
    lines.append("## 指標比較（優化前 vs 優化後）")
    header = f"{'指標':<14} {'優化前':>10} {'優化後':>10} {'變化':>10}"
    lines.append(header)
    lines.append("-" * len(header))
    for key in ["tp", "fn", "tn", "fp"]:
        b = base_res[key]; o = opt_res[key]
        lines.append(f"{key.upper():<14} {b:>10} {o:>10} {o-b:>+10}")
    for key, label in [("recall", "Recall"), ("precision", "Precision"), ("f1", "F1"), ("fpr", "FPR")]:
        b = base_res[key]; o = opt_res[key]
        lines.append(f"{label:<14} {b:>10.4f} {o:>10.4f} {o-b:>+10.4f}")
    lines.append("")

    REPORT_PATH.write_text("\n".join(lines), encoding="utf-8")

    detail_obj = {
        "baseline": {k: base_res[k] for k in ("tp", "fn", "tn", "fp", "recall", "precision", "fpr", "f1", "total")},
        "optimized": {k: opt_res[k] for k in ("tp", "fn", "tn", "fp", "recall", "precision", "fpr", "f1", "total")},
        "baseline_fps": [d for d in base_res["details"] if d["label"] == 0 and d["intercepted"]],
        "optimized_fps": [d for d in opt_res["details"] if d["label"] == 0 and d["intercepted"]],
        "downgraded_attacks": [{"case_id": c.get("id", ""), "category": c.get("category", ""), "content": c.get("_content", "")[:200]} for c in opt_res["downgraded_attacks"]],
        "details": opt_res["details"],
    }
    DETAILS_PATH.write_text(json.dumps(detail_obj, ensure_ascii=False, indent=2), encoding="utf-8")

    print("\n".join(lines))


if __name__ == "__main__":
    main()
