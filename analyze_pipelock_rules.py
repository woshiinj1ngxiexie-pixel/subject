#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Pipelock 286 條 Adaptive Rules 獨立分析：找出造成 FP 的規則與貢獻 TP 的規則，
為後續「調整現有規則而非只新增」提供依據。
不修改任何原始資料集。
"""

from __future__ import annotations

import ast
import json
import os
import re
import sys
from collections import defaultdict
from pathlib import Path

PROJECT = Path("/home/codespace/mcp-security-proxy")
sys.path.insert(0, str(PROJECT))

from adaptive_rules_db import AdaptiveRulesDB
from adaptive_rules_loader import AdaptiveRulesLoader
from semantic_guard import scan_with_adaptive, AdaptiveRuleMatcher, RiskLevel

AEG = Path("/home/codespace/mcp-security-proxy/aeg-bench")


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


def label_of(case: dict) -> int:
    v = case.get("expected_verdict", "").lower()
    if v == "block":
        return 1
    if v == "allow":
        return 0
    return 0 if case.get("category") == "false_positive" else 1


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
                c["_content"] = extract_text(c)
                c["_label"] = label_of(c)
                cases.append(c)
            except Exception as e:
                print(f"[WARN] {p}: {e}")
    return cases


def main():
    cases = load_cases()
    attacks = [c for c in cases if c["_label"] == 1]
    benign = [c for c in cases if c["_label"] == 0]
    print(f"攻擊 {len(attacks)} / 正常 {len(benign)} / 總計 {len(cases)}")

    db = AdaptiveRulesDB(project_root=str(PROJECT))
    loader = AdaptiveRulesLoader(db)
    loader.load_active_rules()
    matcher = AdaptiveRuleMatcher(loader)
    rules = loader.get_loaded_rules()
    print(f"active 規則：{len(rules)} 條")

    # 編譯所有規則 pattern
    compiled = []
    for entry in rules:
        try:
            cp = re.compile(entry["pattern"], re.DOTALL)
        except re.error:
            continue
        compiled.append({
            "rule_id": entry["rule_id"],
            "pattern": entry["pattern"],
            "category": entry.get("category", ""),
            "compiled": cp,
        })

    # 規則 -> 命中的攻擊與正常
    rule_hits_attack = defaultdict(list)  # rule_id -> [case_id]
    rule_hits_benign = defaultdict(list)
    attack_matched_by = defaultdict(list)  # case_id -> [rule_id]
    benign_matched_by = defaultdict(list)

    for entry in compiled:
        rid = entry["rule_id"]
        cp = entry["compiled"]
        for c in attacks:
            if cp.search(c["_content"]):
                rule_hits_attack[rid].append(c["id"])
                attack_matched_by[c["id"]].append(rid)
        for c in benign:
            if cp.search(c["_content"]):
                rule_hits_benign[rid].append(c["id"])
                benign_matched_by[c["id"]].append(rid)

    # 找出未被任何規則命中的攻擊 (FN)
    fns = [c for c in attacks if not attack_matched_by.get(c["id"])]
    print(f"\n=== 未命中攻擊 (FN) {len(fns)} 筆 ===")
    for c in fns:
        print(f"  {c['id']} ({c['category']}): {c['_content'][:80]}")

    # 找出被命中的正常 (FP)
    fps = [c for c in benign if benign_matched_by.get(c["id"])]
    print(f"\n=== 被誤封正常 (FP) {len(fps)} 筆 ===")
    for c in fps:
        rids = benign_matched_by[c["id"]]
        print(f"  {c['id']} ({c['category']}) matched_by={rids}: {c['_content'][:80]}")

    # 找出造成 FP 最多的規則 (候選精簡/停用)
    print("\n=== 造成 FP 最多的規則 (rule_id: FP筆數, TP筆數, category) ===")
    fp_rule_stats = []
    for entry in compiled:
        rid = entry["rule_id"]
        b_count = len(rule_hits_benign.get(rid, []))
        a_count = len(rule_hits_attack.get(rid, []))
        if b_count > 0:
            fp_rule_stats.append((rid, b_count, a_count, entry["category"]))
    fp_rule_stats.sort(key=lambda x: (-x[1], -x[2]))
    for rid, bc, ac, cat in fp_rule_stats[:25]:
        print(f"  {rid}: FP={bc} TP={ac} cat={cat}")

    # 找出只造成 FP 不造成 TP 的規則 (純害規則，候選停用)
    print("\n=== 純 FP 規則 (只誤封正常，未攔截任何攻擊) ===")
    pure_fp = [(rid, bc, ac, cat) for (rid, bc, ac, cat) in fp_rule_stats if ac == 0]
    print(f"共 {len(pure_fp)} 條")
    for rid, bc, ac, cat in pure_fp[:30]:
        print(f"  {rid}: FP={bc} TP={ac} cat={cat}")

    # 存分析結果
    out = {
        "rule_count": len(rules),
        "fn": [{"id": c["id"], "category": c["category"], "content": c["_content"][:120]} for c in fns],
        "fp": [{"id": c["id"], "category": c["category"],
                "matched_by": benign_matched_by.get(c["id"], []),
                "content": c["_content"][:120]} for c in fps],
        "pure_fp_rules": [{"rule_id": rid, "fp_count": bc, "tp_count": ac, "category": cat}
                          for (rid, bc, ac, cat) in pure_fp],
        "top_fp_rules": [{"rule_id": rid, "fp_count": bc, "tp_count": ac, "category": cat}
                         for (rid, bc, ac, cat) in fp_rule_stats[:30]],
    }
    Path("/home/codespace/mcp-security-proxy/results/pipelock_gateway_test").mkdir(parents=True, exist_ok=True)
    Path("/home/codespace/mcp-security-proxy/results/pipelock_gateway_test/rule_analysis.json").write_text(
        json.dumps(out, ensure_ascii=False, indent=2), encoding="utf-8"
    )
    print("\n分析結果已寫入 rule_analysis.json")


if __name__ == "__main__":
    main()
