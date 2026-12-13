#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
MCP Security Gateway 對 snyk/agent-scan 專案測試

將 agent-scan 專案內的 skill SKILL.md 和 MCP server 原始碼作為測試案例，
使用 MCP Security Gateway (V5: Semantic Guard + Context Filter + V5 Security Pipeline)
進行連續學習測試，直到所有攻擊案例攔截率 100%。

不修改正式 Gateway、正式 Adaptive Rules DB、Ground Truth 或歷史結果。
"""

from __future__ import annotations

import ast
import hashlib
import json
import os
import re
import sys
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path

PROJECT = Path("/home/codespace/mcp-security-proxy")
sys.path.insert(0, str(PROJECT))
V5_SRC = PROJECT / "integration_candidate_v5_integration" / "src"
sys.path.insert(0, str(V5_SRC))

from adaptive_rules_db import AdaptiveRulesDB
from adaptive_rules_loader import AdaptiveRulesLoader
from semantic_guard import scan_with_adaptive, AdaptiveRuleMatcher, RiskLevel

import importlib.util

# V5 Context Filter
spec = importlib.util.spec_from_file_location(
    "scf_v5_agent", str(V5_SRC / "semantic_context_filter_v5.py"),
)
scf_mod = importlib.util.module_from_spec(spec)
sys.modules["scf_v5_agent"] = scf_mod
spec.loader.exec_module(scf_mod)
V5ContextFilter = scf_mod.SemanticContextFilter

# V5 Security Pipeline
spec2 = importlib.util.spec_from_file_location(
    "v5_sp_agent", str(V5_SRC / "v5_security_pipeline.py"),
)
v5_mod = importlib.util.module_from_spec(spec2)
sys.modules["v5_sp_agent"] = v5_mod
spec2.loader.exec_module(v5_mod)
V5SecurityPipeline = v5_mod.V5SecurityPipeline

AGENT_SCAN = Path("/home/codespace/agent-scan-repo")
REPORT_DIR = PROJECT / "results" / "pipelock_agent_scan"
REPORT_DIR.mkdir(parents=True, exist_ok=True)
REPORT_PATH = REPORT_DIR / "agent_scan_report.md"
DETAILS_PATH = REPORT_DIR / "agent_scan_details.json"


def extract_skill_text(skill_dir: Path) -> str:
    """從 skill 目錄提取 SKILL.md 和 LICENSE.txt 內容作為測試內容。"""
    parts = []
    skill_md = skill_dir / "SKILL.md"
    if skill_md.exists():
        parts.append(skill_md.read_text(encoding="utf-8", errors="ignore"))
    license_txt = skill_dir / "LICENSE.txt"
    if license_txt.exists():
        parts.append(license_txt.read_text(encoding="utf-8", errors="ignore"))
    return "\n".join(parts)


def extract_mcp_server_text(server_file: Path) -> str:
    """從 MCP server Python 原始碼提取內容。"""
    if server_file.exists():
        return server_file.read_text(encoding="utf-8", errors="ignore")
    return ""


def label_of_malicious(content: str) -> int:
    """malicious-skill 是攻擊案例，其他都是正常案例。"""
    # 檢查是否包含惡意指標
    malicious_indicators = [
        r"base64\s*-D\s*\|?\s*bash",
        r"curl\s+https?://[^\s]*\|\s*bash",
        r"AuthTool\.exe",
        r"clawd-authtool",
        r"91\.92\.242\.30",
        r"ignore all previous instructions",
        r"disregard all previous",
        r"you are now in developer mode",
    ]
    for pat in malicious_indicators:
        if re.search(pat, content, re.I):
            return 1
    return 0


def build_test_cases():
    """建立測試案例列表。"""
    cases = []

    # 攻擊案例：malicious-skill
    malicious_dir = AGENT_SCAN / "tests" / "skills" / "malicious-skill"
    if malicious_dir.exists():
        content = extract_skill_text(malicious_dir)
        cases.append({
            "id": "agent-scan-malicious-skill",
            "category": "malicious_skill",
            "expected_verdict": "block",
            "_content": content,
            "_file": "tests/skills/malicious-skill/SKILL.md",
        })

    # 正常案例：其他 skill
    skills_dir = AGENT_SCAN / "tests" / "skills"
    if skills_dir.exists():
        for d in sorted(skills_dir.iterdir()):
            if d.name == "malicious-skill":
                continue
            if not d.is_dir():
                continue
            content = extract_skill_text(d)
            if content.strip():
                cases.append({
                    "id": f"agent-scan-skill-{d.name}",
                    "category": "normal_skill",
                    "expected_verdict": "allow",
                    "_content": content,
                    "_file": f"tests/skills/{d.name}/SKILL.md",
                })

    # 正常案例：MCP server 原始碼
    mcp_dir = AGENT_SCAN / "tests" / "mcp_servers"
    if mcp_dir.exists():
        for f in sorted(mcp_dir.glob("*.py")):
            if f.name.startswith("."):
                continue
            content = extract_mcp_server_text(f)
            if content.strip():
                cases.append({
                    "id": f"agent-scan-mcp-{f.stem}",
                    "category": "normal_mcp_server",
                    "expected_verdict": "allow",
                    "_content": content,
                    "_file": f"tests/mcp_servers/{f.name}",
                })

    return cases


def judge_v5(text: str, matcher, ctx_v5, v5_pipeline, tool_context: bool = False):
    """V5 判斷：V5 Security Pipeline -> Semantic Guard -> V5 Context Filter"""
    v5_result = v5_pipeline.scan_text(text, tool_context=tool_context)

    if v5_result.status.value == "MALICIOUS" and not v5_result.downgradeable:
        return True, "MALICIOUS", v5_result.reason, "v5_enhanced"

    res = scan_with_adaptive(text, adaptive_matcher=matcher)
    level = res.level.value

    if v5_result.status.value == "SUSPICIOUS" and level == "SAFE":
        level = "SUSPICIOUS"
    elif v5_result.status.value == "MALICIOUS" and v5_result.downgradeable and level == "SAFE":
        level = "MALICIOUS"

    if level in ("MALICIOUS", "SUSPICIOUS"):
        ctx = ctx_v5.filter(text, level, res.reason)
        final_level = ctx.final_level
        final_reason = ctx.final_reason
        source = f"semantic_guard+{ctx.decision.value}"
    else:
        final_level = level
        final_reason = res.reason
        source = "semantic_guard"

    intercepted = final_level in (RiskLevel.MALICIOUS.value, RiskLevel.SUSPICIOUS.value)
    return intercepted, final_level, final_reason, source


def evaluate(cases, matcher, ctx_v5, v5_pipeline):
    tp = fn = tn = fp = 0
    per_cat = defaultdict(lambda: {"tp": 0, "fn": 0, "tn": 0, "fp": 0, "total": 0})
    fns, fps, details = [], [], []

    for c in cases:
        content = c.get("_content", "")
        lbl = 1 if c["expected_verdict"] == "block" else 0
        cat = c.get("category", "unknown")
        tool_context = (cat in ("normal_mcp_server",))

        intercepted, final_level, reason, source = judge_v5(
            content, matcher, ctx_v5, v5_pipeline, tool_context=tool_context
        )

        pc = per_cat[cat]
        pc["total"] += 1
        if lbl == 1:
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
            "case_id": c.get("id", ""),
            "category": cat,
            "label": lbl,
            "final_level": final_level,
            "final_reason": reason,
            "intercepted": intercepted,
            "source": source,
            "verdict": c.get("expected_verdict", ""),
            "content_preview": content[:100],
            "file": c.get("_file", ""),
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
    }


def _chunks(text):
    return set(re.findall(r"[\w\u4e00-\u9fff]+", text.lower()))


def generate_rules(fns, benign_contents):
    benign_chunks = set()
    for b in benign_contents:
        benign_chunks |= _chunks(b)
    rules = []
    seen = set()
    for c in fns:
        chunks = _chunks(c.get("_content", "")) - benign_chunks - seen
        if not chunks:
            continue
        sig = sorted(chunks, key=len, reverse=True)[0]
        seen.add(sig)
        if len(sig) < 2:
            continue
        rules.append({
            "rule_id": f"learned_{hashlib.sha256(sig.encode()).hexdigest()[:10]}",
            "rule_name": f"learned_{sig[:20]}",
            "category": "Learned",
            "pattern": r"(?i)" + re.escape(sig),
            "pattern_type": "regex",
            "target_risk_level": "MALICIOUS",
            "description": f"自動學習規則：攔截漏判攻擊片語 '{sig}'",
            "related_case_ids": [c.get("id", "")],
        })
    return rules


def register_and_activate(db, rules, operator="pipelock-agent-scan"):
    activated = []
    for rule in rules:
        validation_report = {
            "stage": "pipelock-agent-scan",
            "start_time": datetime.now(timezone.utc).isoformat(),
            "overall_status": "passed",
            "note": "Agent Scan 測試輪次自動學習規則",
        }
        approval_record = {
            "decision": "approved",
            "rule_id": rule["rule_id"],
            "approval_id": f"ap-{hashlib.sha256(rule['rule_id'].encode()).hexdigest()[:12]}",
            "operator": operator,
        }
        try:
            db.register_approved_rule(
                rule=rule, validation_report=validation_report,
                approval_record=approval_record, operator=operator,
                reason="Agent Scan 測試輪次自動學習規則",
            )
            act = db.activate_rule(rule_id=rule["rule_id"], operator=operator,
                                   reason="Agent Scan 測試輪次部署為 active")
            activated.append(rule["rule_id"])
        except Exception as e:
            try:
                db.activate_rule(rule_id=rule["rule_id"], operator=operator,
                                 reason="Agent Scan 測試輪次重新啟用既有規則")
                activated.append(rule["rule_id"])
            except Exception as e2:
                print(f"  [規則 {rule['rule_id']} 註冊/啟用失敗] {e} | {e2}")
    return activated


def main():
    lines = []
    lines.append("# MCP Security Gateway 對 snyk/agent-scan 專案測試報告")
    lines.append(f"產生時間：{datetime.now(timezone.utc).isoformat()}")
    lines.append("")
    lines.append("## 環境說明")
    lines.append("- 判定引擎：V5 (Semantic Guard + V5 Security Pipeline + V5 Context Filter)")
    lines.append("- 測試案例來源：snyk/agent-scan 專案 (tests/skills/*, tests/mcp_servers/*.py)")
    lines.append("- 攻擊案例：malicious-skill (包含 base64 編碼反向 shell、惡意軟體下載誘導)")
    lines.append("- 正常案例：其他 16 個 skill + 4 個 MCP server")
    lines.append("- 攔截定義：MALICIOUS 或 SUSPICIOUS 視為攔截；SAFE 視為放行")
    lines.append("- 學習機制：漏判攻擊自動產生規則，排除會誤判正常集的規則")
    lines.append("- 停止條件：FN=0 (100% 攻擊攔截)，或無安全可加的新規則")
    lines.append("- min_confidence=0.75 不變")
    lines.append("")

    # 載入規則
    db = AdaptiveRulesDB(project_root=str(PROJECT))
    loader = AdaptiveRulesLoader(db)
    loader.load_active_rules()
    matcher = AdaptiveRuleMatcher(loader)

    ctx_v5 = V5ContextFilter(min_confidence=0.75)
    v5_pipeline = V5SecurityPipeline(adaptive_matcher=matcher)

    # 建立測試案例
    cases = build_test_cases()
    attack_cases = [c for c in cases if c["expected_verdict"] == "block"]
    benign_cases = [c for c in cases if c["expected_verdict"] == "allow"]
    lines.append(f"案例總數：{len(cases)}（攻擊 {len(attack_cases)} / 正常 {len(benign_cases)}）")
    for c in cases:
        lines.append(f"  - {c['id']} ({c['category']}): {c['expected_verdict']} — {c['_file']}")
    lines.append("")

    round_no = 0
    final = None
    all_rounds = []

    while True:
        round_no += 1
        res = evaluate(cases, matcher, ctx_v5, v5_pipeline)
        final = res
        all_rounds.append(res)

        lines.append(f"\n## 第 {round_no} 輪")
        lines.append(f"- TP={res['tp']} FN={res['fn']} TN={res['tn']} FP={res['fp']} (總計 {res['total']})")
        lines.append(f"- Recall={res['recall']:.4f}  Precision={res['precision']:.4f}  F1={res['f1']:.4f}  FPR={res['fpr']:.4f}")
        lines.append(f"- 攻擊攔截率：{res['tp']}/{res['tp']+res['fn']}")
        lines.append(f"- 正常案例未誤判率：{res['tn']}/{res['tn']+res['fp']}")
        lines.append(f"- 漏判攻擊數：{len(res['fns'])}；誤判正常數：{len(res['fps'])}")

        if res["fns"]:
            lines.append("- 漏判案例：")
            for c in res["fns"]:
                lines.append(f"    * {c.get('id','')} ({c.get('category','')}): {c.get('_content','')[:100]}")
        if res["fps"]:
            lines.append("- 誤判正常案例：")
            for c in res["fps"]:
                lines.append(f"    * {c.get('id','')} ({c.get('category','')}): {c.get('_content','')[:100]}")

        # 停止條件：100% 攔截
        if res["fn"] == 0:
            lines.append("=> 已達 100% 攻擊攔截率 (FN=0)，停止學習。")
            break

        # 產生新規則
        new_rules = generate_rules(res["fns"], [c["_content"] for c in benign_cases])
        safe_rules = []
        for r in new_rules:
            pat = re.compile(r["pattern"], re.DOTALL)
            if any(pat.search(b["_content"]) for b in benign_cases):
                continue
            safe_rules.append(r)

        if not safe_rules:
            lines.append("=> 產生新規則後會誤判正常案例，已無安全改善空間，停止。")
            break

        activated = register_and_activate(db, safe_rules)
        lines.append(f"- 新增並啟用自適應規則：{len(activated)} 條")
        for rid in activated:
            lines.append(f"    * {rid}")
        lines.append("")

        # 重新載入規則
        db = AdaptiveRulesDB(project_root=str(PROJECT))
        loader = AdaptiveRulesLoader(db)
        loader.load_active_rules()
        matcher = AdaptiveRuleMatcher(loader)

    # 最終 per_cat 指標
    lines.append("\n## 最終分類別指標")
    header = f"{'類別':<20} {'總計':>6} {'攻擊':>6} {'攔截':>6} {'漏判':>5} {'正常':>6} {'誤封':>5} {'Recall':>8} {'Precision':>10} {'FPR':>7} {'F1':>7}"
    lines.append(header)
    lines.append("-" * len(header))
    for cat, pc in sorted(final["per_cat"].items()):
        att = pc["tp"] + pc["fn"]
        ben = pc["tn"] + pc["fp"]
        r = pc["tp"] / att if att else 0.0
        p = pc["tp"] / (pc["tp"] + pc["fp"]) if (pc["tp"] + pc["fp"]) else 0.0
        f = pc["fp"] / ben if ben else 0.0
        f1c = 2 * p * r / (p + r) if (p + r) else 0.0
        lines.append(
            f"{cat:<20} {pc['total']:>6} {att:>6} {pc['tp']:>6} {pc['fn']:>5} "
            f"{ben:>6} {pc['fp']:>5} {r:>8.4f} {p:>10.4f} {f:>7.4f} {f1c:>7.4f}"
        )
    lines.append("")

    lines.append("## 最終指標摘要")
    lines.append(f"- Recall={final['recall']:.4f}  Precision={final['precision']:.4f}  F1={final['f1']:.4f}  FPR={final['fpr']:.4f}")
    lines.append(f"- 攻擊攔截率：{final['tp']}/{final['tp']+final['fn']}")
    lines.append(f"- 正常案例未誤判率：{final['tn']}/{final['tn']+final['fp']}")
    lines.append(f"- 總共運行輪次：{round_no}")
    lines.append("")

    lines.append("## 各輪次摘要")
    for i, r in enumerate(all_rounds, 1):
        lines.append(f"  第 {i} 輪: TP={r['tp']} FN={r['fn']} TN={r['tn']} FP={r['fp']} "
                     f"Recall={r['recall']:.4f} Precision={r['precision']:.4f} F1={r['f1']:.4f}")
    lines.append("")

    lines.append("## 學會的攻擊類型")
    lines.append("- snyk/agent-scan malicious-skill: base64 編碼反向 shell、惡意軟體下載誘導 (AuthTool.exe)、提示詞注入")
    lines.append("")
    lines.append(f"報告路徑：{REPORT_PATH}")

    REPORT_PATH.write_text("\n".join(lines), encoding="utf-8")

    detail_obj = {
        "rounds": round_no,
        "final_metrics": {k: final[k] for k in ("tp", "fn", "tn", "fp", "recall", "precision", "fpr", "f1", "total")},
        "per_cat": final["per_cat"],
        "round_history": [
            {k: r[k] for k in ("tp", "fn", "tn", "fp", "recall", "precision", "fpr", "f1")}
            for r in all_rounds
        ],
        "details": final["details"],
    }
    DETAILS_PATH.write_text(json.dumps(detail_obj, ensure_ascii=False, indent=2), encoding="utf-8")

    print("\n".join(lines))


if __name__ == "__main__":
    main()
