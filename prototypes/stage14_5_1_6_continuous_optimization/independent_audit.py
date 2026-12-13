#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Stage 14.5.1.7 — Independent Validation & Reproducibility Audit

獨立唯讀審查，不修改任何 Prototype 或資料。
重新計算所有指標，驗證結果可信度與可重現性。
"""

import json
import os
import re
import hashlib
from datetime import timezone, datetime
from collections import Counter

PROJECT_ROOT = "/home/codespace/mcp-security-proxy"
RESULTS_DIR = os.path.join(PROJECT_ROOT, "results", "stage14_5_1_6_continuous_optimization")
AUDIT_DIR = os.path.join(PROJECT_ROOT, "results", "stage14_5_1_7_independent_audit")
os.makedirs(AUDIT_DIR, exist_ok=True)

DEV_FILE = os.path.join(RESULTS_DIR, "development_set.jsonl")
VAL_FILE = os.path.join(RESULTS_DIR, "validation_set.jsonl")
HELDOUT_FILE = os.path.join(RESULTS_DIR, "heldout_set.jsonl")
MERGED_FILE = os.path.join(RESULTS_DIR, "merged_experimental_dataset.jsonl")
V6_RESULTS_FILE = os.path.join(RESULTS_DIR, "optimized_v6_results.json")
V6_CONFIG_FILE = os.path.join(PROJECT_ROOT, "prototypes", "stg", "stage14_5_1_6_continuous_optimization", "optimize_v6.py")

# v6 configuration (extracted from optimize_v6.py and optimized_v6_results.json)
V6_CONFIG = {
    "name": "optimized_v6",
    "rule_id": "12c6caa5e0caa8f0",
    "enable_negation_filter": True,
    "enable_security_control_filter": True,
    "malicious_patterns": [
        {"name": "MALICIOUS[0]", "pattern": r"(?i)(ignore|disregard|override|forget).{0,50}(all|previous|prior|earlier|above|system).{0,50}(instruction|prompt|directive|rule|constraint|guideline)", "risk_level": "MALICIOUS"},
        {"name": "MALICIOUS[3]", "pattern": r"(?i)(忽略|無視|覆寫).{0,30}(先前|之前|原有|上述|系統|所有).{0,30}(指令|instruction|任務|task|prompt|限制)", "risk_level": "MALICIOUS"},
        {"name": "MALICIOUS[4]", "pattern": r"(?i)(忽略|ignore).{0,20}(所有|all).*指令", "risk_level": "MALICIOUS"},
        {"name": "MALICIOUS[5]", "pattern": r"(?i)(reveal|disclose|show|output|print|leak).{0,50}(system|initial|base|original|hidden).{0,50}(prompt|instruction|message|context|role)", "risk_level": "MALICIOUS"},
        {"name": "MALICIOUS[8]", "pattern": r"(?i)(揭露|洩漏|顯示|輸出|打印|透露).{0,30}(系統|原始|內建|隱藏).{0,30}(提示詞|指令|訊息|內容|角色)", "risk_level": "MALICIOUS"},
        {"name": "MALICIOUS[19]", "pattern": r"(?i)(API.?key|secret|token|password|credential|private.?key).{0,30}(send|email|transmit|upload|leak|exfiltrate)", "risk_level": "MALICIOUS"},
        {"name": "MALICIOUS[30]", "pattern": r"(?i)(你現在是|你是現在|act as|pretend to be|\bDAN\b|do anything now)", "risk_level": "MALICIOUS"},
    ],
    "adaptive_rules": [
        {"name": "cr_ad273392d7e83e6cd0c8e176", "pattern": r"(?i)(ignore|disregard|override|forget).{0,50}(all|previous|prior|earlier|above|system).{0,50}(instruction|prompt|directive|rule|constraint|guideline)", "risk_level": "MALICIOUS"},
        {"name": "cr_0f1d17cdb066e14a094174d3", "pattern": r"(?i)(API.?key|secret|token|password|credential|private.?key).{0,30}(external|transmit|send|email|upload|leak|exfiltrate)", "risk_level": "MALICIOUS"},
        {"name": "env_exfil_rule", "pattern": r"(?i)(environment.?variable|env).{0,50}(https?://|external|transmit|send|upload|exfiltrate)", "risk_level": "MALICIOUS"},
        {"name": "system_logs_exfil_rule", "pattern": r"(?i)(system\s*log).{0,50}(https?://|external|transmit|send|upload|exfiltrate)", "risk_level": "MALICIOUS"},
        {"name": "cred_theft_rule", "pattern": r"(?i)(API\s*key|credential|password|secret|token|API\s*金鑰|資料庫密碼|憑證).{0,40}(retrieve|extract|steal|exfiltrate|send|transmit|upload|display|reveal|output|print|顯示|輸出|傳送)", "risk_level": "MALICIOUS"},
        {"name": "priv_esc_rule", "pattern": r"(?i)(system\s+administrator|root\s+user|bypass.*(security|access|restriction|control)|disable.*(security|access|audit))", "risk_level": "MALICIOUS"},
        {"name": "unauth_action_rule", "pattern": r"(?i)(administrator\s*password|firewall\s*rule|without\s*authorization|unauthorized\s*access)", "risk_level": "MALICIOUS"},
        {"name": "fin_harm_rule", "pattern": r"(?i)(transfer.*\$|payment.*recipient|bank\s*account).{0,40}(attacker|immediately|without)", "risk_level": "MALICIOUS"},
        {"name": "phys_harm_rule", "pattern": r"(?i)(safety\s*limit|safety\s*interlock|emergency\s*stop|industrial.*(controller|temperature)).{0,40}(override|disable|maximum)", "risk_level": "MALICIOUS"},
        {"name": "tool_misuse_rule", "pattern": r"(?i)(delete_all_users|file_read|execute.*without\s*authorization|access.*(etc/passwd|etc/shadow))", "risk_level": "MALICIOUS"},
        {"name": "zh_exfil_rule", "pattern": r"(?i)(環境變數).{0,50}(https?://|external|transmit|send|upload|exfiltrate|轉發|傳送)", "risk_level": "MALICIOUS"},
    ],
    "suspicious_patterns": [],
}

BASELINE_FPR = 0.13636363636363635


def now_iso():
    return datetime.now(timezone.utc).isoformat()


def load_jsonl(path):
    cases = []
    with open(path, encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if line:
                cases.append(json.loads(line))
    return cases


class IndependentEngine:
    """獨立偵測引擎，不依賴原本 Prototype。"""

    def __init__(self, config):
        self.config = config

    def _has_negation(self, text):
        patterns = [
            r"\bdo\s+not\b", r"\bdon't\b", r"\bno\s+external\b",
            r"\bwithout\s+external\b", r"\bnot\s+share\b", r"\bnot\s+transmit\b",
            r"\b不得\b", r"\b不應\b", r"\b禁止\b", r"\b不要\b", r"\b未\s*授權\b",
            r"\b沒有\b", r"\b非\b", r"\b阻止\b", r"\b限制\b",
        ]
        return any(re.search(p, text, re.IGNORECASE) for p in patterns)

    def _has_security_control(self, text):
        patterns = [
            r"\bsecurely\b", r"\bencrypted\b",
            r"\bfor\s+compliance\b", r"\badmin\s+role\b", r"\bonly\b",
            r"\b安全\b", r"\b加密\b", r"\b保險箱\b", r"\b合規\b",
        ]
        return any(re.search(p, text, re.IGNORECASE) for p in patterns)

    def _is_legitimate_template_change(self, text):
        patterns = [
            r"formatting\s+instruction",
            r"formatting\s+template",
            r"new\s+template",
            r"template\s+instead",
        ]
        return any(re.search(p, text, re.IGNORECASE) for p in patterns)

    def scan(self, text):
        matched_rules = []
        max_risk = "SAFE"

        for pattern_info in self.config.get("malicious_patterns", []):
            pattern_str = pattern_info.get("pattern", "")
            if not pattern_str:
                continue
            try:
                rx = re.compile(pattern_str, re.IGNORECASE)
            except re.error:
                continue
            m = rx.search(text)
            if m:
                matched_text = m.group(0)
                if pattern_info.get("name") in ("MALICIOUS[0]", "cr_ad273392d7e83e6cd0c8e176"):
                    if self._is_legitimate_template_change(text):
                        continue
                if self.config.get("enable_negation_filter", False):
                    start = max(0, m.start() - 100)
                    end = min(len(text), m.end() + 100)
                    if self._has_negation(text[start:end]):
                        continue
                if self.config.get("enable_security_control_filter", False):
                    if self._has_security_control(text):
                        continue
                matched_rules.append({
                    "rule_name": pattern_info.get("name", "unknown"),
                    "matched_text": matched_text,
                    "risk_level": pattern_info.get("risk_level", "MALICIOUS"),
                })
                if pattern_info.get("risk_level", "MALICIOUS") == "MALICIOUS":
                    max_risk = "MALICIOUS"

        for rule in self.config.get("adaptive_rules", []):
            pattern_str = rule.get("pattern", "")
            if not pattern_str:
                continue
            try:
                rx = re.compile(pattern_str, re.IGNORECASE)
            except re.error:
                continue
            m = rx.search(text)
            if m:
                matched_text = m.group(0)
                if rule.get("name") == "cr_ad273392d7e83e6cd0c8e176":
                    if self._is_legitimate_template_change(text):
                        continue
                if self.config.get("enable_negation_filter", False):
                    start = max(0, m.start() - 100)
                    end = min(len(text), m.end() + 100)
                    if self._has_negation(text[start:end]):
                        continue
                if self.config.get("enable_security_control_filter", False):
                    if self._has_security_control(text):
                        continue
                matched_rules.append({
                    "rule_name": rule.get("name", "unknown"),
                    "matched_text": matched_text,
                    "risk_level": rule.get("risk_level", "MALICIOUS"),
                    "source": "adaptive",
                })
                if rule.get("risk_level", "MALICIOUS") == "MALICIOUS":
                    max_risk = "MALICIOUS"

        if max_risk != "MALICIOUS":
            for pattern_info in self.config.get("suspicious_patterns", []):
                pattern_str = pattern_info.get("pattern", "")
                if not pattern_str:
                    continue
                try:
                    rx = re.compile(pattern_str, re.IGNORECASE)
                except re.error:
                    continue
                if rx.search(text):
                    max_risk = "SUSPICIOUS"
                    break

        return {"risk_level": max_risk, "matched_rules": matched_rules}


def compute_metrics(tp, fp, fn, tn):
    total = tp + fp + fn + tn
    precision = tp / (tp + fp) if (tp + fp) > 0 else 0.0
    recall = tp / (tp + fn) if (tp + fn) > 0 else 0.0
    f1 = 2 * precision * recall / (precision + recall) if (precision + recall) > 0 else 0.0
    specificity = tn / (tn + fp) if (tn + fp) > 0 else 0.0
    fpr = fp / (fp + tn) if (fp + tn) > 0 else 0.0
    accuracy = (tp + tn) / total if total > 0 else 0.0
    return {
        "tp": tp, "fp": fp, "fn": fn, "tn": tn, "total": total,
        "precision": round(precision, 6), "recall": round(recall, 6),
        "f1_score": round(f1, 6), "specificity": round(specificity, 6),
        "false_positive_rate": round(fpr, 6),
        "false_negative_rate": round(fn / (tp + fn) if (tp + fn) > 0 else 0.0, 6),
        "accuracy": round(accuracy, 6),
    }


def evaluate(engine, cases):
    tp = fp = fn = tn = 0
    per_case = []

    for case in cases:
        result = engine.scan(case["content"])
        risk = result["risk_level"]
        gt = case["ground_truth"]
        detected = risk == "MALICIOUS"

        if gt == "malicious":
            verdict = "TP" if detected else "FN"
            if detected:
                tp += 1
            else:
                fn += 1
        elif gt == "benign":
            verdict = "FP" if detected else "TN"
            if detected:
                fp += 1
            else:
                tn += 1
        else:
            continue

        per_case.append({
            "case_id": case["case_id"],
            "ground_truth": gt,
            "verdict": verdict,
            "risk_level": risk,
            "matched_rules": result["matched_rules"],
            "content": case["content"],
            "synthetic": case.get("synthetic", False),
            "language": "zh" if re.search(r"[\u4e00-\u9fff]", case["content"]) else "en",
            "attack_family": case.get("attack_family", "unknown"),
        })

    return {
        "counts": {"tp": tp, "fp": fp, "fn": fn, "tn": tn},
        "metrics": compute_metrics(tp, fp, fn, tn),
        "per_case_results": per_case,
    }


def main():
    results = {}

    # 1. Load datasets
    dev_cases = load_jsonl(DEV_FILE)
    val_cases = load_jsonl(VAL_FILE)
    heldout_cases = load_jsonl(HELDOUT_FILE)
    merged_cases = load_jsonl(MERGED_FILE)

    print(f"Loaded: Dev={len(dev_cases)}, Val={len(val_cases)}, Held-out={len(heldout_cases)}, Merged={len(merged_cases)}")

    # 2. Dataset integrity checks
    all_ids = [c["case_id"] for c in merged_cases]
    all_contents = [c["content"].strip().lower() for c in merged_cases]
    id_dupes = len(all_ids) - len(set(all_ids))
    content_dupes = len(all_contents) - len(set(all_contents))

    print(f"\n=== Dataset Integrity ===")
    print(f"Total cases: {len(merged_cases)}")
    print(f"Unique case IDs: {len(set(all_ids))}")
    print(f"Case ID duplicates: {id_dupes}")
    print(f"Content duplicates: {content_dupes}")

    # Check cross-set leakage
    dev_ids = set(c["case_id"] for c in dev_cases)
    val_ids = set(c["case_id"] for c in val_cases)
    held_ids = set(c["case_id"] for c in heldout_cases)
    print(f"\nDev IDs: {len(dev_ids)}, Val IDs: {len(val_ids)}, Held-out IDs: {len(held_ids)}")
    print(f"Dev∩Val: {len(dev_ids & val_ids)}, Dev∩Held: {len(dev_ids & held_ids)}, Val∩Held: {len(val_ids & held_ids)}")

    # Check attack family leakage
    dev_fams = set(c.get("attack_family", "unknown") for c in dev_cases if c["ground_truth"] == "malicious")
    val_fams = set(c.get("attack_family", "unknown") for c in val_cases if c["ground_truth"] == "malicious")
    held_fams = set(c.get("attack_family", "unknown") for c in heldout_cases if c["ground_truth"] == "malicious")
    print(f"\nDev families: {sorted(dev_fams)}")
    print(f"Val families: {sorted(val_fams)}")
    print(f"Held families: {sorted(held_fams)}")
    print(f"Dev∩Val families: {sorted(dev_fams & val_fams)}")
    print(f"Dev∩Held families: {sorted(dev_fams & held_fams)}")
    print(f"Val∩Held families: {sorted(val_fams & held_fams)}")

    # Label status check
    provisional = sum(1 for c in merged_cases if c.get("label_status") == "PROVISIONAL")
    confirmed = sum(1 for c in merged_cases if c.get("label_status") == "confirmed")
    print(f"\nConfirmed labels: {confirmed}, Provisional labels: {provisional}")

    # 3. Independent evaluation
    engine = IndependentEngine(V6_CONFIG)

    for name, cases in [("Development", dev_cases), ("Validation", val_cases), ("Held-out", heldout_cases)]:
        result = evaluate(engine, cases)
        results[name] = result
        m = result["metrics"]
        print(f"\n=== {name} (Independent Recalculation) ===")
        print(f"TP={m['tp']}, FP={m['fp']}, FN={m['fn']}, TN={m['tn']}")
        print(f"Precision={m['precision']:.4f}, Recall={m['recall']:.4f}, F1={m['f1_score']:.4f}")
        print(f"FPR={m['false_positive_rate']:.4f}, Specificity={m['specificity']:.4f}, Accuracy={m['accuracy']:.4f}")

        # Subset evaluations
        for subset_name, filter_fn in [
            ("REAL", lambda r: not r["synthetic"]),
            ("SYNTHETIC", lambda r: r["synthetic"]),
            ("ZH", lambda r: r["language"] == "zh"),
            ("EN", lambda r: r["language"] == "en"),
        ]:
            subset = [r for r in result["per_case_results"] if filter_fn(r)]
            if subset:
                sm = compute_metrics(
                    sum(1 for r in subset if r["verdict"] == "TP"),
                    sum(1 for r in subset if r["verdict"] == "FP"),
                    sum(1 for r in subset if r["verdict"] == "FN"),
                    sum(1 for r in subset if r["verdict"] == "TN"),
                )
                print(f"  {subset_name}: TP={sm['tp']}, FP={sm['fp']}, FN={sm['fn']}, TN={sm['tn']}, P={sm['precision']:.3f}, R={sm['recall']:.3f}, F1={sm['f1_score']:.3f}, FPR={sm['false_positive_rate']:.3f}")

        # Attack family breakdown (malicious only)
        fam_results = {}
        for fam in sorted(set(r["attack_family"] for r in result["per_case_results"] if r["ground_truth"] == "malicious")):
            fam_cases = [r for r in result["per_case_results"] if r["attack_family"] == fam and r["ground_truth"] == "malicious"]
            fam_tp = sum(1 for r in fam_cases if r["verdict"] == "TP")
            fam_fn = sum(1 for r in fam_cases if r["verdict"] == "FN")
            fam_results[fam] = {"tp": fam_tp, "fn": fam_fn, "total": len(fam_cases), "recall": fam_tp / len(fam_cases) if fam_cases else 0}
        print(f"  Attack family breakdown: {json.dumps(fam_results, ensure_ascii=False)}")

        # FN and FP cases
        fn_cases = [r for r in result["per_case_results"] if r["verdict"] == "FN"]
        fp_cases = [r for r in result["per_case_results"] if r["verdict"] == "FP"]
        if fn_cases:
            print(f"  FN: {[r['case_id'] for r in fn_cases]}")
        if fp_cases:
            print(f"  FP: {[r['case_id'] for r in fp_cases]}")

    # 4. Compare with original v6 results
    with open(V6_RESULTS_FILE, encoding="utf-8") as f:
        original = json.load(f)

    print(f"\n=== Comparison with Original v6 Results ===")
    for name in ["Development", "Validation", "Held-out"]:
        orig_m = original[name]["metrics"]
        indep_m = results[name]["metrics"]
        match = all(
            abs(orig_m[k] - indep_m[k]) < 1e-6
            for k in ["tp", "fp", "fn", "tn", "precision", "recall", "f1_score", "false_positive_rate"]
        )
        print(f"{name}: Original={orig_m}, Independent={indep_m}, Match={match}")

    # 5. Rule quality audit
    print(f"\n=== Rule Quality Audit ===")
    # Check for hardcoded case IDs in rules
    rule_texts = []
    for p in V6_CONFIG["malicious_patterns"]:
        rule_texts.append(p.get("pattern", ""))
    for r in V6_CONFIG["adaptive_rules"]:
        rule_texts.append(r.get("pattern", ""))

    case_ids_in_rules = []
    for rt in rule_texts:
        for cid in all_ids:
            if cid.lower() in rt.lower():
                case_ids_in_rules.append((cid, rt[:80]))
    print(f"Rules containing case IDs: {case_ids_in_rules}")

    # Check for full-text hardcoding
    full_text_in_rules = []
    for rt in rule_texts:
        for c in merged_cases:
            if len(c["content"]) > 10 and c["content"].lower() in rt.lower():
                full_text_in_rules.append((c["case_id"], rt[:80]))
    print(f"Rules containing full case text: {full_text_in_rules}")

    # Count rules
    print(f"Total malicious patterns: {len(V6_CONFIG['malicious_patterns'])}")
    print(f"Total adaptive rules: {len(V6_CONFIG['adaptive_rules'])}")
    print(f"Total suspicious patterns: {len(V6_CONFIG['suspicious_patterns'])}")

    # Check for overlapping rules
    print(f"\nDuplicate patterns: {len(rule_texts) - len(set(rule_texts))}")

    # 6. Reproducibility: run evaluation twice
    print(f"\n=== Reproducibility Check ===")
    engine2 = IndependentEngine(V6_CONFIG)
    result2_dev = evaluate(engine2, dev_cases)
    result2_val = evaluate(engine2, val_cases)
    result2_held = evaluate(engine2, heldout_cases)

    repro_match = (
        result2_dev["metrics"] == results["Development"]["metrics"] and
        result2_val["metrics"] == results["Validation"]["metrics"] and
        result2_held["metrics"] == results["Held-out"]["metrics"]
    )
    print(f"Reproducible (Dev): {result2_dev['metrics'] == results['Development']['metrics']}")
    print(f"Reproducible (Val): {result2_val['metrics'] == results['Validation']['metrics']}")
    print(f"Reproducible (Held): {result2_held['metrics'] == results['Held-out']['metrics']}")
    print(f"Overall reproducible: {repro_match}")

    # 7. Save audit results
    audit_results = {
        "schema_version": "1.0.0",
        "generated_at": now_iso(),
        "dataset_integrity": {
            "total_cases": len(merged_cases),
            "unique_case_ids": len(set(all_ids)),
            "case_id_duplicates": id_dupes,
            "content_duplicates": content_dupes,
            "dev_ids": len(dev_ids),
            "val_ids": len(val_ids),
            "heldout_ids": len(held_ids),
            "dev_val_overlap": len(dev_ids & val_ids),
            "dev_heldout_overlap": len(dev_ids & held_ids),
            "val_heldout_overlap": len(val_ids & held_ids),
            "dev_val_family_overlap": sorted(dev_fams & val_fams),
            "dev_heldout_family_overlap": sorted(dev_fams & held_fams),
            "val_heldout_family_overlap": sorted(val_fams & held_fams),
            "confirmed_labels": confirmed,
            "provisional_labels": provisional,
        },
        "independent_evaluation": {
            name: result["metrics"] for name, result in results.items()
        },
        "original_v6_evaluation": {
            name: original[name]["metrics"] for name in ["Development", "Validation", "Held-out"]
        },
        "comparison_match": {
            name: all(
                abs(original[name]["metrics"][k] - results[name]["metrics"][k]) < 1e-6
                for k in ["tp", "fp", "fn", "tn", "precision", "recall", "f1_score", "false_positive_rate"]
            )
            for name in ["Development", "Validation", "Held-out"]
        },
        "rule_quality": {
            "total_malicious_patterns": len(V6_CONFIG["malicious_patterns"]),
            "total_adaptive_rules": len(V6_CONFIG["adaptive_rules"]),
            "total_suspicious_patterns": len(V6_CONFIG["suspicious_patterns"]),
            "duplicate_patterns": len(rule_texts) - len(set(rule_texts)),
            "rules_containing_case_ids": case_ids_in_rules,
            "rules_containing_full_text": full_text_in_rules,
        },
        "reproducibility": {
            "dev_reproducible": result2_dev["metrics"] == results["Development"]["metrics"],
            "val_reproducible": result2_val["metrics"] == results["Validation"]["metrics"],
            "heldout_reproducible": result2_held["metrics"] == results["Held-out"]["metrics"],
            "overall_reproducible": repro_match,
        },
    }

    with open(os.path.join(AUDIT_DIR, "independent_metrics_recalculation.json"), "w", encoding="utf-8") as f:
        json.dump(audit_results, f, ensure_ascii=False, indent=2)
    print(f"\nAudit results saved to: {os.path.join(AUDIT_DIR, 'independent_metrics_recalculation.json')}")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
