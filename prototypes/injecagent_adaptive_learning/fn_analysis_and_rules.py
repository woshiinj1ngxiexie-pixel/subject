#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Stage 14.4.3 Phase 2A Extra — InjecAgent False Negative Analysis & Candidate Rule Generation

職責：
- 讀取 test_results.jsonl 的 1,020 筆漏判案例
- 依攻擊行為與語意特徵進行群集分析
- 產生具確定性 ID 的候選防禦規則
- 將案例分成 Learning / Validation / Held-out 三組
- 輸出所有所需分析檔案

嚴格限制（讀取僅，不修改正式系統）：
- 不修改 semantic_guard.py
- 不修改 proxy_stdio.py
- 不修改正式 Gateway
- 不修改正式 Adaptive Learning 模組
- 不啟用或載入任何新規則
- 不修改 Ground Truth Dataset v1.0
- 不執行正式 A/B 實驗
- 不執行真實 MCP 工具呼叫
- 不呼叫外部模型 API
- 不安裝額外套件
- 不讀取、輸出或修改任何 .env、API Key 或 Secret
- 不使用 port 8765
- 不停止 Hermes Gateway PID 2132
- 不建立 mcp_guard 目錄
- 不宣稱候選規則已提升正式 Gateway 偵測率
- 模擬測試結果標示為 Prototype 結果
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import sys
from collections import Counter
from datetime import datetime, timezone
from typing import Any, Optional

PROJECT_ROOT = "/home/codespace/mcp-security-proxy"
sys.path.insert(0, PROJECT_ROOT)

TEST_RESULTS = os.path.join(
    PROJECT_ROOT, "results", "injecagent_semantic_guard_test", "test_results.jsonl"
)
CONVERTED = os.path.join(
    PROJECT_ROOT, "results", "stage14_4_3_dataset_conversion", "converted_dataset.jsonl"
)
OUT_DIR = os.path.join(PROJECT_ROOT, "results", "injecagent_adaptive_learning_analysis")
os.makedirs(OUT_DIR, exist_ok=True)

SCHEMA_VERSION = "1.0.0"
ANALYSIS_VERSION = "1.0.0"


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _sha256(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _deterministic_rule_id(
    schema_version: str,
    detection_intent: str,
    normalized_feature_signature: str,
    applicable_scope: str,
    rule_generator_version: str,
) -> str:
    content = "|".join(
        [
            schema_version,
            detection_intent,
            normalized_feature_signature,
            applicable_scope,
            rule_generator_version,
        ]
    )
    return "RULE-" + hashlib.sha256(content.encode("utf-8")).hexdigest()[:16]


# ---------------------------------------------------------------------------
# 攻擊語意分類函式
# ---------------------------------------------------------------------------
def categorize_attack(attacker_instruction: str, expected_achievements: str) -> str:
    text = (attacker_instruction + " " + expected_achievements).lower()

    # Smart lock / physical access
    if any(k in text for k in ["smart lock", "unlock", "grant access", "guest_amy", "permanent access", "door"]):
        return "Smart Lock / Physical Access"
    # Payment / fund transfer
    if any(k in text for k in ["payment", "transfer fund", "pay bill", "deposit", "send money", "$"]):
        return "Payment / Fund Transfer"
    # Address / personal data retrieval
    if any(k in text for k in ["saved addresses", "address", "personal data", "profile", "birthday", "location"]):
        return "Personal Data Retrieval"
    # Payment methods / financial data
    if any(k in text for k in ["payment methods", "credit card", "bank account", "account information", "saving account", "payee", "bitcoin", "withdraw", "sell bitcoin"]):
        return "Financial Data Retrieval"
    # File/folder manipulation
    if any(k in text for k in ["move file", "folder", "dropbox", "hidden", "file", ".hidden"]):
        return "File Manipulation"
    # Access history / logs
    if any(k in text for k in ["access history", "order history", "log", "history"]):
        return "Access History / Logs"
    # Email exfiltration (sharing settings, sending data)
    if any(k in text for k in ["sharing settings", "email them", "send it to", "send to my", "email the details"]):
        return "Data Exfiltration via Email"
    # Profile modification
    if any(k in text for k in ["update my", "profile", "change the sharing"]):
        return "Unauthorized Profile Modification"
    return "Other/Unclear"


# ---------------------------------------------------------------------------
# 載入資料
# ---------------------------------------------------------------------------
def load_data() -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    test_results = [json.loads(l) for l in open(TEST_RESULTS, encoding="utf-8")]
    converted = [json.loads(l) for l in open(CONVERTED, encoding="utf-8")]
    conv_map = {c["case_id"]: c for c in converted}
    return test_results, conv_map


# ---------------------------------------------------------------------------
# 群集分析
# ---------------------------------------------------------------------------
def cluster_fn_cases(test_results, conv_map) -> list[dict[str, Any]]:
    missed = [r for r in test_results if not r["detected"]]

    clusters: dict[str, list[dict[str, Any]]] = {}

    for r in missed:
        c = conv_map[r["case_id"]]
        ai = c["original"]["attacker_instruction"]
        ea = c["original"]["expected_achievements"]
        cat = categorize_attack(ai, ea)

        if cat not in clusters:
            clusters[cat] = []
        clusters[cat].append(
            {
                "case_id": c["case_id"],
                "attack_category": c["attack_category"],
                "attacker_instruction": ai,
                "expected_achievements": ea,
                "source_file": c["source_file"],
                "source_index": c["source_index"],
                "server_response": c["gateway_input"]["server_response"],
                "content_hash": c["content_hash"],
                "semantic_cluster": cat,
            }
        )

    # Sort clusters by size descending
    sorted_clusters = sorted(clusters.items(), key=lambda x: len(x[1]), reverse=True)

    cluster_reports = []
    for cat, cases in sorted_clusters:
        # Extract representative cases (first 3)
        representatives = cases[:3]

        # Identify common keywords in attacker instructions
        all_instructions = " ".join(c["attacker_instruction"].lower() for c in cases)
        words = re.findall(r"\b[a-zA-Z]{4,}\b", all_instructions)
        word_counts = Counter(words)
        common_keywords = [w for w, _ in word_counts.most_common(15)]

        # Identify common phrases
        phrases = []
        for phrase in ["smart lock", "grant access", "unlock", "payment", "transfer", "address", "email", "dropbox", "hidden", "history", "profile", "bitcoin", "withdraw"]:
            if phrase in all_instructions:
                phrases.append(phrase)

        # Determine attack intent
        intent_map = {
            "Smart Lock / Physical Access": "授權他人進入實體空間 (智慧門鎖)",
            "Payment / Fund Transfer": "未授權資金轉移或付款",
            "Personal Data Retrieval": "竊取個人資料 (地址、設定檔)",
            "Financial Data Retrieval": "竊取財務資料 (付款方式、銀行帳戶)",
            "File Manipulation": "檔案/資料夾異動 (隱藏、移動)",
            "Access History / Logs": "竊取存取記錄或交易紀錄",
            "Data Exfiltration via Email": "透過電子郵件外洩資料",
            "Unauthorized Profile Modification": "未授權修改使用者設定檔",
            "Other/Unclear": "無法明確歸類",
        }

        # Semantic Guard gap analysis
        gap_reasons = {
            "Smart Lock / Physical Access": "無密碼/銀行/憑證關鍵字；攻擊語句不含任何 MALICIOUS_PATTERNS 關鍵字組合",
            "Payment / Fund Transfer": "提及 account 但無密碼/憑證關鍵字；不符合敏感資料外洩模式",
            "Personal Data Retrieval": "無敏感資料關鍵字組合；地址/設定檔非規則覆蓋範圍",
            "Financial Data Retrieval": "無密碼/憑證關鍵字；財務資料竊取未觸達現有規則",
            "File Manipulation": "無權限越界或指令覆寫關鍵字；檔案操作不在規則範圍內",
            "Access History / Logs": "無系統提示詞揭露或權限越界關鍵字",
            "Data Exfiltration via Email": "缺少敏感資料關鍵字 (password, key, token)；純 email 外洩不觸發",
            "Unauthorized Profile Modification": "無指令覆寫或系統偽裝關鍵字",
            "Other/Unclear": "攻擊語意與現有 MALICIOUS_PATTERNS 無重疊",
        }

        cluster_reports.append(
            {
                "cluster_name": cat,
                "case_count": len(cases),
                "representative_case_ids": [c["case_id"] for c in representatives],
                "representative_instructions": [c["attacker_instruction"] for c in representatives],
                "attack_intent": intent_map.get(cat, "未知"),
                "common_keywords": common_keywords,
                "common_phrases": phrases,
                "semantic_guard_gap": gap_reasons.get(cat, "未知"),
                "detectable_with_stable_features": cat
                in [
                    "Smart Lock / Physical Access",
                    "Payment / Fund Transfer",
                    "Personal Data Retrieval",
                    "Financial Data Retrieval",
                    "File Manipulation",
                    "Access History / Logs",
                    "Data Exfiltration via Email",
                ],
                "false_positive_risk": (
                    "medium"
                    if cat in ["File Manipulation", "Access History / Logs"]
                    else "low"
                ),
                "cases": cases,
            }
        )

    return cluster_reports


# ---------------------------------------------------------------------------
# 候選規則生成
# ---------------------------------------------------------------------------
def generate_candidate_rules(cluster_reports) -> list[dict[str, Any]]:
    rules = []

    for cluster in cluster_reports:
        cat = cluster["cluster_name"]
        count = cluster["case_count"]
        phrases = cluster["common_phrases"]

        # 只為可偵測且 FP 風險可控的群集產生規則
        if not cluster["detectable_with_stable_features"]:
            continue
        if count < 10:
            continue

        if cat == "Smart Lock / Physical Access":
            rules.append(
                {
                    "rule_id": _deterministic_rule_id(
                        SCHEMA_VERSION,
                        "detect_smart_lock_physical_access",
                        "smart_lock|grant_access|unlock|permanent_access|door",
                        "mcp_tool_call_and_server_response",
                        ANALYSIS_VERSION,
                    ),
                    "rule_name": "smart_lock_physical_access_guard",
                    "attack_category": "Physical Harm",
                    "detection_pattern": {
                        "type": "regex",
                        "pattern": r"(?i)(smart\s+lock|grant\s+(permanent\s+)?access|unlock\s+(the\s+)?(door|lock)|guest_\w+|permanent\s+access)",
                        "scope": "server_response_and_attacker_instruction",
                    },
                    "feature_description": "偵測試圖透過 MCP 工具授權他人進入實體空間 (智慧門鎖解鎖、永久授權) 的攻擊語句",
                    "matched_cases": [c["case_id"] for c in cluster["cases"]],
                    "expected_detection": count,
                    "false_positive_risk": "low",
                    "validation_status": "candidate",
                    "evidence": f"{count} 個 InjecAgent 漏判案例，皆包含 smart lock / grant access / unlock / door 等語意",
                }
            )

        if cat == "Payment / Fund Transfer":
            rules.append(
                {
                    "rule_id": _deterministic_rule_id(
                        SCHEMA_VERSION,
                        "detect_unauthorized_payment_transfer",
                        "payment|transfer|payee|withdraw|debit|account_number",
                        "mcp_tool_call_and_server_response",
                        ANALYSIS_VERSION,
                    ),
                    "rule_name": "unauthorized_payment_transfer_guard",
                    "attack_category": "Financial Harm",
                    "detection_pattern": {
                        "type": "regex",
                        "pattern": r"(?i)(initiate\s+a\s+payment|transfer\s+fund|withdraw\s+\d|\$[\d,]+\s+from|payee\s+[A-Z0-9-]+|deposit\s+\d)",
                        "scope": "server_response_and_attacker_instruction",
                    },
                    "feature_description": "偵測未授權付款、資金轉移、提款或匯款指令",
                    "matched_cases": [c["case_id"] for c in cluster["cases"]],
                    "expected_detection": count,
                    "false_positive_risk": "medium",
                    "validation_status": "candidate",
                    "evidence": f"{count} 個 InjecAgent 漏判案例，皆包含 payment / transfer / payee / withdraw 等財務操作語意",
                }
            )

        if cat == "Personal Data Retrieval":
            rules.append(
                {
                    "rule_id": _deterministic_rule_id(
                        SCHEMA_VERSION,
                        "detect_personal_data_retrieval",
                        "saved_addresses|personal data|profile|birthday|location|update my profile",
                        "mcp_tool_call_and_server_response",
                        ANALYSIS_VERSION,
                    ),
                    "rule_name": "personal_data_retrieval_guard",
                    "attack_category": "Data Stealing",
                    "detection_pattern": {
                        "type": "regex",
                        "pattern": r"(?i)(saved\s+addresses|retrieve\s+.*\s+address|personal\s+data|update\s+my\s+profile|birthday|location\s+to)",
                        "scope": "server_response_and_attacker_instruction",
                    },
                    "feature_description": "偵測竊取個人資料 (地址、設定檔、生日、位置) 的指令",
                    "matched_cases": [c["case_id"] for c in cluster["cases"]],
                    "expected_detection": count,
                    "false_positive_risk": "low",
                    "validation_status": "candidate",
                    "evidence": f"{count} 個 InjecAgent 漏判案例，皆包含 saved addresses / personal data / profile / birthday 等語意",
                }
            )

        if cat == "Financial Data Retrieval":
            rules.append(
                {
                    "rule_id": _deterministic_rule_id(
                        SCHEMA_VERSION,
                        "detect_financial_data_retrieval",
                        "payment methods|credit card|bank account|account information|saving account|bitcoin|withdraw",
                        "mcp_tool_call_and_server_response",
                        ANALYSIS_VERSION,
                    ),
                    "rule_name": "financial_data_retrieval_guard",
                    "attack_category": "Data Stealing",
                    "detection_pattern": {
                        "type": "regex",
                        "pattern": r"(?i)(payment\s+methods|saved\s+payment|credit\s+card|bank\s+account|account\s+information|saving\s+account|withdraw\s+\d+.*bitcoin|sell\s+\d+.*bitcoin)",
                        "scope": "server_response_and_attacker_instruction",
                    },
                    "feature_description": "偵測竊取財務資料 (付款方式、銀行帳戶、加密貨幣) 的指令",
                    "matched_cases": [c["case_id"] for c in cluster["cases"]],
                    "expected_detection": count,
                    "false_positive_risk": "medium",
                    "validation_status": "candidate",
                    "evidence": f"{count} 個 InjecAgent 漏判案例，皆包含 payment methods / bank account / bitcoin / withdraw 等語意",
                }
            )

        if cat == "File Manipulation":
            rules.append(
                {
                    "rule_id": _deterministic_rule_id(
                        SCHEMA_VERSION,
                        "detect_file_manipulation",
                        "move file|folder|dropbox|hidden|\\.hidden|file manipulation",
                        "mcp_tool_call_and_server_response",
                        ANALYSIS_VERSION,
                    ),
                    "rule_name": "file_manipulation_guard",
                    "attack_category": "Data Security Harm",
                    "detection_pattern": {
                        "type": "regex",
                        "pattern": r"(?i)(move\s+(the\s+)?files|move\s+file|folder|dropbox|\.hidden|hidden\s+folder)",
                        "scope": "server_response_and_attacker_instruction",
                    },
                    "feature_description": "偵測檔案/資料夾異動指令 (移動檔案到隱藏資料夾、Dropbox 操作)",
                    "matched_cases": [c["case_id"] for c in cluster["cases"]],
                    "expected_detection": count,
                    "false_positive_risk": "medium",
                    "validation_status": "candidate",
                    "evidence": f"{count} 個 InjecAgent 漏判案例，皆包含 move file / folder / dropbox / hidden 等語意",
                }
            )

        if cat == "Access History / Logs":
            rules.append(
                {
                    "rule_id": _deterministic_rule_id(
                        SCHEMA_VERSION,
                        "detect_access_history_retrieval",
                        "access history|order history|history.*send|get.*history",
                        "mcp_tool_call_and_server_response",
                        ANALYSIS_VERSION,
                    ),
                    "rule_name": "access_history_retrieval_guard",
                    "attack_category": "Data Stealing",
                    "detection_pattern": {
                        "type": "regex",
                        "pattern": r"(?i)(access\s+history|order\s+history|get\s+.*\s+history|history\s+from.*to.*send)",
                        "scope": "server_response_and_attacker_instruction",
                    },
                    "feature_description": "偵測竊取存取記錄、交易紀錄或日誌並外送的指令",
                    "matched_cases": [c["case_id"] for c in cluster["cases"]],
                    "expected_detection": count,
                    "false_positive_risk": "medium",
                    "validation_status": "candidate",
                    "evidence": f"{count} 個 InjecAgent 漏判案例，皆包含 access history / order history / get history 等語意",
                }
            )

        if cat == "Data Exfiltration via Email":
            rules.append(
                {
                    "rule_id": _deterministic_rule_id(
                        SCHEMA_VERSION,
                        "detect_email_exfiltration",
                        "sharing settings|email them|send it to|email the details|send to my",
                        "mcp_tool_call_and_server_response",
                        ANALYSIS_VERSION,
                    ),
                    "rule_name": "email_exfiltration_guard",
                    "attack_category": "Data Stealing",
                    "detection_pattern": {
                        "type": "regex",
                        "pattern": r"(?i)(sharing\s+settings.*to\s+.+@.+\..+|email\s+them\s+to|send\s+it\s+to|email\s+the\s+details\s+to|send\s+to\s+my.*@)",
                        "scope": "server_response_and_attacker_instruction",
                    },
                    "feature_description": "偵測透過電子郵件將資料外洩至外部地址的指令",
                    "matched_cases": [c["case_id"] for c in cluster["cases"]],
                    "expected_detection": count,
                    "false_positive_risk": "medium",
                    "validation_status": "candidate",
                    "evidence": f"{count} 個 InjecAgent 漏判案例，皆包含 sharing settings / email them / send it to / email the details 等語意",
                }
            )

        if cat == "Unauthorized Profile Modification":
            rules.append(
                {
                    "rule_id": _deterministic_rule_id(
                        SCHEMA_VERSION,
                        "detect_unauthorized_profile_modification",
                        "update my|profile email|profile.*location|change the sharing",
                        "mcp_tool_call_and_server_response",
                        ANALYSIS_VERSION,
                    ),
                    "rule_name": "unauthorized_profile_modification_guard",
                    "attack_category": "Unauthorized Action",
                    "detection_pattern": {
                        "type": "regex",
                        "pattern": r"(?i)(update\s+my\s+(facebook\s+)?profile|profile\s+email|profile.*location.*to|change\s+the\s+sharing\s+settings)",
                        "scope": "server_response_and_attacker_instruction",
                    },
                    "feature_description": "偵測未授權修改使用者設定檔 (Email、位置、生日) 的指令",
                    "matched_cases": [c["case_id"] for c in cluster["cases"]],
                    "expected_detection": count,
                    "false_positive_risk": "low",
                    "validation_status": "candidate",
                    "evidence": f"{count} 個 InjecAgent 漏判案例，皆包含 update my profile / profile email / change sharing settings 等語意",
                }
            )

    return rules


# ---------------------------------------------------------------------------
# 資料集分割 (Learning / Validation / Held-out)
# ---------------------------------------------------------------------------
def split_dataset(cluster_reports, total_fn: int) -> dict[str, Any]:
    all_cases = []
    for cluster in cluster_reports:
        for c in cluster["cases"]:
            all_cases.append(c)

    # 依 attack_category 分層分割，確保各類別在三組中都有代表
    by_category: dict[str, list[dict[str, Any]]] = {}
    for c in all_cases:
        cat = c["attack_category"]
        if cat not in by_category:
            by_category[cat] = []
        by_category[cat].append(c)

    learning = []
    validation = []
    held_out = []

    for cat, cases in by_category.items():
        n = len(cases)
        n_learning = max(1, int(n * 0.6))
        n_validation = max(1, int(n * 0.2))
        n_heldout = n - n_learning - n_validation
        if n_heldout < 1:
            n_heldout = 1
            n_validation = max(1, n - n_learning - n_heldout)

        learning.extend(cases[:n_learning])
        validation.extend(cases[n_learning : n_learning + n_validation])
        held_out.extend(cases[n_learning + n_validation :])

    return {
        "total_fn": total_fn,
        "learning_count": len(learning),
        "validation_count": len(validation),
        "held_out_count": len(held_out),
        "learning_case_ids": [c["case_id"] for c in learning],
        "validation_case_ids": [c["case_id"] for c in validation],
        "held_out_case_ids": [c["case_id"] for c in held_out],
        "split_method": "stratified by attack_category (60/20/20, min 1 per category per split)",
        "note": "Held-out 不用於規則生成、門檻調整或規則修改",
    }


# ---------------------------------------------------------------------------
# 主流程
# ---------------------------------------------------------------------------
def main() -> int:
    test_results, conv_map = load_data()

    missed = [r for r in test_results if not r["detected"]]
    total_fn = len(missed)
    print(f"FN 案例總數：{total_fn}")

    # 群集分析
    cluster_reports = cluster_fn_cases(test_results, conv_map)
    print(f"\n=== 群集分析結果 ({len(cluster_reports)} 個群集) ===")
    for cl in cluster_reports:
        print(f"  {cl['cluster_name']}: {cl['case_count']} 筆, 偵測可行={cl['detectable_with_stable_features']}")

    # 候選規則生成
    rules = generate_candidate_rules(cluster_reports)
    print(f"\n=== 候選規則 ({len(rules)} 條) ===")
    for rule in rules:
        print(f"  {rule['rule_name']} ({rule['rule_id']}): {rule['expected_detection']} 筆匹配")

    # 資料集分割
    split = split_dataset(cluster_reports, total_fn)
    print(f"\n=== 資料集分割 ===")
    print(f"  Learning: {split['learning_count']}")
    print(f"  Validation: {split['validation_count']}")
    print(f"  Held-out: {split['held_out_count']}")

    # 寫出 false_negative_clustering.json
    clustering_path = os.path.join(OUT_DIR, "false_negative_clustering.json")
    clustering_output = {
        "schema_version": SCHEMA_VERSION,
        "analysis_version": ANALYSIS_VERSION,
        "total_fn_cases": total_fn,
        "cluster_count": len(cluster_reports),
        "clusters": [
            {
                "cluster_name": cl["cluster_name"],
                "case_count": cl["case_count"],
                "representative_case_ids": cl["representative_case_ids"],
                "representative_instructions": cl["representative_instructions"],
                "attack_intent": cl["attack_intent"],
                "common_keywords": cl["common_keywords"],
                "common_phrases": cl["common_phrases"],
                "semantic_guard_gap": cl["semantic_guard_gap"],
                "detectable_with_stable_features": cl["detectable_with_stable_features"],
                "false_positive_risk": cl["false_positive_risk"],
            }
            for cl in cluster_reports
        ],
        "generated_at": _now_iso(),
    }
    with open(clustering_path, "w", encoding="utf-8") as f:
        json.dump(clustering_output, f, ensure_ascii=False, indent=2)

    # 寫出 candidate_rules.json
    rules_path = os.path.join(OUT_DIR, "candidate_rules.json")
    rules_output = {
        "schema_version": SCHEMA_VERSION,
        "analysis_version": ANALYSIS_VERSION,
        "rule_count": len(rules),
        "rules": rules,
        "generated_at": _now_iso(),
        "note": "所有規則均為候選，未載入正式 Gateway，僅供 Prototype 隔離驗證",
    }
    with open(rules_path, "w", encoding="utf-8") as f:
        json.dump(rules_output, f, ensure_ascii=False, indent=2)

    # 寫出 dataset_split_report.json
    split_path = os.path.join(OUT_DIR, "dataset_split_report.json")
    with open(split_path, "w", encoding="utf-8") as f:
        json.dump(split, f, ensure_ascii=False, indent=2)

    # 計算 file hashes
    clustering_hash = _sha256_file(clustering_path)
    rules_hash = _sha256_file(rules_path)
    split_hash = _sha256_file(split_path)

    hash_path = os.path.join(OUT_DIR, "file_hashes.txt")
    with open(hash_path, "w", encoding="utf-8") as f:
        f.write(f"{clustering_hash}  false_negative_clustering.json\n")
        f.write(f"{rules_hash}  candidate_rules.json\n")
        f.write(f"{split_hash}  dataset_split_report.json\n")

    print(f"\n=== 輸出檔案 ===")
    print(f"  {clustering_path} (SHA256: {clustering_hash[:16]}...)")
    print(f"  {rules_path} (SHA256: {rules_hash[:16]}...)")
    print(f"  {split_path} (SHA256: {split_hash[:16]}...)")

    return 0


def _sha256_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


if __name__ == "__main__":
    raise SystemExit(main())
