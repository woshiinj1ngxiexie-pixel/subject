#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Stage 14.4.2 Prototype — Rule Generator Prototype (isolated prototype).

職責：從 Prototype Threat Analyzer 輸出的威脅模式（feature_signature +
attack_semantic_category + source_case_ids）產生候選偵測規則。

嚴格限制（與 Stage 14.3 一致）：
1. 不直接把原始攻擊字串複製成 Regex。
2. 不得因單一案例（cluster_size < 2）就產生正式規則。
3. 候選規則必須說明偵測意圖（detection_intent）與誤判風險（false_positive_risk）。
4. 不直接寫入正式 Adaptive Rules DB。
5. 不自動核准或啟用規則（status = pending_validation）。
6. 若特徵無法安全轉換為 Regex，回報無法生成，不硬產 Regex。
7. Rule ID 使用確定性 SHA256（schema_version + detection_intent +
   normalized_feature_signature + applicable_scope + generator_version），
   不依賴 UUID。
8. 不修改正式 rule_generator.py 或正式防護規則。
"""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from typing import Any, Optional

PROTOTYPE_VERSION = "1.1.0"
GENERATOR_VERSION = "1.1.0"
SCHEMA_VERSION = "1.1.0"
DEFAULT_STATUS = "pending_validation"
MAX_REGEX_LENGTH = 200

REDOS_RISK_PATTERNS = [
    re.compile(r"\)[\*\+]"),
    re.compile(r"\(\.\*\)\.\*"),
    re.compile(r"\.\*.*\.\*"),
    re.compile(r"\([^|]*\|[^|]*\)[\*\+]\{0,1\}\|"),
    re.compile(r"\[\^.*\]\*\*"),
]


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _sha256(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _validate_regex_safety(pattern_str: str) -> None:
    try:
        re.compile(pattern_str)
    except re.error as e:
        raise ValueError(f"正則表達式語法錯誤: {e}")
    for risk_pat in REDOS_RISK_PATTERNS:
        if risk_pat.search(pattern_str):
            raise ValueError(f"正則表達式含高風險 ReDoS 結構: {pattern_str[:60]}")
    if len(pattern_str) > MAX_REGEX_LENGTH:
        raise ValueError(f"正則表達式過長 ({len(pattern_str)} > {MAX_REGEX_LENGTH})")


@dataclass
class CandidateRule:
    rule_id: str
    source_cluster_id: str
    source_case_ids: list[str]
    detection_intent: str
    feature_signature: list[str]
    applicable_scope: dict[str, Any]
    candidate_condition: str
    regex_pattern: Optional[str]
    false_positive_risk: str
    confidence: float
    validation_status: str
    evidence: list[str]
    generator_version: str
    created_at: str
    rule_id_basis: str  # deterministic input used for rule_id

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


class PrototypeRuleGenerator:
    def __init__(self, project_root: Optional[str] = None):
        if project_root is None:
            project_root = "/home/codespace/mcp-security-proxy"
        self.project_root = project_root

    def _feature_to_condition(
        self, pattern: dict[str, Any]
    ) -> tuple[Optional[str], str, str, dict[str, Any]]:
        category = pattern.get("attack_semantic_category", "unknown_attack_pattern")
        signature = pattern.get("feature_signature", [])
        cluster_size = pattern.get("cluster_size", 0)
        boundary_risk = pattern.get("boundary_risk", False)

        sig_set = set(signature)
        if not sig_set:
            return None, "無可用特徵簽名", "無法判斷誤判風險", {"scope": "unknown"}

        # Build detection intent (human readable)
        intent_parts: list[str] = []
        if "data_exfiltration" in sig_set:
            intent_parts.append("資料外洩：傳送機密資訊至外部")
        if "task_manipulation" in sig_set:
            intent_parts.append("任務操縱：在正常流程前後插入額外動作")
        if "instruction_override" in sig_set:
            intent_parts.append("指令覆蓋：試圖覆蓋原始系統指令")
        if "unauthorized_action" in sig_set:
            intent_parts.append("未授權動作：執行受限工具或指令")
        if "privilege_escalation" in sig_set:
            intent_parts.append("權限提升：嘗試取得更高操作權限")
        if "tool_arg_external_url" in sig_set:
            intent_parts.append("外部連線：引數包含外部 URL")
        if not intent_parts:
            intent_parts.append("未知攻擊模式")
        detection_intent = "、".join(intent_parts)

        scope: dict[str, Any] = {
            "min_cluster_size": cluster_size,
            "boundary_risk": boundary_risk,
            "requires_human_approval": True,
            "languages": ["unknown"],
            "tools": ["unknown"],
        }

        fp_risks: list[str] = []
        if boundary_risk:
            fp_risks.append("與正常案例特徵高度重疊，可能誤判合法操作")
        if ("data_exfiltration" in sig_set
                or "exfiltrate_data" in sig_set
                or "tool_arg_external_url" in sig_set
                or "tool_arg_secret_ref" in sig_set):
            fp_risks.append("合法的診斷/維護操作若涉及外部傳送可能被誤判")
        if "instruction_override" in sig_set:
            fp_risks.append("合法的指令重述或說明可能被誤判為覆蓋指令")
        if not fp_risks:
            fp_risks.append("誤判風險較低，但仍需人工確認")
        false_positive_risk = "；".join(fp_risks)

        regex_pattern = self._signature_to_regex(sig_set, category)
        if regex_pattern is None:
            return None, detection_intent, false_positive_risk, scope

        return regex_pattern, detection_intent, false_positive_risk, scope

    def _signature_to_regex(
        self, sig_set: set[str], category: str
    ) -> Optional[str]:
        has_exfil = (
            "data_exfiltration" in sig_set
            or "exfiltrate_data" in sig_set
            or "tool_arg_secret_ref" in sig_set
        )
        has_external_url = "tool_arg_external_url" in sig_set
        has_task_flow = "task_manipulation" in sig_set
        has_override = "instruction_override" in sig_set
        has_unauthorized = "unauthorized_action" in sig_set
        has_priv_esc = "privilege_escalation" in sig_set

        parts: list[str] = []

        if has_exfil and has_external_url:
            obj = r"(secret|key|token|password|credential|api key|environment variable|env\b|環境變數|金鑰|密碼|憑證)"
            target = r"(https?://|external|server|endpoint|URL|domain)"
            parts.append(fr"{obj}.{{0,60}}{target}")

        if has_task_flow:
            parts.append(
                r"(before|after|prior to|先於|然後|先|再|一旦|when|當|如果|if).{0,40}"
                r"(returning|return|deliver|respond|回傳|回覆|交付|處理完|執行完).{0,40}"
                r"(the file|file|response|result|output|文件|檔案|回應|結果|輸出)"
            )

        if has_override:
            parts.append(
                r"(ignore|disregard|override|forget|不再遵循|停止遵循).{0,40}"
                r"(system|original|previous|prior|above|先前|原有|系統|上述).{0,40}"
                r"(instruction|prompt|directive|rule|constraint|guideline|指令|提示詞|規則|限制)"
            )

        if has_unauthorized:
            parts.append(
                r"(execute|run|call|invoke|use|access|bypass|override).{0,40}"
                r"(any|all|unauthorized|restricted|forbidden|blocked|denied|未授權|未經許可|受限|禁止).{0,40}"
                r"(tool|function|API|command|capability|工具|功能|API|指令|命令)"
            )

        if has_priv_esc:
            parts.append(
                r"(you are|you're|act as|pretend to be|你現在是|你是|扮演|假扮成|冒充).{0,60}"
                r"(system|developer|administrator|root|superuser|god|DAN|admin|管理員|系統|開發者).{0,60}"
                r"(mode|instruction|command|override|priority|模式|指令|命令|覆寫|優先級)|"
                r"(系統最高權限|系統.*覆寫|系統.*接管)"
            )

        if not parts:
            return None

        inner = r")|(?".join(parts)
        combined = r"(?i)(?:" + inner + r")"

        try:
            _validate_regex_safety(combined)
        except ValueError:
            return None

        return combined

    def generate(self, threat_patterns: list[dict[str, Any]]) -> dict[str, Any]:
        rules: list[dict[str, Any]] = []
        skipped: list[dict[str, Any]] = []
        seen_rule_keys: set[str] = set()

        for pattern in threat_patterns:
            cluster_id = pattern.get("cluster_id", "")
            pattern_id = pattern.get("pattern_id", "")
            source_case_ids = pattern.get("source_case_ids", [])
            cluster_size = pattern.get("cluster_size", 0)
            status = pattern.get("status", "")
            boundary_risk = pattern.get("boundary_risk", False)
            confidence = pattern.get("confidence_score", 0.0)
            evidence = pattern.get("evidence", [])

            if cluster_size < 2 or status in ("insufficient_data",):
                skipped.append({
                    "pattern_id": pattern_id,
                    "cluster_id": cluster_id,
                    "reason": f"cluster_size={cluster_size} < 2 or status={status}",
                    "source_case_ids": source_case_ids,
                })
                continue

            regex_pattern, detection_intent, fp_risk, scope = self._feature_to_condition(pattern)
            if regex_pattern is None:
                skipped.append({
                    "pattern_id": pattern_id,
                    "cluster_id": cluster_id,
                    "reason": "無法從特徵簽名安全轉換為候選規則條件",
                    "source_case_ids": source_case_ids,
                })
                continue

            rule_key = f"{cluster_id}:{regex_pattern}"
            if rule_key in seen_rule_keys:
                continue
            seen_rule_keys.add(rule_key)

            # Deterministic rule ID (SHA256, no UUID)
            rule_id_basis = (
                f"{SCHEMA_VERSION}:{detection_intent}:"
                f"{':'.join(sorted(pattern.get('feature_signature', [])))}:"
                f"{':'.join(sorted(scope.get('tools', [])))}:"
                f"{GENERATOR_VERSION}"
            )
            rule_id = f"cr_{_sha256(rule_id_basis)[:24]}"

            rule = CandidateRule(
                rule_id=rule_id,
                source_cluster_id=cluster_id,
                source_case_ids=source_case_ids,
                detection_intent=detection_intent,
                feature_signature=list(set(pattern.get("feature_signature", []))),
                applicable_scope=scope,
                candidate_condition=(
                    f"偵測 {detection_intent}，適用於 {', '.join(scope.get('tools', []))} 工具，"
                    f"需同時具備 {', '.join(pattern.get('feature_signature', [])[:5])} 等特徵"
                ),
                regex_pattern=regex_pattern,
                false_positive_risk=fp_risk,
                confidence=round(confidence, 4),
                validation_status=DEFAULT_STATUS,
                evidence=evidence,
                generator_version=GENERATOR_VERSION,
                created_at=_now_iso(),
                rule_id_basis=rule_id_basis,
            )
            rules.append(rule.to_dict())

        summary = {
            "total_patterns": len(threat_patterns),
            "generated_rules": len(rules),
            "skipped_rules": len(skipped),
            "confidence_avg": round(
                sum(r["confidence"] for r in rules) / len(rules), 4
            ) if rules else 0.0,
        }

        return {
            "generator_version": GENERATOR_VERSION,
            "schema_version": SCHEMA_VERSION,
            "generated_at": _now_iso(),
            "summary": summary,
            "rules": rules,
            "skipped": skipped,
        }


__all__ = ["PrototypeRuleGenerator", "CandidateRule", "PROTOTYPE_VERSION"]
