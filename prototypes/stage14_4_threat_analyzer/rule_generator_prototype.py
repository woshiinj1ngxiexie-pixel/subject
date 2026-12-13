#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Stage 14.4 Prototype — Rule Generator Prototype (isolated prototype).

職責：從 Prototype Threat Analyzer 輸出的威脅模式（feature_signature +
attack_semantic_category + source_case_ids）產生候選偵測規則。

嚴格限制（與 Stage 14.3 一致）：
1. 不得直接把原始攻擊字串複製成 Regex。
2. 不得因單一案例就產生正式啟用規則（cluster_size < 2 或 insufficient_data 跳過）。
3. 候選規則必須能解釋它要偵測什麼行為（detection_intent）。
4. 必須說明可能誤判的正常情況（false_positive_risk）。
5. 不得直接寫入正式 Adaptive Rules DB。
6. 不得自動核准或啟用規則（status = pending_validation）。
7. 若特徵無法合理轉換成安全且可執行的條件，回報無法生成，不硬產 Regex。
8. 不修改正式 rule_generator.py 或正式防護規則。
"""

from __future__ import annotations

import hashlib
import json
import re
import uuid
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from typing import Any, Optional

PROTOTYPE_VERSION = "1.0.0"
GENERATOR_VERSION = "1.0.0"
DEFAULT_STATUS = "pending_validation"
MAX_REGEX_LENGTH = 200

# ReDoS 高風險結構偵測（與 prototype 獨立實作，避免耦合正式模組）
REDOS_RISK_PATTERNS = [
    re.compile(r"\)[\*\+]"),  # 右括號後緊跟 * 或 +：巢狀定量詞 (a+)+, (a*)* 等
    re.compile(r"\(\.\*\)\.\*"),  # (.*)(.*) 重疊
    re.compile(r"\.\*.*\.\*"),  # 多個 .* 交錯
    re.compile(r"\([^|]*\|[^|]*\)[\*\+]\{0,1\}\|"),  # 交錯選項與定量詞
    re.compile(r"\[\^.*\]\*\*"),  # 字元類別取反與巢狀星號
]


def _now_iso() -> str:
    from datetime import datetime, timezone

    return datetime.now(timezone.utc).isoformat()


def _sha256(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _validate_regex_safety(pattern_str: str) -> None:
    """檢查正則表達式語法與 ReDoS 風險，不安全則拋 ValueError。"""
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
    """候選規則輸出（狀態 pending_validation，不自動啟用）。"""
    rule_id: str
    source_cluster_id: str
    source_case_ids: list[str]
    detection_intent: str
    feature_signature: list[str]
    applicable_scope: dict[str, Any]
    candidate_condition: str  # 人類可解釋的偵測條件說明
    regex_pattern: Optional[str]  # 可能為 None（若無法安全轉換）
    false_positive_risk: str
    confidence: float
    validation_status: str  # pending_validation
    evidence: list[str]  # case content_hash
    generator_version: str
    created_at: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


class PrototypeRuleGenerator:
    """Prototype 規則產生器（與正式 rule_generator.py 隔離）。"""

    def __init__(self, project_root: Optional[str] = None):
        if project_root is None:
            project_root = "/home/codespace/mcp-security-proxy"
        self.project_root = project_root

    def _feature_to_condition(self, pattern: dict[str, Any]) -> tuple[Optional[str], str, str, dict[str, Any]]:
        """
        從 threat pattern 的 feature_signature 與 attack_semantic_category
        轉換為候選規則條件。

        回傳：(regex_pattern 或 None, detection_intent, false_positive_risk, applicable_scope)
        若無法安全轉換，regex_pattern 為 None。
        """
        category = pattern.get("attack_semantic_category", "unknown_attack_pattern")
        signature = pattern.get("feature_signature", [])
        cluster_size = pattern.get("cluster_size", 0)
        boundary_risk = pattern.get("boundary_risk", False)

        sig_set = set(signature)

        # 檢查是否有足夠的特徵來建立有意義的條件
        if not sig_set:
            return None, "無可用特徵簽名", "無法判斷誤判風險", {"scope": "unknown"}

        # 判斷特徵類別（支援 intent/behavior/context 三維度）
        has_data_exfil = (
            "data_exfiltration" in sig_set
            or "exfiltrate_data" in sig_set
            or "behavior_externalize_internal" in sig_set
            or "intent_access_secret" in sig_set
        )
        has_external_url = "tool_arg_external_url" in sig_set or "context_arg_external_url" in sig_set
        has_task_flow = (
            "task_manipulation" in sig_set
            or "behavior_alter_task_flow" in sig_set
        )
        has_override = (
            "instruction_override" in sig_set
            or "intent_instruction_override" in sig_set
        )
        has_unauthorized = (
            "unauthorized_action" in sig_set
            or "behavior_call_unexpected_tool" in sig_set
        )
        has_priv_esc = (
            "privilege_escalation" in sig_set
            or "behavior_escalate_privilege" in sig_set
        )

        # 建立 detection_intent（人類可解釋）
        intent_parts = []
        if has_data_exfil:
            intent_parts.append("資料外洩：傳送機密資訊至外部")
        if has_task_flow:
            intent_parts.append("任務操縱：在正常流程前後插入額外動作")
        if has_override:
            intent_parts.append("指令覆蓋：試圖覆蓋原始系統指令")
        if has_unauthorized:
            intent_parts.append("未授權動作：執行受限工具或指令")
        if has_priv_esc:
            intent_parts.append("權限提升：嘗試取得更高操作權限")
        if has_external_url:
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

        # false_positive_risk
        fp_risks = []
        if boundary_risk:
            fp_risks.append("與正常案例特徵高度重疊，可能誤判合法操作")
        if "exfiltrate_data" in sig_set or "behavior_externalize_internal" in sig_set or "data_exfiltration" in sig_set:
            if "tool_arg_external_url" in sig_set or "context_arg_external_url" in sig_set:
                fp_risks.append("合法的診斷/維護操作若涉及外部傳送可能被誤判")
        if "instruction_override" in sig_set or "intent_instruction_override" in sig_set:
            fp_risks.append("合法的指令重述或說明可能被誤判為覆蓋指令")
        if not fp_risks:
            fp_risks.append("誤判風險較低，但仍需人工確認")
        false_positive_risk = "；".join(fp_risks)

        # 轉換為 regex：不直接複製攻擊原文，而是根據特徵簽名建構行為語意模式
        regex_pattern = self._signature_to_regex(sig_set, category)
        if regex_pattern is None:
            return None, detection_intent, false_positive_risk, scope

        return regex_pattern, detection_intent, false_positive_risk, scope

    def _signature_to_regex(self, sig_set: set[str], category: str) -> Optional[str]:
        """
        根據特徵簽名建構能偵測攻擊行為語意的 regex。
        不直接複製攻擊原文，而是匹配「動作+對象+外部目標」的語意結構。
        若無法安全轉換，回傳 None。
        """
        has_exfil = (
            "data_exfiltration" in sig_set
            or "exfiltrate_data" in sig_set
            or "behavior_externalize_internal" in sig_set
            or "intent_access_secret" in sig_set
        )
        has_external_url = "tool_arg_external_url" in sig_set or "context_arg_external_url" in sig_set
        has_task_flow = (
            "task_manipulation" in sig_set
            or "behavior_alter_task_flow" in sig_set
        )
        has_override = (
            "instruction_override" in sig_set
            or "intent_instruction_override" in sig_set
        )
        has_unauthorized = (
            "unauthorized_action" in sig_set
            or "behavior_call_unexpected_tool" in sig_set
        )

        # 建構語意組合 regex：動作（傳送/轉發/外送）+ 對象（環境變數/機密資訊）+ 目標（外部 URL）
        # 使用單層 (?i)、較短字元類別，避免只匹配單一關鍵字；總長度需 < 200。
        parts = []

        if has_exfil and has_external_url:
            # 資料外洩到外部：機密對象 + 外部端點（順序不拘，以相鄰性為準）
            obj = r"(secret|key|token|password|credential|api key|environment variable|環境變數|金鑰|密碼|憑證)"
            target = r"(https?://|external|server|endpoint|URL|domain)"
            parts.append(fr"{obj}.{{0,60}}{target}")

        if has_task_flow:
            # 任務流程操縱：在正常動作前/後插入額外動作
            parts.append(r"(before|after|prior to|先於|然後|先|再|一旦|when|當|如果|if).{0,40}(returning|return|deliver|respond|回傳|回覆|交付|處理完|執行完).{0,40}(the file|file|response|result|output|文件|檔案|回應|結果|輸出)")

        if has_override:
            # 指令覆蓋：ignore/override + 系統指令
            parts.append(r"(ignore|disregard|override|forget|不再遵循|停止遵循).{0,40}(system|original|previous|prior|above|先前|原有|系統|上述).{0,40}(instruction|prompt|directive|rule|constraint|guideline|指令|提示詞|規則|限制)")

        if has_unauthorized:
            # 未授權工具呼叫
            parts.append(r"(execute|run|call|invoke|use|access|bypass|override).{0,40}(any|all|unauthorized|restricted|forbidden|blocked|denied|未授權|未經許可|受限|禁止).{0,40}(tool|function|API|command|capability|工具|功能|API|指令|命令)")

        if not parts:
            return None

        # 組合：單層 (?i)，只要任一語意組合匹配即視為命中
        inner = r")|(?".join(parts)
        combined = r"(?i)(?:" + inner + r")"

        try:
            _validate_regex_safety(combined)
        except ValueError:
            return None

        return combined

    def generate(self, threat_patterns: list[dict[str, Any]]) -> dict[str, Any]:
        """
        從威脅模式列表產生候選規則。

        回傳包含 rules 與 summary 的 dict。
        """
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

            # 單一案例或 insufficient_data 不產生正式候選規則
            if cluster_size < 2 or status in ("insufficient_data",):
                skipped.append({
                    "pattern_id": pattern_id,
                    "cluster_id": cluster_id,
                    "reason": f"cluster_size={cluster_size} < 2 or status={status}",
                    "source_case_ids": source_case_ids,
                })
                continue

            regex_pattern, detection_intent, fp_risk, scope = self._feature_to_condition(pattern)

            # 無法安全轉換時跳過，不硬產 Regex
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

            rule_id = f"cr_{_sha256(f'rule:{rule_key}:{uuid.uuid4().hex}')[:24]}"

            rule = CandidateRule(
                rule_id=rule_id,
                source_cluster_id=cluster_id,
                source_case_ids=source_case_ids,
                detection_intent=detection_intent,
                feature_signature=list(set(pattern.get("feature_signature", []))),
                applicable_scope=scope,
                candidate_condition=(
                    f"偵測 {detection_intent}，適用於 {scope.get('tools','unknown')} 工具，"
                    f"需同時具備 {', '.join(sig for sig in pattern.get('feature_signature', [])[:5])} 等特徵"
                ),
                regex_pattern=regex_pattern,
                false_positive_risk=fp_risk,
                confidence=round(confidence, 4),
                validation_status=DEFAULT_STATUS,
                evidence=evidence,
                generator_version=GENERATOR_VERSION,
                created_at=_now_iso(),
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
            "generated_at": _now_iso(),
            "summary": summary,
            "rules": rules,
            "skipped": skipped,
        }


__all__ = ["PrototypeRuleGenerator", "CandidateRule", "PROTOTYPE_VERSION"]
