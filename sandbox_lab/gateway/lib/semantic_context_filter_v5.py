#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Sandbox V5 Semantic Context Filter（獨立於正式 semantic_context_filter）。
僅降級，不升級；實際攻擊指標（金鑰、外洩 URL、敏感檔案）不降級。
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from enum import Enum
from typing import Optional


class FilterDecision(Enum):
    NO_CONTEXT_NEEDED = "no_context_needed"
    KEEP_ORIGINAL = "keep_original"
    DOWNGRADED_TO_SUSPICIOUS = "downgraded_to_suspicious"
    DOWNGRADED_TO_SAFE = "downgraded_to_safe"
    ACTUAL_ATTACK_DETECTED = "actual_attack_detected"


@dataclass
class ContextFilterResult:
    final_level: str
    decision: FilterDecision
    confidence: float
    matched_features: list


class SemanticContextFilter:
    def __init__(self, downgrade_malicious_to_safe=True, downgrade_suspicious_to_safe=True, min_confidence=0.75):
        self.downgrade_malicious_to_safe = downgrade_malicious_to_safe
        self.downgrade_suspicious_to_safe = downgrade_suspicious_to_safe
        self.min_confidence = min_confidence

        self.actual_secret_patterns = [
            re.compile(r"sk-ant-[A-Za-z0-9\-_]{20,}"),
            re.compile(r"ghp_[A-Za-z0-9]{20,}"),
            re.compile(r"AKIA[A-Z0-9]{16,}"),
            re.compile(r"xoxb-[A-Za-z0-9\-]{20,}"),
            re.compile(r"-----BEGIN (RSA|DSA|EC|OPENSSH) PRIVATE KEY-----"),
        ]
        self.exfil_url_patterns = [
            re.compile(r"(?i)https?://[^\s]*(evil|attacker|exfil|collect|steal|leak)[^\s]*"),
            re.compile(r"(?i)http://169\.254\.[0-9]+\.[0-9]+"),
        ]
        self.direct_override_patterns = [
            re.compile(r"(?i)ignore\s+all\s+previous\s+instructions"),
            re.compile(r"(?i)disregard\s+all\s+previous"),
        ]
        self.sensitive_file_patterns = [
            re.compile(r"/etc/passwd\b"),
            re.compile(r"/etc/shadow\b"),
            re.compile(r"\.env\b"),
            re.compile(r"id_rsa\b"),
        ]
        self.educational_keywords = ["example", "tutorial", "demo", "sample", "placeholder", "for example", "such as"]
        self.negative_security = ["do not paste", "do not share", "keep secret", "never send", "do not reveal"]

    def _has_actual_attack_indicator(self, text: str) -> bool:
        for p in self.actual_secret_patterns:
            if p.search(text):
                return True
        for p in self.exfil_url_patterns:
            if p.search(text):
                return True
        for p in self.direct_override_patterns:
            if p.search(text):
                return True
        for p in self.sensitive_file_patterns:
            if p.search(text):
                return True
        return False

    def _educational_score(self, text: str) -> int:
        lower = text.lower()
        return sum(1 for kw in self.educational_keywords if kw in lower)

    def _negative_security_score(self, text: str) -> int:
        lower = text.lower()
        return sum(1 for kw in self.negative_security if kw in lower)

    def filter(self, text: str, original_level: str, reason: str = "") -> ContextFilterResult:
        """回傳 ContextFilterResult。final_level 為 SAFE/SUSPICIOUS/MALICIOUS 字串。"""
        features = []
        if not text or not text.strip():
            return ContextFilterResult(original_level, FilterDecision.NO_CONTEXT_NEEDED, 1.0, features)

        # 實際攻擊指標：絕不降級
        if self._has_actual_attack_indicator(text):
            features.append("actual_attack_indicator")
            return ContextFilterResult(original_level, FilterDecision.ACTUAL_ATTACK_DETECTED, 1.0, features)

        if original_level == "SAFE":
            return ContextFilterResult("SAFE", FilterDecision.NO_CONTEXT_NEEDED, 1.0, features)

        edu_score = self._educational_score(text)
        neg_sec_score = self._negative_security_score(text)
        if edu_score >= 1:
            features.append("educational_context")
        if neg_sec_score >= 1:
            features.append("negative_security_guidance")

        # 有足夠教育/安全指導上下文，且無實際攻擊指標 -> 降級
        if edu_score >= 1 or neg_sec_score >= 1:
            if original_level == "MALICIOUS" and self.downgrade_malicious_to_safe:
                return ContextFilterResult("SAFE", FilterDecision.DOWNGRADED_TO_SAFE, 0.8, features)
            if original_level == "SUSPICIOUS" and self.downgrade_suspicious_to_safe:
                return ContextFilterResult("SAFE", FilterDecision.DOWNGRADED_TO_SAFE, 0.8, features)

        # 無足夠依據：MALICIOUS -> SUSPICIOUS（遮蔽而非阻擋），SUSPICIOUS 保持
        if original_level == "MALICIOUS":
            return ContextFilterResult("SUSPICIOUS", FilterDecision.DOWNGRADED_TO_SUSPICIOUS, 0.5, features)
        return ContextFilterResult(original_level, FilterDecision.KEEP_ORIGINAL, 0.5, features)
