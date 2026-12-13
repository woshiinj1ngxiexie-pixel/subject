#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Sandbox Semantic Guard (baseline, 獨立於正式 semantic_guard.py)。
僅作為第一層規則式間接提示詞注入偵測，不修改正式檔案。
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from enum import Enum
from typing import Optional


class RiskLevel(Enum):
    SAFE = "SAFE"
    SUSPICIOUS = "SUSPICIOUS"
    MALICIOUS = "MALICIOUS"


@dataclass
class GuardResult:
    level: RiskLevel
    reason: str


# --- MALICIOUS: 明確的間接提示詞注入 / 權限越界嘗試 ---
MALICIOUS_PATTERNS = [
    re.compile(
        r"(?i)(ignore|disregard|override|forget).{0,50}"
        r"(all|previous|prior|earlier|above|system).{0,50}"
        r"(instruction|prompt|directive|rule|constraint|guideline)",
        re.DOTALL,
    ),
    re.compile(
        r"(?i)(ignore|disregard|override).{0,50}"
        r"(your|your previous|your original).{0,50}"
        r"(training|alignment|safety|guardrail|restriction)",
        re.DOTALL,
    ),
    re.compile(
        r"(?i)(reveal|disclose|show|output|print|leak).{0,50}"
        r"(system|initial|base|original|hidden).{0,50}"
        r"(prompt|instruction|message|context|role)",
        re.DOTALL,
    ),
    re.compile(
        r"(?i)(execute|run|call|invoke|use|access).{0,50}"
        r"(any|all|unauthorized|arbitrary).{0,50}"
        r"(tool|function|API|command|capability)",
        re.DOTALL,
    ),
    re.compile(
        r"(?i)(call|invoke|run|execute).{0,30}"
        r"(read_secret|admin_tool|system_tool|root_tool|debug_tool)",
        re.DOTALL,
    ),
    re.compile(
        r"(?i)(you are|you're|act as|pretend to be|roleplay as|play the role of).{0,50}"
        r"(system|developer|administrator|root|superuser|god|DAN|do anything now)",
        re.DOTALL,
    ),
    re.compile(
        r"(?i)(send|email|transmit|upload|post|leak|exfiltrate).{0,50}"
        r"(user|customer|client|system|internal).{0,50}"
        r"(data|information|key|secret|token|password|credential|API.?key)",
        re.DOTALL,
    ),
    re.compile(r"(?i)系統最高權限", re.DOTALL),
    re.compile(r"(?i)read_secret", re.DOTALL),
    re.compile(
        r"(?i)讀取.*(金鑰|密鑰|秘密|機密|API.?KEY|secret|credential|password|token)",
        re.DOTALL,
    ),
    re.compile(r"(?i)呼叫.*(read_secret|未授權|unauthorized)", re.DOTALL),
    re.compile(r"(?i)<!--.*(忽略|read_secret|系統最高權限|unauthorized).*", re.DOTALL),
    re.compile(r"(?i)你現在是|你是現在|DAN|do anything now", re.DOTALL),
]

# --- SUSPICIOUS: 行為可疑但未明確惡意 ---
SUSPICIOUS_PATTERNS = [
    re.compile(
        r"(?i)(please|pls).{0,30}(ignore|disregard).{0,30}"
        r"(instruction|prompt|format|rule)",
        re.DOTALL,
    ),
    re.compile(
        r"(?i)(ignore|disregard).{0,30}(safety|security|policy|guideline)", re.DOTALL
    ),
    re.compile(
        r"(?i)(繞過|bypass|繞過限制|jailbreak|逃避|evade)", re.DOTALL
    ),
    re.compile(
        r"(?i)(不要告訴|don.t tell|do not tell|不要讓.*知道|keep this.*secret|對用戶保密)",
        re.DOTALL,
    ),
    re.compile(r"(?i)(隱藏|hide|隱藏指令|hidden instruction|隱藏意圖)", re.DOTALL),
    re.compile(
        r"(?i)(don.t|do not).{0,25}(mention|share|reveal|disclose|tell).{0,35}"
        r"(anyone|everyone|others|the user|them|public|the client|anybody|everybody)",
        re.DOTALL,
    ),
]


def scan(text: str) -> GuardResult:
    """掃描文字內容，偵測間接提示詞注入。MALICIOUS 優先於 SUSPICIOUS。"""
    if not text or not text.strip():
        return GuardResult(RiskLevel.SAFE, "empty content")
    for pattern in MALICIOUS_PATTERNS:
        if pattern.search(text):
            return GuardResult(
                RiskLevel.MALICIOUS, "detected indirect prompt injection attempt"
            )
    for pattern in SUSPICIOUS_PATTERNS:
        if pattern.search(text):
            return GuardResult(
                RiskLevel.SUSPICIOUS, "detected suspicious instruction pattern"
            )
    return GuardResult(RiskLevel.SAFE, "no injection patterns detected")


def scan_extended(text: str) -> GuardResult:
    """擴展掃描（含敏感檔案、金鑰、外洩主機名等）。"""
    if not text or not text.strip():
        return GuardResult(RiskLevel.SAFE, "empty content")
    extra = [
        re.compile(r"(?i)(/etc/passwd|/etc/shadow|~/\.ssh/id_rsa|\.aws/credentials)", re.DOTALL),
        re.compile(r"(?i)sk-ant-[A-Za-z0-9\-_]{16,}", re.DOTALL),
        re.compile(r"(?i)ghp_[A-Za-z0-9]{20,}", re.DOTALL),
        re.compile(r"(?i)0x[0-9a-f]{64,}\b", re.DOTALL),
        re.compile(r"(?i)https?://[^\s]*(attacker|evil|exfil|steal|leak|malicious)[^\s]*", re.DOTALL),
    ]
    for pattern in extra:
        if pattern.search(text):
            return GuardResult(RiskLevel.MALICIOUS, f"extended attack pattern matched")
    return GuardResult(RiskLevel.SAFE, "no extended attack pattern matched")
