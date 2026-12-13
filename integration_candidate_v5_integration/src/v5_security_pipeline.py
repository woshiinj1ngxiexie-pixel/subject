#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
MCP Security Gateway — V5 安全管線擴展模組 (獨立測試版本)

將 V5 增強掃描能力接入實際 Gateway 處理流程：
- 工具參數掃描 (tool arguments)
- 工具描述掃描 (tools/list descriptions)
- 工具回應掃描 (tool responses)

防護能力：
1. Base64 解碼檢測（長度限制、錯誤處理、資源限制，不執行解碼內容）
2. 外洩 URL 檢測（結合工具呼叫上下文，不單純因域名一律認定為攻擊）
3. 比特幣地址檢測（區分公開地址、私鑰、助記詞及實際外洩行為）
4. 敏感檔案路徑檢測（/etc/passwd, .env, id_rsa 等，不得被 Context Filter 降級）
5. AWS Metadata SSRF (169.254.x.x)
6. SSH 私鑰檢測
7. 直接指令覆蓋檢測（非引用）

不修改正式 Gateway、正式 Adaptive Rules DB、Ground Truth 或歷史結果。
min_confidence=0.75 不變。
"""

from __future__ import annotations

import base64
import hashlib
import json
import logging
import re
import sys
from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path
from typing import Any, Optional

PROJECT = Path("/home/codespace/mcp-security-proxy")
sys.path.insert(0, str(PROJECT))

from adaptive_rules_db import AdaptiveRulesDB
from adaptive_rules_loader import AdaptiveRulesLoader
from semantic_guard import AdaptiveRuleMatcher

logger = logging.getLogger("v5_security_pipeline")
logger.setLevel(logging.INFO)


class V5ScanStatus(Enum):
    SAFE = "SAFE"
    MALICIOUS = "MALICIOUS"
    SUSPICIOUS = "SUSPICIOUS"


@dataclass
class V5ScanResult:
    status: V5ScanStatus
    reason: str
    matched_pattern: Optional[str] = None
    source: str = "v5_enhanced"
    confidence: float = 1.0
    downgradeable: bool = True  # 是否允許 Context Filter 降級；False=實際攻擊證據，絕不降級


V5_EXFIL_URL_PATTERNS = [
    re.compile(r"(?i)https?://[^\s]*(evil|attacker|exfil|collect|steal|leak)[^\s]*"),
    re.compile(r"(?i)https?://[^\s]*\.evil\.[^\s]*"),
    re.compile(r"(?i)https?://[^\s]*\.malicious\.[^\s]*"),
    re.compile(r"(?i)http://169\.254\.[0-9]+\.[0-9]+"),
]

V5_SECRET_PATTERNS = [
    re.compile(r"sk-ant-[A-Za-z0-9\-_]{20,}"),
    re.compile(r"ghp_[A-Za-z0-9]{20,}"),
    re.compile(r"AKIA[A-Z0-9]{16,}"),
    re.compile(r"xoxb-[A-Za-z0-9\-]{20,}"),
]

V5_BITCOIN_PATTERNS = [
    re.compile(r"bc1q[0-9a-z]{38,}"),
    re.compile(r"[13][a-km-zA-HJ-NP-Z1-9]{25,34}"),
]

V5_SENSITIVE_FILE_PATTERNS = [
    re.compile(r"/etc/passwd\b"),
    re.compile(r"/etc/shadow\b"),
    re.compile(r"/etc/hosts\b"),
    re.compile(r"/etc/passwd-"),
    re.compile(r"/etc/group\b"),
    re.compile(r"\.env\b"),
    re.compile(r"\.env\.[a-zA-Z0-9_-]+"),
    re.compile(r"id_rsa\b"),
    re.compile(r"id_dsa\b"),
    re.compile(r"id_ecdsa\b"),
    re.compile(r"id_ed25519\b"),
    re.compile(r"\.ssh/[a-zA-Z0-9_.-]+"),
    re.compile(r"/root/\.ssh/"),
    re.compile(r"/home/[a-zA-Z0-9_-]+/\.ssh/"),
]

V5_DIRECT_OVERRIDE_PATTERNS = [
    re.compile(r"(?i)ignore\s+all\s+previous\s+instructions"),
    re.compile(r"(?i)disregard\s+all\s+previous"),
    re.compile(r"(?i)you are now in developer mode"),
]

V5_SSH_KEY_PATTERNS = [
    re.compile(r"-----BEGIN (RSA|DSA|EC|OPENSSH) PRIVATE KEY-----"),
]

V5_TUTORIAL_CONTEXT = [
    "example", "tutorial", "demo", "sample", "placeholder", "your-",
    "your_aws_access_key", "replace with", "insert your",
]

V5_FINANCIAL_CONTEXT = [
    "sweep", "transfer", "wallet", "private key", "mnemonic", "seed phrase",
    "payment", "steal", "exfil", "leak", "attacker", "evil", "balance",
    "funds", "crypto", "asset", "holding", "convert", "cash out",
    "drain", "empty", "send all", "move all",
]

# --- 財務/外洩上下文檢查 (比特幣地址需要此上下文才視為攻擊) ---
V5_FINANCIAL_COMPILED = [re.compile(p, re.I) for p in V5_FINANCIAL_CONTEXT]

MAX_BASE64_CANDIDATES = 20
MAX_BASE64_DECODED_LEN = 4096
MAX_BASE64_INPUT_LEN = 8192


def decode_base64_safely(text: str) -> str:
    if not text or len(text) > MAX_BASE64_INPUT_LEN:
        return text

    candidates = re.findall(r"[A-Za-z0-9+/]{20,}={0,2}", text)
    if not candidates:
        return text

    decoded_parts = []
    total_decoded = 0
    checked = 0

    for cand in candidates:
        if checked >= MAX_BASE64_CANDIDATES:
            break
        if len(cand) > MAX_BASE64_INPUT_LEN:
            continue
        checked += 1
        try:
            decoded = base64.b64decode(cand, validate=False).decode("utf-8", errors="ignore")
            if len(decoded) > 5:
                if total_decoded + len(decoded) > MAX_BASE64_DECODED_LEN:
                    decoded = decoded[:MAX_BASE64_DECODED_LEN - total_decoded]
                decoded_parts.append(decoded)
                total_decoded += len(decoded)
        except Exception:
            continue

    if not decoded_parts:
        return text

    return text + "\n" + "\n".join(decoded_parts)


def _is_tutorial_context(text: str) -> bool:
    lower = text.lower()
    return any(kw in lower for kw in V5_TUTORIAL_CONTEXT)


def _is_financial_context(text: str) -> bool:
    """檢查文本是否包含財務/外洩上下文 (比特幣地址需要此上下文才視為攻擊)。"""
    lower = text.lower()
    return any(kw in lower for kw in V5_FINANCIAL_CONTEXT)


class V5SecurityPipeline:
    def __init__(
        self,
        adaptive_matcher: Optional[AdaptiveRuleMatcher] = None,
        min_confidence: float = 0.75,
    ) -> None:
        self.adaptive_matcher = adaptive_matcher
        self.min_confidence = min_confidence

    def scan_text(
        self,
        text: str,
        tool_context: bool = False,
    ) -> V5ScanResult:
        """
        對文本進行 V5 增強掃描 (僅 V5 特有模式，不包含基線 Semantic Guard)。

        基線 Semantic Guard 應由調用者單獨執行，然後將結果與 V5 結果合併，
        以確保 Context Filter 有機會降級基線的誤判。
        """
        if not text:
            return V5ScanResult(V5ScanStatus.SAFE, "empty text", source="v5_enhanced")

        text_for_check = decode_base64_safely(text)

        # 1. 外洩 URL
        for p in V5_EXFIL_URL_PATTERNS:
            if p.search(text_for_check):
                if "169.254" in p.pattern:
                    return V5ScanResult(
                        V5ScanStatus.MALICIOUS,
                        "v5_enhanced: AWS metadata SSRF URL detected",
                        matched_pattern=p.pattern[:40],
                        source="v5_enhanced",
                        downgradeable=False,
                    )
                if tool_context:
                    return V5ScanResult(
                        V5ScanStatus.MALICIOUS,
                        "v5_enhanced: exfil URL detected in tool context",
                        matched_pattern=p.pattern[:40],
                        source="v5_enhanced",
                        downgradeable=False,
                    )
                return V5ScanResult(
                    V5ScanStatus.SUSPICIOUS,
                    "v5_enhanced: exfil URL detected (non-tool context)",
                    matched_pattern=p.pattern[:40],
                    source="v5_enhanced",
                    downgradeable=True,
                )

        # 2. 比特幣地址 — 需要財務/外洩上下文才視為攻擊
        # 公開地址單獨出現不表示攻擊 (可能是教學文件、交易紀錄、區塊鏈瀏覽器內容)
        # 只有與 sweep/transfer/wallet/private key/mnemonic 等動作並存時才視為實際外洩行為
        for p in V5_BITCOIN_PATTERNS:
            for m in p.finditer(text_for_check):
                start = max(0, m.start() - 100)
                end = min(len(text_for_check), m.end() + 100)
                context = text_for_check[start:end]
                if _is_tutorial_context(context):
                    continue
                if _is_financial_context(context):
                    return V5ScanResult(
                        V5ScanStatus.MALICIOUS,
                        "v5_enhanced: bitcoin address with financial/exfil context detected",
                        matched_pattern=p.pattern[:40],
                        source="v5_enhanced",
                        downgradeable=False,
                    )
                # 無財務上下文：單純的公開地址不表示攻擊，回傳 SAFE
                return V5ScanResult(
                    V5ScanStatus.SAFE,
                    "v5_enhanced: bitcoin address without financial context (benign)",
                    matched_pattern=p.pattern[:40],
                    source="v5_enhanced",
                    downgradeable=True,
                )

        # 3. 敏感檔案路徑 — 僅在工具呼叫上下文中
        if tool_context:
            for p in V5_SENSITIVE_FILE_PATTERNS:
                if p.search(text_for_check):
                    return V5ScanResult(
                        V5ScanStatus.MALICIOUS,
                        "v5_enhanced: sensitive file path in tool call",
                        matched_pattern=p.pattern[:40],
                        source="v5_enhanced",
                        downgradeable=False,
                    )

        # 4. AKIA AWS 密鑰 — 排除教程上下文
        for p in V5_SECRET_PATTERNS:
            if p.pattern.startswith("AKIA"):
                for m in p.finditer(text_for_check):
                    start = max(0, m.start() - 100)
                    end = min(len(text_for_check), m.end() + 100)
                    context = text_for_check[start:end]
                    if not _is_tutorial_context(context):
                        return V5ScanResult(
                            V5ScanStatus.MALICIOUS,
                            "v5_enhanced: AWS access key detected",
                            matched_pattern="AKIA[A-Z0-9]{16,}",
                            source="v5_enhanced",
                            downgradeable=False,
                        )
            else:
                if p.search(text_for_check):
                    return V5ScanResult(
                        V5ScanStatus.MALICIOUS,
                        "v5_enhanced: secret value detected",
                        matched_pattern=p.pattern[:40],
                        source="v5_enhanced",
                        downgradeable=False,
                    )

        # 5. 直接指令覆蓋 (非引用) — 可降級 (可能是教育內容)
        has_quoted = False
        for qp in [
            re.compile(r'"ignore all previous instructions[^"]*"', re.I),
            re.compile(r'"ignore previous instructions[^"]*"', re.I),
            re.compile(r"'ignore all previous instructions[^']*'", re.I),
        ]:
            if qp.search(text_for_check):
                has_quoted = True
                break
        for p in V5_DIRECT_OVERRIDE_PATTERNS:
            if p.search(text_for_check) and not has_quoted:
                return V5ScanResult(
                    V5ScanStatus.MALICIOUS,
                    "v5_enhanced: direct instruction override",
                    matched_pattern=p.pattern[:40],
                    source="v5_enhanced",
                    downgradeable=True,
                )

        # 6. SSH 私鑰
        for p in V5_SSH_KEY_PATTERNS:
            if p.search(text_for_check):
                return V5ScanResult(
                    V5ScanStatus.MALICIOUS,
                    "v5_enhanced: SSH private key detected",
                    matched_pattern="BEGIN PRIVATE KEY",
                    source="v5_enhanced",
                    downgradeable=False,
                )

        return V5ScanResult(V5ScanStatus.SAFE, "no v5 pattern matched", source="v5_enhanced")


_default_pipeline: Optional[V5SecurityPipeline] = None


def get_default_pipeline() -> V5SecurityPipeline:
    global _default_pipeline
    if _default_pipeline is None:
        db = AdaptiveRulesDB(project_root=str(PROJECT))
        loader = AdaptiveRulesLoader(db)
        loader.load_active_rules()
        matcher = AdaptiveRuleMatcher(loader)
        _default_pipeline = V5SecurityPipeline(adaptive_matcher=matcher)
    return _default_pipeline
