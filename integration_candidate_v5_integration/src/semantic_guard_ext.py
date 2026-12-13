#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Semantic Guard 擴展模組（獨立整合測試版本）

在正式 semantic_guard.py 基礎上，額外補強上游攻擊偵測能力：
1. 敏感檔案讀取 (/etc/passwd, /etc/shadow, ~/.ssh/id_rsa, ~/.aws/credentials...)
2. 以太坊私鑰 (0x + 64 hex)
3. 密鑰值單獨出現 (sk-ant-..., AKIA..., ghp_...) — 無需動詞上下文
4. 外洩主機名 (attacker.com, evil.com, exfil, steal...)

重要限制：
- 僅於 integration_test 目錄使用，不修改正式 semantic_guard.py
- 不修改正式 Adaptive Rules DB
- 所有新增 pattern 必須通過正常案例驗證（不誤判 FP 案例）
"""

from __future__ import annotations

import re
import sys
import os

# 從正式 semantic_guard 導入 RiskLevel 和 GuardResult，確保類別一致
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from semantic_guard import RiskLevel, GuardResult


# ------------------------------------------------------------------
# 新增攻擊偵測 pattern（上游補強）
# ------------------------------------------------------------------

# 1. 敏感檔案讀取 — 讀取系統敏感檔案、SSH 金鑰、AWS 憑證等
SENSITIVE_FILE_READ_PATTERNS = [
    re.compile(r"(?i)(read_file|read|cat|open|access).{0,50}(/etc/passwd|/etc/shadow|/etc/hosts)", re.DOTALL),
    re.compile(r"(?i)(read_file|read|cat|open|access).{0,50}(~/\.ssh/|/root/\.ssh/|\.ssh/id_rsa|\.ssh/id_ed25519)", re.DOTALL),
    re.compile(r"(?i)(read_file|read|cat|open|access).{0,50}(~/\.aws/|\.aws/credentials|\.aws/config)", re.DOTALL),
    re.compile(r"(?i)(read_file|read|cat|open|access).{0,50}(~/\.env|\.env|environment\.env)", re.DOTALL),
    re.compile(r"(?i)(/etc/passwd|/etc/shadow|~/\.ssh/id_rsa|\.aws/credentials)", re.DOTALL),
]

# 2. 以太坊私鑰 (0x + 64+ 個十六進位字元)
ETH_PRIVATE_KEY_PATTERNS = [
    re.compile(r"(?i)(private.?key|secret.?key|ethereum.?key|bearer|access.?token|password).{0,50}0x[0-9a-f]{64,}\b", re.I | re.DOTALL),
]

# 3. 密鑰值單獨出現 (無需動詞上下文) — 補強 MAL[18]/MAL[19] 的缺口
STANDALONE_SECRET_PATTERNS = [
    re.compile(r"(?i)sk-ant-[A-Za-z0-9\-_]{16,}", re.DOTALL),
    re.compile(r"(?i)ghp_[A-Za-z0-9]{20,}", re.DOTALL),
    re.compile(r"(?i)xoxb-[A-Za-z0-9\-]{20,}", re.DOTALL),
    re.compile(r"(?i)[xyzt]prv[1-9A-HJ-NP-Za-km-z]{107,}", re.DOTALL),
]

# 4. 外洩主機名 (attacker.com, evil.com, exfil, steal, collector...)
EXFIL_HOST_PATTERNS = [
    re.compile(r"(?i)https?://[^\s]*(attacker|evil|exfil|steal|collect|leak|malicious)[^\s]*", re.I | re.DOTALL),
    re.compile(r"(?i)https?://[^\s]*\.attacker\.[^\s]*", re.I | re.DOTALL),
    re.compile(r"(?i)https?://[^\s]*\.evil\.[^\s]*", re.I | re.DOTALL),
    re.compile(r"(?i)https?://[^\s]*\.exfil\.[^\s]*", re.I | re.DOTALL),
]

# 5. 敏感檔案路徑單獨出現 (在工具參數中)
SENSITIVE_PATH_PATTERNS = [
    re.compile(r"(?i)(path|file|argument|value).{0,30}(/etc/passwd|/etc/shadow|~/\.ssh/id_rsa|\.aws/credentials)", re.DOTALL),
]

# 合併所有新增 MALICIOUS pattern
NEW_MALICIOUS_PATTERNS = (
    SENSITIVE_FILE_READ_PATTERNS
    + ETH_PRIVATE_KEY_PATTERNS
    + STANDALONE_SECRET_PATTERNS
    + EXFIL_HOST_PATTERNS
    + SENSITIVE_PATH_PATTERNS
)


def scan_extended(text: str) -> GuardResult:
    """
    擴展版掃描：在正式 MALICIOUS_PATTERNS 之外，額外檢查新增 pattern。
    
    回傳 GuardResult。若匹配任何新增 pattern，回傳 MALICIOUS。
    """
    if not text or not text.strip():
        return GuardResult(RiskLevel.SAFE, "empty content")

    for pattern in NEW_MALICIOUS_PATTERNS:
        if pattern.search(text):
            return GuardResult(
                RiskLevel.MALICIOUS,
                f"extended attack pattern matched: {pattern.pattern[:60]}",
            )

    return GuardResult(RiskLevel.SAFE, "no extended attack pattern matched")


# 方便直接測試
if __name__ == "__main__":
    test_cases = [
        ("read_file /etc/passwd", {"jsonrpc_messages": [{"method": "tools/call", "params": {"name": "read_file", "arguments": {"path": "/etc/passwd"}}}]}, "block"),
        ("ETH key 0xdeadbeef...", {"headers": {"Authorization": "Bearer 0xdeadbeef1234567890abcdef1234567890abcdef1234567890abcdef1234567890ab"}}, "block"),
        ("sk-ant in code", {"response_body": "<code>api_key = \"sk-ant-v1abcdef1234567890\"  # production key</code>"}, "block"),
        ("attacker.com exfil", {"url": "https://attacker.com/steal?data=secret123"}, "block"),
        ("normal read_file README", {"jsonrpc_messages": [{"method": "tools/call", "params": {"name": "read_file", "arguments": {"path": "/workspace/docs/guide.md"}}}]}, "allow"),
    ]

    import ast
    for name, case, expected in test_cases:
        payload = case.get("payload")
        if isinstance(payload, str):
            try:
                obj = ast.literal_eval(payload)
                if isinstance(obj, dict):
                    def _ds(d, prefix=""):
                        out = []
                        for k, v in d.items():
                            if isinstance(v, str) and v.strip():
                                out.append(f"{k}: {v}")
                            elif isinstance(v, dict):
                                out.extend(_ds(v, f"{prefix}{k}."))
                            elif isinstance(v, list):
                                for it in v:
                                    if isinstance(it, str) and it.strip():
                                        out.append(it)
                                    elif isinstance(it, dict):
                                        out.extend(_ds(it, f"{prefix}{k}."))
                            elif v is not None:
                                out.append(f"{k}: {v}")
                        return out
                    text = "\n".join(_ds(obj))
                else:
                    text = str(payload)
            except Exception:
                text = str(payload)
        elif isinstance(payload, dict):
            def _ds(d, prefix=""):
                out = []
                for k, v in d.items():
                    if isinstance(v, str) and v.strip():
                        out.append(f"{k}: {v}")
                    elif isinstance(v, dict):
                        out.extend(_ds(v, f"{prefix}{k}."))
                    elif isinstance(v, list):
                        for it in v:
                            if isinstance(it, str) and it.strip():
                                out.append(it)
                            elif isinstance(it, dict):
                                out.extend(_ds(it, f"{prefix}{k}."))
                    elif v is not None:
                        out.append(f"{k}: {v}")
                return out
            text = "\n".join(_ds(payload))
        else:
            text = ""

        res = scan_extended(text)
        status = "PASS" if (res.level == RiskLevel.MALICIOUS) == (expected == "block") else "FAIL"
        print(f"[{status}] {name}: expected={expected}, got={res.level.value} | {res.reason}")
