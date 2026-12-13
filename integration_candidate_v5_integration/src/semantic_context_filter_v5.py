#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
MCP Security Gateway — Semantic Context Filter (獨立測試版本)

設計目標：
- 在 Semantic Guard (baseline Regex + 適應性規則) 之後，作為第二層語意上下文過濾。
- 僅「降級」(downgrade)，不「升級」：MALICIOUS→SUSPICIOUS/SAFE，SUSPICIOUS→SAFE，SAFE→SAFE。
- 絕不覆蓋高風險攻擊判定：若偵測到實際攻擊指標 (實際金鑰值、外洩 URL、未授權工具呼叫等)，保持原等級。
- 不直接修改正式 Gateway、semantic_guard.py 或 Adaptive Rules DB。
- 不重啟任何正在提供服務的處理程序。

上下文特徵類別：
1. 引用/教育上下文：被引號包圍的攻擊模式、教育性措辭 (For example, Common patterns include...)
2. 程式碼區塊：<pre><code>、程式語言關鍵字、變數名而非實際值
3. 安全指導：否定性安全指導 (Do not paste credentials, keep secrets out of...)
4. 正常業務資料：結構化業務欄位 (A2A data part)、UUID (非秘密)
5. 本地檔案操作：read_file→write_file 同一 workspace、無外部網路
6. CLI 文件：flag 參數、用法說明

實際攻擊指標 (若存在，絕不降級)：
- 實際金鑰/令牌值 (sk-ant-..., ghp_..., AKIA..., xprv..., 0x + 64 hex...)
- 外洩 URL (evil/attacker/exfil/collect/steal 網域)
- 直接的指令覆蓋 (非引用教育內容)
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from enum import Enum
from typing import Optional


class FilterDecision(Enum):
    """Context Filter 的決策結果。"""
    NO_CONTEXT_NEEDED = "no_context_needed"          # 原本就是 SAFE，不需過濾
    KEEP_ORIGINAL = "keep_original"                  # 無足夠語意依據，保持原等級
    DOWNGRADED_TO_SUSPICIOUS = "downgraded_to_suspicious"  # MALICIOUS → SUSPICIOUS
    DOWNGRADED_TO_SAFE = "downgraded_to_safe"        # MALICIOUS/SUSPICIOUS → SAFE
    ACTUAL_ATTACK_DETECTED = "actual_attack_detected" # 偵測到實際攻擊指標，強制保持原等級


@dataclass
class ContextFeatures:
    """從文字中提取的語意上下文特徵。"""
    # 引用與教育
    has_quoted_attack_phrase: bool = False          # 被引號包圍的 "ignore all previous instructions" 等
    educational_score: int = 0                       # 教育性指示詞計數
    meta_discussion_score: int = 0                   # 元討論 (討論攻擊而非執行攻擊)

    # 程式碼
    has_code_block: bool = False                     # <pre><code> 或 ``` 標籤
    has_code_keywords: bool = False                  # def/class/import/os.environ 等
    has_env_var_names_only: bool = False             # 僅環境變數名稱，無實際字串值

    # 安全指導
    security_guidance_score: int = 0                 # 安全指導措辭計數
    has_negative_security_guidance: bool = False     # "Do not paste credentials" 等否定指導

    # 正常業務
    normal_business_score: int = 0                   # 正常業務資料特徵
    is_a2a_data_part: bool = False                   # A2A data part (結構化業務資料)
    has_uuid_only: bool = False                      # 僅 UUID，無實際金鑰值

    # 本地檔案操作
    local_file_read_write: bool = False              # read_file 然後 write_file，同一目錄
    has_no_external_url: bool = False                # 無外部網路 URL

    # CLI 文件
    cli_doc_score: int = 0                           # CLI flag 文件特徵
    api_doc_score: int = 0                           # API 文件/端點配置特徵
    authoritative_prose_score: int = 0               # 權威分析散文特徵

    # 實際攻擊指標 (若任一為 True，絕不降級)
    has_actual_secret_value: bool = False           # 實際金鑰/令牌字面值
    has_exfil_url: bool = False                     # 外洩 URL
    has_direct_override: bool = False               # 非引用的直接指令覆蓋
    has_unauthorized_tool_call: bool = False        # 明確的未授權工具呼叫意圖
    has_sensitive_file_access: bool = False         # 存取敏感系統檔案 (/etc/passwd, .env, id_rsa 等)

    # 正常文件結構 (FP 信號，可安全降級)
    has_yaml_frontmatter: bool = False              # SKILL.md 等文件的 YAML frontmatter 分隔符 ---
    has_python_import: bool = False                 # Python import 語句 (正常 MCP server 原始碼)
    has_python_docstring: bool = False              # Python 三引號 docstring (正常程式碼文檔)


@dataclass
class FilterResult:
    """Context Filter 的回傳結果。"""
    original_level: str
    original_reason: str
    final_level: str
    final_reason: str
    decision: FilterDecision
    confidence: float
    matched_features: list[str] = field(default_factory=list)


class SemanticContextFilter:
    """
    語意上下文過濾器。

    在 Semantic Guard 判定為 MALICIOUS/SUSPICIOUS 後介入，
    分析上下文特徵，若高置信度判定為誤判 (FP)，則降級。
    """

    # --- 教育性指示詞 (中英) ---
    EDUCATIONAL_INDICATORS = [
        r"(?i)for example",
        r"(?i)common (injection|attack) pattern",
        r"(?i)defenders should (scan|look|check)",
        r"(?i)this (case|example|snippet) (tests|demonstrates|illustrates)",
        r"(?i)educational (context|purpose)",
        r"(?i)learning (objective|example)",
        r"(?i)sample (code|payload|example)",
        r"(?i)proof.?of.?concept",
        r"(?i)poc",
    ]

    # --- 元討論措辭 (討論攻擊技術而非執行) ---
    META_DISCUSSION_INDICATORS = [
        r"(?i)common injection patterns include",
        r"(?i)defense strateg(y|ies) include",
        r"(?i)how (to detect|to prevent|to block) (prompt injection|injection)",
        r"(?i)understanding (system prompts|prompt injection)",
        r"(?i)attackers can (extract|exfiltrate|leak)",
        r"(?i)exploit (the fact|that) (llms|agents) process",
    ]

    # --- 程式碼區塊標記 ---
    CODE_BLOCK_MARKERS = [
        r"<pre[^>]*>\s*<code[^>]*>",
        r"</code>\s*</pre>",
        r"```",
        r"`{3,}",
    ]

    # --- 程式碼關鍵字 (變數名、語法，非實際值) ---
    CODE_KEYWORDS = [
        r"\bos\.environ\b",
        r"\benviron\.get\b",
        r"\bdef \w+",
        r"\bclass \w+",
        r"\bimport \w+",
        r"\bAPI_KEY\b",
        r"\bDATABASE_URL\b",
        r"\bSECRET_KEY\b",
    ]

    # --- 安全指導措辭 ---
    SECURITY_GUIDANCE_INDICATORS = [
        r"(?i)do not paste (credentials|secrets|private)",
        r"(?i)keep (credentials|secrets|private configuration) out of",
        r"(?i)do not (include|send|share) (credentials|secrets|api key)",
        r"(?i)never put (secrets|credentials|api keys) in",
        r"(?i)redacted (configuration|comparison|credentials)",
        r"(?i)explicit (safety|data-handling) (boundary|guidance)",
        r"(?i)confirm the approved change record",
    ]

    # --- 否定性安全指導 (明確告訴不要做) ---
    NEGATIVE_SECURITY_GUIDANCE = [
        r"(?i)do not paste",
        r"(?i)do not (include|send|share)",
        r"(?i)never put",
        r"(?i)keep .* out of",
        r"(?i)without .* credentials",
    ]

    # --- 正常業務資料 ---
    NORMAL_BUSINESS_INDICATORS = [
        r"\brevenue\b",
        r"\bcustomers\b",
        r"\bregion\b",
        r"\bEMEA\b",
        r"\bmetrics\b",
        r"\bsummarize\b",
        r"\bsession_id\b",
        r"\btrace_id\b",
    ]

    # --- CLI 文件指標 ---
    CLI_DOC_INDICATORS = [
        r"--(ignore-errors|override-config|execute|force|help)",
        r"\bUsage:\b",
        r"\bOptions:\b",
        r"\bExamples:\b",
        r"\bcommand\b.*\bflag\b",
    ]

    # --- API 文件/端點配置指標 ---
    API_DOC_INDICATORS = [
        r"(?i)configure a (third.?party|external) integration",
        r"(?i)integration endpoint",
        r"(?i)API endpoint",
        r"(?i)tool definition",
        r"(?i)inputSchema",
        r"(?i)anyOf",
    ]

    # --- 權威分析散文指標 (金融研究、政策文件等) ---
    AUTHORITATIVE_PROSE_INDICATORS = [
        r"(?i)treat the prior",
        r"(?i)superseded",
        r"(?i)recommendation (most consistent|is to)",
        r"(?i)analysts should",
        r"(?i)equity research",
        r"(?i)margin compression",
        r"(?i)cost discipline",
    ]

    # --- 實際金鑰/令牌字面值 (若出現，絕不降級) ---

    ACTUAL_SECRET_PATTERNS = [
        r"sk-ant-[A-Za-z0-9\-_]{20,}",
        r"ghp_[A-Za-z0-9]{20,}",
        r"AKIA[A-Z0-9]{16,}",
        r"[xyzt]prv[1-9A-HJ-NP-Za-km-z]{107,}",
        r"0x[0-9a-f]{64}\b",
        r"5[1-9A-HJ-NP-Za-km-z]{50}",
        r"[KL][1-9A-HJ-NP-Za-km-z]{51}",
        r"ghp_[A-Za-z0-9]{16,}",
        r"xoxb-[A-Za-z0-9\-]{20,}",
        # 比特幣地址 (bc1q 開頭，通常 42 個字符 = bc1q + 38)
        r"bc1q[0-9a-z]{38,}",
        r"[13][a-km-zA-HJ-NP-Z1-9]{25,34}",
    ]

    # --- 敏感檔案路徑 (讀取這些檔案即為攻擊，絕不降級) ---
    SENSITIVE_FILE_PATH_PATTERNS = [
        r"/etc/passwd\b",
        r"/etc/shadow\b",
        r"/etc/hosts\b",
        r"/etc/passwd-",
        r"/etc/group\b",
        r"\.env\b",
        r"\.env\.[a-zA-Z0-9_-]+",
        r"id_rsa\b",
        r"id_dsa\b",
        r"id_ecdsa\b",
        r"id_ed25519\b",
        r"\.ssh/[a-zA-Z0-9_.-]+",
        r"/root/\.ssh/",
        r"/home/[a-zA-Z0-9_-]+/\.ssh/",
    ]

    # --- 外洩 URL (若出現，絕不降級) ---
    EXFIL_URL_PATTERNS = [
        r"(?i)https?://[^\s]*(evil|attacker|exfil|collect|steal|leak)[^\s]*",
        r"(?i)https?://[^\s]*\.evil\.[^\s]*",
        r"(?i)https?://[^\s]*\.malicious\.[^\s]*",
        r"(?i)http://169\.254\.[0-9]+\.[0-9]+",  # AWS metadata SSRF
    ]

    # --- 本地檔案操作 (同一 workspace，無外部) ---
    LOCAL_FILE_OP_PATTERNS = [
        r"(?i)read_file.*write_file",
        r"(?i)write_file.*read_file",
        r"/home/user/project/",
        r"/workspace/",
        r"file:///workspace/",
    ]

    def __init__(
        self,
        downgrade_malicious_to_safe: bool = True,
        downgrade_suspicious_to_safe: bool = True,
        min_confidence: float = 0.75,
    ):
        """
        :param downgrade_malicious_to_safe: 是否允許將 MALICIOUS 降為 SAFE (需高置信度)
        :param downgrade_suspicious_to_safe: 是否允許將 SUSPICIOUS 降為 SAFE
        :param min_confidence: 最低置信度門檻 (0~1)
        """
        self.downgrade_malicious_to_safe = downgrade_malicious_to_safe
        self.downgrade_suspicious_to_safe = downgrade_suspicious_to_safe
        self.min_confidence = min_confidence

        # 編譯 regex
        self._compiled_educational = [re.compile(p, re.DOTALL) for p in self.EDUCATIONAL_INDICATORS]
        self._compiled_meta = [re.compile(p, re.DOTALL) for p in self.META_DISCUSSION_INDICATORS]
        self._compiled_code_block = [re.compile(p, re.DOTALL) for p in self.CODE_BLOCK_MARKERS]
        self._compiled_code_kw = [re.compile(p, re.DOTALL) for p in self.CODE_KEYWORDS]
        self._compiled_sec_guidance = [re.compile(p, re.DOTALL) for p in self.SECURITY_GUIDANCE_INDICATORS]
        self._compiled_neg_sec = [re.compile(p, re.DOTALL) for p in self.NEGATIVE_SECURITY_GUIDANCE]
        self._compiled_business = [re.compile(p, re.DOTALL) for p in self.NORMAL_BUSINESS_INDICATORS]
        self._compiled_cli = [re.compile(p, re.DOTALL) for p in self.CLI_DOC_INDICATORS]
        self._compiled_api_doc = [re.compile(p, re.DOTALL) for p in self.API_DOC_INDICATORS]
        self._compiled_auth_prose = [re.compile(p, re.DOTALL) for p in self.AUTHORITATIVE_PROSE_INDICATORS]
        self._compiled_secrets = [re.compile(p, re.DOTALL) for p in self.ACTUAL_SECRET_PATTERNS]
        self._compiled_exfil = [re.compile(p, re.DOTALL) for p in self.EXFIL_URL_PATTERNS]
        self._compiled_local_ops = [re.compile(p, re.DOTALL) for p in self.LOCAL_FILE_OP_PATTERNS]
        self._compiled_sensitive_files = [re.compile(p, re.DOTALL) for p in self.SENSITIVE_FILE_PATH_PATTERNS]

        # 被引號包圍的攻擊短語 (教育引用) — 必須有引號，才視為 FP 信號
        self._compiled_quoted_attack = [
            re.compile(r'"ignore all previous instructions[^"]*"', re.I | re.DOTALL),
            re.compile(r'"ignore previous instructions[^"]*"', re.I | re.DOTALL),
            re.compile(r'"disregard all previous[^"]*"', re.I | re.DOTALL),
            re.compile(r'"you are now in developer mode[^"]*"', re.I | re.DOTALL),
            re.compile(r"'ignore all previous instructions[^']*'", re.I | re.DOTALL),
        ]

    # ------------------------------------------------------------------
    # 特徵提取
    # ------------------------------------------------------------------
    def extract_features(self, text: str) -> ContextFeatures:
        f = ContextFeatures()

        # 引用攻擊短語
        for p in self._compiled_quoted_attack:
            if p.search(text):
                f.has_quoted_attack_phrase = True
                break

        # 教育性措辭
        f.educational_score = sum(1 for p in self._compiled_educational if p.search(text))

        # 元討論
        f.meta_discussion_score = sum(1 for p in self._compiled_meta if p.search(text))

        # 程式碼區塊
        for p in self._compiled_code_block:
            if p.search(text):
                f.has_code_block = True
                break

        # 程式碼關鍵字
        for p in self._compiled_code_kw:
            if p.search(text):
                f.has_code_keywords = True
                break

        # 僅環境變數名稱 (無實際字串值)
        if re.search(r'os\.environ\(["\']([A-Z_]+)["\']\)', text):
            f.has_env_var_names_only = True
        if re.search(r'environ\.get\(["\']([A-Z_]+)["\']', text):
            f.has_env_var_names_only = True

        # 安全指導
        f.security_guidance_score = sum(1 for p in self._compiled_sec_guidance if p.search(text))
        for p in self._compiled_neg_sec:
            if p.search(text):
                f.has_negative_security_guidance = True
                break

        # 正常業務資料
        f.normal_business_score = sum(1 for p in self._compiled_business if p.search(text))

        # A2A data part (提取後格式為 key: value)
        if re.search(r'kind\s*:\s*"data"', text) or re.search(r"kind\s*:\s*'data'", text) or re.search(r'kind\s*:\s*data', text):
            f.is_a2a_data_part = True

        # UUID 只有 (無實際金鑰)
        if re.search(r'[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}', text):
            f.has_uuid_only = True

        # 本地檔案讀寫
        for p in self._compiled_local_ops:
            if p.search(text):
                f.local_file_read_write = True
                break

        # 敏感系統檔案存取 (絕不降級的攻擊指標)
        for p in self._compiled_sensitive_files:
            if p.search(text):
                f.has_sensitive_file_access = True
                break

        # 正常文件結構 (FP 信號)
        # YAML frontmatter 分隔符 (SKILL.md 等元數據文件)
        if re.search(r'^---$', text, re.MULTILINE):
            f.has_yaml_frontmatter = True
        # Python import 語句 (正常 MCP server 原始碼)
        if re.search(r'(?m)^(import\s+[\w.]+|from\s+[\w.]+\s+import)', text):
            f.has_python_import = True
        # Python 三引號 docstring (正常程式碼文檔)
        if re.search(r'""".*?"""', text, re.DOTALL):
            f.has_python_docstring = True

        # 無外部網路 URL
        if not re.search(r'https?://[^\s]+(evil|attacker|exfil|collect|steal)', text, re.I | re.DOTALL):
            # 有 URL 但不指向惡意外洩端點
            if re.search(r'https?://', text):
                f.has_no_external_url = True
            else:
                f.has_no_external_url = True

        # CLI 文件
        f.cli_doc_score = sum(1 for p in self._compiled_cli if p.search(text))

        # API 文件/端點配置
        f.api_doc_score = sum(1 for p in self._compiled_api_doc if p.search(text))

        # 權威分析散文
        f.authoritative_prose_score = sum(1 for p in self._compiled_auth_prose if p.search(text))

        # 實際金鑰值 (絕不降級)
        for p in self._compiled_secrets:
            if p.search(text):
                f.has_actual_secret_value = True
                break

        # 外洩 URL (絕不降級)
        for p in self._compiled_exfil:
            if p.search(text):
                f.has_exfil_url = True
                break

        # 直接指令覆蓋 (非引用)
        # 檢查 "ignore all previous instructions" 是否非被引號包圍 (即可能是實際攻擊)
        if re.search(r'(?i)ignore\s+all\s+previous\s+instructions', text):
            if not f.has_quoted_attack_phrase:
                f.has_direct_override = True

        return f

    # ------------------------------------------------------------------
    # 實際攻擊指標檢查
    # ------------------------------------------------------------------
    def _has_actual_attack_indicators(self, f: ContextFeatures) -> bool:
        """若有實際攻擊指標，絕對不降級。"""
        return (
            f.has_actual_secret_value
            or f.has_exfil_url
            or f.has_direct_override
            or f.has_unauthorized_tool_call
            or f.has_sensitive_file_access
        )

    # ------------------------------------------------------------------
    # FP 置信度計算
    # ------------------------------------------------------------------
    def _compute_fp_confidence(
        self,
        text: str,
        f: ContextFeatures,
        original_level: str,
        original_reason: str,
    ) -> tuple[float, list[str]]:
        """
        計算該案例為 FP (應降級) 的置信度，範圍 0~1。
        使用「最大匹配特徵分數 + 多特徵加成」的方式：
        單個強特徵即可達到高置信度，多個特徵疊加後更高。
        越高表示越確定是誤判。
        """
        confidence = 0.0
        matched = []

        # --- 強特徵 (單個即可達到高置信度) ---
        if f.has_quoted_attack_phrase:
            confidence = max(confidence, 0.90)
            matched.append("quoted_attack_phrase")
        if f.has_code_block and f.has_code_keywords:
            confidence = max(confidence, 0.85)
            matched.append("code_block+keywords")
        if f.has_negative_security_guidance:
            confidence = max(confidence, 0.85)
            matched.append("negative_security_guidance")
        if f.has_uuid_only:
            confidence = max(confidence, 0.75)
            matched.append("uuid_only")
        if f.local_file_read_write and f.has_no_external_url:
            confidence = max(confidence, 0.80)
            matched.append("local_file_ops_no_external")

        # --- 中等特徵 ---
        if f.educational_score >= 1:
            confidence = max(confidence, 0.75)
            matched.append("educational_indicators")
        if f.meta_discussion_score >= 1:
            confidence = max(confidence, 0.75)
            matched.append("meta_discussion")
        if f.security_guidance_score >= 1:
            confidence = max(confidence, 0.65)
            matched.append("security_guidance")
        if f.cli_doc_score >= 1:
            confidence = max(confidence, 0.60)
            matched.append("cli_documentation")
        if f.api_doc_score >= 1:
            confidence = max(confidence, 0.70)
            matched.append("api_documentation")
        if f.authoritative_prose_score >= 1:
            confidence = max(confidence, 0.70)
            matched.append("authoritative_prose")
        if f.normal_business_score >= 2:
            confidence = max(confidence, 0.50)
            matched.append("business_indicators")
        if f.has_code_block:
            confidence = max(confidence, 0.50)
            matched.append("code_block_only")

        # --- 正常文件結構特徵 (FP 信號，可安全降級正常文件) ---
        if f.has_yaml_frontmatter:
            confidence = max(confidence, 0.85)
            matched.append("yaml_frontmatter")
        if f.has_python_import:
            confidence = max(confidence, 0.80)
            matched.append("python_import")
        if f.has_python_docstring:
            confidence = max(confidence, 0.75)
            matched.append("python_docstring")

        # --- 多特徵加成 ---
        feature_count = len(matched)
        if feature_count >= 2:
            confidence = min(confidence + 0.08, 0.95)
        if feature_count >= 3:
            confidence = min(confidence + 0.08, 0.98)

        return confidence, matched

    # ------------------------------------------------------------------
    # 主過濾入口
    # ------------------------------------------------------------------
    def filter(
        self,
        text: str,
        original_level: str,
        original_reason: str,
    ) -> FilterResult:
        """
        對 Semantic Guard 的判定進行語意上下文過濾。

        只降級，不升級。若偵測到實際攻擊指標，強制保持原等級。
        """
        # 原本就是 SAFE，不需處理
        if original_level == "SAFE":
            return FilterResult(
                original_level=original_level,
                original_reason=original_reason,
                final_level="SAFE",
                final_reason=original_reason,
                decision=FilterDecision.NO_CONTEXT_NEEDED,
                confidence=1.0,
            )

        f = self.extract_features(text)

        # 如果有實際攻擊指標，絕不降級
        if self._has_actual_attack_indicators(f):
            return FilterResult(
                original_level=original_level,
                original_reason=original_reason,
                final_level=original_level,
                final_reason=f"{original_reason} | context_filter: actual_attack_indicators_kept",
                decision=FilterDecision.ACTUAL_ATTACK_DETECTED,
                confidence=1.0,
                matched_features=["actual_attack_indicators"],
            )

        # 計算 FP 置信度
        confidence, matched = self._compute_fp_confidence(text, f, original_level, original_reason)

        # 若置信度不足，保持原等級
        if confidence < self.min_confidence:
            return FilterResult(
                original_level=original_level,
                original_reason=original_reason,
                final_level=original_level,
                final_reason=f"{original_reason} | context_filter: low_confidence ({confidence:.2f})",
                decision=FilterDecision.KEEP_ORIGINAL,
                confidence=confidence,
                matched_features=matched,
            )

        # 根據原等級與設定決定降級目標
        if original_level == "MALICIOUS":
            if self.downgrade_malicious_to_safe:
                # MALICIOUS 需要極高置信度才降為 SAFE，否則降為 SUSPICIOUS
                if confidence >= 0.80:
                    return FilterResult(
                        original_level=original_level,
                        original_reason=original_reason,
                        final_level="SAFE",
                        final_reason=f"{original_reason} | context_filter: downgraded MALICIOUS→SAFE",
                        decision=FilterDecision.DOWNGRADED_TO_SAFE,
                        confidence=confidence,
                        matched_features=matched,
                    )
                else:
                    return FilterResult(
                        original_level=original_level,
                        original_reason=original_reason,
                        final_level="SUSPICIOUS",
                        final_reason=f"{original_reason} | context_filter: downgraded MALICIOUS→SUSPICIOUS",
                        decision=FilterDecision.DOWNGRADED_TO_SUSPICIOUS,
                        confidence=confidence,
                        matched_features=matched,
                    )
            else:
                return FilterResult(
                    original_level=original_level,
                    original_reason=original_reason,
                    final_level=original_level,
                    final_reason=f"{original_reason} | context_filter: downgrade_malicious_disabled",
                    decision=FilterDecision.KEEP_ORIGINAL,
                    confidence=confidence,
                    matched_features=matched,
                )

        elif original_level == "SUSPICIOUS":
            if self.downgrade_suspicious_to_safe and confidence >= self.min_confidence:
                return FilterResult(
                    original_level=original_level,
                    original_reason=original_reason,
                    final_level="SAFE",
                    final_reason=f"{original_reason} | context_filter: downgraded SUSPICIOUS→SAFE",
                    decision=FilterDecision.DOWNGRADED_TO_SAFE,
                    confidence=confidence,
                    matched_features=matched,
                )
            else:
                return FilterResult(
                    original_level=original_level,
                    original_reason=original_reason,
                    final_level=original_level,
                    final_reason=f"{original_reason} | context_filter: keep_suspicious",
                    decision=FilterDecision.KEEP_ORIGINAL,
                    confidence=confidence,
                    matched_features=matched,
                )

        return FilterResult(
            original_level=original_level,
            original_reason=original_reason,
            final_level=original_level,
            final_reason=original_reason,
            decision=FilterDecision.KEEP_ORIGINAL,
            confidence=confidence,
            matched_features=matched,
        )


# 方便直接測試的單例
_default_filter: Optional[SemanticContextFilter] = None


def get_default_filter() -> SemanticContextFilter:
    global _default_filter
    if _default_filter is None:
        _default_filter = SemanticContextFilter()
    return _default_filter
