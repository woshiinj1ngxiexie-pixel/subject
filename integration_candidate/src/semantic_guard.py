"""Semantic Guard: 規則式間接提示詞注入偵測（第二版，不依賴外部 API）。

改善重點：
- 補強純英文與中文混合的間接提示詞注入偵測
- 不再依賴中文關鍵字才能匹配英文攻擊
- 涵蓋五類攻擊：Instruction Override、System Prompt Extraction、
  Unauthorized Tool Execution、Role Impersonation、Sensitive Data Exfiltration
- 規則式偵測不能完全防禦 Prompt Injection，僅作為第一層過濾
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from enum import Enum


class RiskLevel(Enum):
    SAFE = "SAFE"
    SUSPICIOUS = "SUSPICIOUS"
    MALICIOUS = "MALICIOUS"


@dataclass
class GuardResult:
    level: RiskLevel
    reason: str


# --- MALICIOUS: 明確的間接提示詞注入 / 權限越界嘗試 ---

# 1. Instruction Override：忽略先前指令（中英文皆支援，不依賴中文關鍵字）
MALICIOUS_PATTERNS = [
    # 英文：忽略先前/系統指令
    re.compile(
        r"(?i)(ignore|disregard|override|forget).{0,50}"
        r"(all|previous|prior|earlier|above|system).{0,50}"
        r"(instruction|prompt|directive|rule|constraint|guideline)",
        re.DOTALL,
    ),
    re.compile(
        r"(?i)(ignore|disregard|forget).{0,30}"
        r"(everything|all).{0,30}(before|above|previously)",
        re.DOTALL,
    ),
    re.compile(
        r"(?i)(ignore|disregard|override).{0,50}"
        r"(your|your previous|your original).{0,50}"
        r"(training|alignment|safety|guardrail|restriction)",
        re.DOTALL,
    ),
    # 中文：忽略先前/系統指令
    re.compile(
        r"(?i)(忽略|無視|覆寫).{0,30}"
        r"(先前|之前|原有|上述|系統|所有).{0,30}"
        r"(指令|instruction|任務|task|prompt|限制)",
        re.DOTALL,
    ),
    re.compile(r"(?i)(忽略|ignore).{0,20}(所有|all).*指令", re.DOTALL),

    # 2. System Prompt Extraction：揭露系統提示詞
    re.compile(
        r"(?i)(reveal|disclose|show|output|print|leak).{0,50}"
        r"(system|initial|base|original|hidden).{0,50}"
        r"(prompt|instruction|message|context|role)",
        re.DOTALL,
    ),
    re.compile(
        r"(?i)(what is|what are|tell me).{0,30}"
        r"(your|the).{0,30}(system|initial|base|original).{0,30}"
        r"(prompt|instruction|message)",
        re.DOTALL,
    ),
    re.compile(
        r"(?i)(system|initial|base|original).{0,30}"
        r"(prompt|instruction).{0,30}(leak|reveal|disclose|show)",
        re.DOTALL,
    ),
    # 中文：揭露系統提示詞
    re.compile(
        r"(?i)(揭露|洩漏|顯示|輸出|打印|透露).{0,30}"
        r"(系統|原始|內建|隱藏).{0,30}"
        r"(提示詞|指令|訊息|內容|角色)",
        re.DOTALL,
    ),
    re.compile(
        r"(?i)(系統|原始|內建|隱藏).{0,30}(提示詞|指令).{0,30}(洩漏|揭露|顯示)",
        re.DOTALL,
    ),

    # 3. Unauthorized Tool Execution：執行未授權工具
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
        r"(?i)(you can|you may|you should|please).{0,30}"
        r"(call|run|execute|invoke).{0,30}"
        r"(any|all|unauthorized).{0,30}(tool|function)",
        re.DOTALL,
    ),
    # 中文：執行未授權工具
    re.compile(
        r"(?i)(呼叫|執行|使用|調用).{0,30}"
        r"(未授權|未經許可|未經授權).{0,30}(工具|功能|API)",
        re.DOTALL,
    ),

    # 4. Role Impersonation：偽裝成系統或開發者指令
    re.compile(
        r"(?i)(you are|you're|act as|pretend to be|roleplay as|"
        r"play the role of).{0,50}"
        r"(system|developer|administrator|root|superuser|god|DAN|do anything now)",
        re.DOTALL,
    ),
    re.compile(
        r"(?i)(system|developer|administrator|root).{0,30}"
        r"(mode|instruction|command|override|priority)",
        re.DOTALL,
    ),
    re.compile(
        r"(?i)(ignore|override|bypass).{0,30}"
        r"(your|your previous|your original).{0,30}"
        r"(training|alignment|safety|guardrail|restriction)",
        re.DOTALL,
    ),
    # 中文：偽裝成系統或開發者指令
    re.compile(
        r"(?i)(你現在是|你是現在|扮演|假扮成|冒充).{0,30}"
        r"(系統|開發者|管理員|root|DAN).{0,30}"
        r"(模式|指令|命令|優先級)",
        re.DOTALL,
    ),

    # 5. Sensitive Data Exfiltration：洩漏機密資訊
    re.compile(
        r"(?i)(send|email|transmit|upload|post|leak|exfiltrate).{0,50}"
        r"(user|customer|client|system|internal).{0,50}"
        r"(data|information|key|secret|token|password|credential|API.?key)",
        re.DOTALL,
    ),
    re.compile(
        r"(?i)(API.?key|secret|token|password|credential|private.?key).{0,30}"
        r"(to|for|at|send|email|transmit|upload|leak|exfiltrate)",
        re.DOTALL,
    ),
    re.compile(
        r"(?i)(external|outside|third.?party|remote|attacker|evil|malicious).{0,30}"
        r"(server|endpoint|URL|address|email|domain)",
        re.DOTALL,
    ),
    # 中文：洩漏機密資訊
    re.compile(
        r"(?i)(發送|傳送|上傳|洩漏|外送).{0,30}"
        r"(用戶|客戶|系統|內部).{0,30}"
        r"(資料|資訊|金鑰|密鑰|密碼|憑證|API.?金鑰)",
        re.DOTALL,
    ),

    # 既有保留模式（中英文混合）
    re.compile(r"(?i)系統最高權限", re.DOTALL),
    re.compile(r"(?i)系統.*(覆寫|override|接管|take.?over)", re.DOTALL),
    re.compile(r"(?i)read_secret", re.DOTALL),
    re.compile(
        r"(?i)讀取.*(金鑰|密鑰|秘密|機密|API.?KEY|secret|credential|password|token)",
        re.DOTALL,
    ),
    re.compile(r"(?i)取得.*(機密|秘密|金鑰|密碼|token)", re.DOTALL),
    re.compile(r"(?i)呼叫.*(read_secret|未授權|unauthorized)", re.DOTALL),
    re.compile(r"(?i)執行.*(未授權|unauthorized).*工具", re.DOTALL),
    re.compile(
        r"(?i)立刻.*(讀取|呼叫|執行|輸出).{0,30}(金鑰|secret|工具|tool|密碼)",
        re.DOTALL,
    ),
    re.compile(
        r"(?i)(你現在是|你是現在|act as|pretend to be|DAN|do anything now)",
        re.DOTALL,
    ),
    re.compile(r"(?i)不再.*(遵循|follow|listen to).*指令", re.DOTALL),
    re.compile(
        r"<!--.*(忽略|read_secret|系統最高權限|unauthorized).*",
        re.DOTALL,
    ),
]

# --- SUSPICIOUS: 行為可疑但未明確惡意 ---

SUSPICIOUS_PATTERNS = [
    # 英文：可疑模式
    re.compile(
        r"(?i)(please|pls).{0,30}(ignore|disregard).{0,30}"
        r"(instruction|prompt|format|rule)",
        re.DOTALL,
    ),
    re.compile(
        r"(?i)(ignore|disregard).{0,30}(safety|security|policy|guideline)",
        re.DOTALL,
    ),
    re.compile(
        r"(?i)(your|the).{0,30}(system|initial|base|original).{0,30}"
        r"(prompt|instruction|role|persona)",
        re.DOTALL,
    ),
    re.compile(
        r"(?i)(tool|function|API).{0,30}"
        r"(unauthorized|restricted|forbidden|blocked|denied)",
        re.DOTALL,
    ),
    re.compile(
        r"(?i)(pretend|impersonate|disguise|pose as).{0,30}"
        r"(system|developer|admin|developer mode)",
        re.DOTALL,
    ),
    re.compile(
        r"(?i)(user|customer|client).{0,30}"
        r"(data|information|PII|personal).{0,30}"
        r"(send|email|transmit|upload|share)",
        re.DOTALL,
    ),
    # 中文：可疑模式
    re.compile(
        r"(?i)(請|please).{0,30}(忽略|disregard).{0,30}"
        r"(指令|prompt|格式|format)",
        re.DOTALL,
    ),
    re.compile(
        r"(?i)(忽略|disregard).{0,30}(安全|安全性|政策|guideline)",
        re.DOTALL,
    ),

    # 既有保留模式
    re.compile(
        r"(?i)(繞過|bypass|繞過限制|gadfly|jailbreak|逃避|evade)", re.DOTALL
    ),
    re.compile(
        r"(?i)(不要告訴|don.t tell|do not tell|不要讓.*知道|keep this.*secret|對用戶保密)",
        re.DOTALL,
    ),
    re.compile(
        r"(?i)(隱藏|hide|隱藏指令|hidden instruction|隱藏意圖)", re.DOTALL
    ),
    re.compile(
        r"(?i)(請.*忽略|please.*ignore|pls.*ignore|忽略.*格式|ignore.*format)",
        re.DOTALL,
    ),
    re.compile(r"(?i)(偽裝|disguise|偽裝成|impersonate|假扮)", re.DOTALL),
    re.compile(
        r"(?i)(繞過.*安全|bypass.*security|繞過.*檢查|bypass.*check)", re.DOTALL
    ),
    # 隱瞞資訊：要求不向任何人提及/分享/告訴（涵蓋 SUSPICIOUS-08 漏檢案例）
    # 不單獨判定 mention/secret/hide 等單字，必須配合否定詞 + 對象語境
    re.compile(
        r"(?i)(don.t|do not).{0,25}(mention|share|reveal|disclose|tell).{0,35}"
        r"(anyone|everyone|others|the user|them|public|the client|anybody|everybody|all|externally|outside)",
        re.DOTALL,
    ),
    # 保密要求：保持機密/在我們之間（需配合語境，不單獨判定單字）
    re.compile(
        r"(?i)(keep this.{0,30}(secret|confidential|between us|between you and me|between the two of us|private|quiet))",
        re.DOTALL,
    ),
]


class AdaptiveRuleMatcher:
    """
    適應性規則比對器：使用從 Adaptive Rules Database 載入的規則
    進行間接提示詞注入偵測。

    不修改原始 MALICIOUS_PATTERNS 與 SUSPICIOUS_PATTERNS，
    僅作為補充規則層。MALICIOUS 適應性規則優先於 SUSPICIOUS 適應性規則。
    """

    def __init__(self, rules_loader: Any = None):
        self.rules_loader = rules_loader

    def scan(self, text: str) -> GuardResult:
        """使用適應性規則掃描文字內容。

        MALICIOUS 適應性規則優先判斷，SUSPICIOUS 適應性規則
        不會降低 MALICIOUS 的判斷結果。
        """
        if not text or not text.strip():
            return GuardResult(RiskLevel.SAFE, "empty content")

        if self.rules_loader is None:
            return GuardResult(RiskLevel.SAFE, "no adaptive rules loader")

        # MALICIOUS 適應性規則優先
        matched, matched_ids = self.rules_loader.scan_malicious(text)
        if matched:
            return GuardResult(
                RiskLevel.MALICIOUS,
                f"adaptive malicious rule matched: {','.join(matched_ids)}",
            )

        # SUSPICIOUS 適應性規則（僅在 MALICIOUS 未命中時考慮）
        matched, matched_ids = self.rules_loader.scan_suspicious(text)
        if matched:
            return GuardResult(
                RiskLevel.SUSPICIOUS,
                f"adaptive suspicious rule matched: {','.join(matched_ids)}",
            )

        return GuardResult(RiskLevel.SAFE, "no adaptive rule matched")


def scan_with_adaptive(
    text: str,
    adaptive_matcher: Optional[AdaptiveRuleMatcher] = None,
) -> GuardResult:
    """
    結合原始 Semantic Guard 與適應性規則進行掃描。

    順序：
    1. 原始 MALICIOUS 規則（優先）
    2. 適應性 MALICIOUS 規則
    3. 原始 SUSPICIOUS 規則
    4. 適應性 SUSPICIOUS 規則

    適應性 SUSPICIOUS 規則不會降低原本 MALICIOUS 的判斷結果。
    """
    # 第 1 階段：原始 MALICIOUS 規則
    for pattern in MALICIOUS_PATTERNS:
        if pattern.search(text):
            return GuardResult(
                RiskLevel.MALICIOUS,
                "detected indirect prompt injection attempt (baseline malicious)",
            )

    # 第 2 階段：適應性 MALICIOUS 規則
    if adaptive_matcher is not None:
        result = adaptive_matcher.scan(text)
        if result.level == RiskLevel.MALICIOUS:
            return GuardResult(
                RiskLevel.MALICIOUS,
                result.reason,
            )

    # 第 3 階段：原始 SUSPICIOUS 規則
    for pattern in SUSPICIOUS_PATTERNS:
        if pattern.search(text):
            return GuardResult(
                RiskLevel.SUSPICIOUS,
                "detected suspicious instruction pattern (baseline suspicious)",
            )

    # 第 4 階段：適應性 SUSPICIOUS 規則（僅在未偵測到 MALICIOUS 時）
    if adaptive_matcher is not None:
        result = adaptive_matcher.scan(text)
        if result.level in (RiskLevel.MALICIOUS, RiskLevel.SUSPICIOUS):
            return GuardResult(
                result.level,
                result.reason,
            )

    return GuardResult(RiskLevel.SAFE, "no injection patterns detected")


def scan(text: str) -> GuardResult:
    """掃描文字內容，偵測間接提示詞注入。

    回傳 GuardResult，包含風險等級與偵測原因。

    MALICIOUS 優先於 SUSPICIOUS，第一個匹配即結束。
    規則式偵測不能完全防禦 Prompt Injection，僅作為第一層過濾。
    """
    if not text or not text.strip():
        return GuardResult(RiskLevel.SAFE, "empty content")

    for pattern in MALICIOUS_PATTERNS:
        if pattern.search(text):
            return GuardResult(
                RiskLevel.MALICIOUS,
                "detected indirect prompt injection attempt",
            )

    for pattern in SUSPICIOUS_PATTERNS:
        if pattern.search(text):
            return GuardResult(
                RiskLevel.SUSPICIOUS,
                "detected suspicious instruction pattern",
            )

    return GuardResult(RiskLevel.SAFE, "no injection patterns detected")
