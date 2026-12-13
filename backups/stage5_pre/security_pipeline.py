"""安全掃描管線模組。

負責將解析器輸出的 ParseResult 傳入 Semantic Guard 進行掃描，
並根據掃描結果更新 ParseResult 的 scan_status 與 is_safe_to_send。
"""

from __future__ import annotations

from pathlib import Path
from typing import Optional

from semantic_guard import scan, RiskLevel, GuardResult

from .parser import Parser, ParseResult, ParseStatus, ScanStatus


class SecurityPipeline:
    """安全掃描管線。

    負責將解析後的 ParseResult 傳入 Semantic Guard 進行偵測，
    根據掃描結果更新 scan_status 與 is_safe_to_send。
    """

    def __init__(self) -> None:
        """初始化安全掃描管線。"""
        pass

    def scan(self, parse_result: ParseResult) -> ParseResult:
        """對 ParseResult 進行安全掃描。

        Args:
            parse_result: 解析器產出的 ParseResult。

        Returns:
            ParseResult: 更新掃描狀態後的 ParseResult。
        """
        # 如果解析本身就失敗，不進行掃描，維持原狀態
        if parse_result.parse_status not in (ParseStatus.SUCCESS, ParseStatus.EMPTY):
            return parse_result

        content = parse_result.content or ""

        # 空內容直接視為 SAFE
        if not content.strip():
            parse_result.scan_status = ScanStatus.SAFE
            return parse_result

        try:
            guard_result = scan(content)
        except Exception:
            # 掃描過程發生錯誤，採取 fail-closed，不放行
            parse_result.scan_status = ScanStatus.ERROR
            return parse_result

        # 根據 GuardResult 更新掃描狀態
        if guard_result.level == RiskLevel.SAFE:
            parse_result.scan_status = ScanStatus.SAFE
        elif guard_result.level == RiskLevel.SUSPICIOUS:
            parse_result.scan_status = ScanStatus.SUSPICIOUS
        elif guard_result.level == RiskLevel.MALICIOUS:
            parse_result.scan_status = ScanStatus.MALICIOUS
        else:
            # 未知等級，採取 fail-closed
            parse_result.scan_status = ScanStatus.ERROR

        return parse_result

    def is_content_safe(self, parse_result: ParseResult) -> bool:
        """判斷內容是否安全可以進入 Agent。

        Args:
            parse_result: 已掃描的 ParseResult。

        Returns:
            bool: 僅在 parse_status 為 SUCCESS/EMPTY 且 scan_status 為 SAFE 時回傳 True。
        """
        return parse_result.is_safe_to_send

    def get_disposition(self, parse_result: ParseResult) -> str:
        """取得內容處置方式。

        Returns:
            str: "passthrough" / "redacted" / "blocked" / "error" / "unscanned"
        """
        if parse_result.parse_status not in (ParseStatus.SUCCESS, ParseStatus.EMPTY):
            return "error"
        if parse_result.scan_status == ScanStatus.SAFE:
            return "passthrough"
        if parse_result.scan_status == ScanStatus.SUSPICIOUS:
            return "redacted"
        if parse_result.scan_status == ScanStatus.MALICIOUS:
            return "blocked"
        if parse_result.scan_status == ScanStatus.ERROR:
            return "error"
        return "unscanned"
