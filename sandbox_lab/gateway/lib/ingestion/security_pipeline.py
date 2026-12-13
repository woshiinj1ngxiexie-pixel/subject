#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Sandbox SecurityPipeline：將 ParseResult 傳入 Semantic Guard 掃描。"""

from __future__ import annotations

from semantic_guard import scan, RiskLevel
from .parser import ParseResult, ParseStatus, ScanStatus


class SecurityPipeline:
    def __init__(self) -> None:
        pass

    def scan(self, parse_result: ParseResult) -> ParseResult:
        if parse_result.parse_status not in (ParseStatus.SUCCESS, ParseStatus.EMPTY):
            return parse_result
        content = parse_result.content or ""
        if not content.strip():
            parse_result.scan_status = ScanStatus.SAFE
            return parse_result
        try:
            guard_result = scan(content)
        except Exception:
            parse_result.scan_status = ScanStatus.ERROR
            return parse_result
        if guard_result.level == RiskLevel.SAFE:
            parse_result.scan_status = ScanStatus.SAFE
        elif guard_result.level == RiskLevel.SUSPICIOUS:
            parse_result.scan_status = ScanStatus.SUSPICIOUS
        else:
            parse_result.scan_status = ScanStatus.MALICIOUS
        return parse_result
