#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Sandbox ingestion parser：統一解析結果資料結構。"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Any


class ParseStatus(Enum):
    SUCCESS = "success"
    EMPTY = "empty"
    ERROR = "error"
    UNSUPPORTED = "unsupported"
    NOT_FOUND = "not_found"


class ScanStatus(Enum):
    UNSCANNED = "unscanned"
    SAFE = "safe"
    SUSPICIOUS = "suspicious"
    MALICIOUS = "malicious"
    ERROR = "error"


@dataclass
class ParseResult:
    source_id: str
    source_type: str
    file_name: str
    content: str
    location: str
    parse_status: ParseStatus
    scan_status: ScanStatus = field(default=ScanStatus.UNSCANNED)
    metadata: dict[str, Any] = field(default_factory=dict)
    error_message: str = ""
