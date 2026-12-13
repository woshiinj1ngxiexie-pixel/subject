#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Sandbox QuarantineManager：隔離判定為 SUSPICIOUS/MALICIOUS 的內容。"""

from __future__ import annotations

import hashlib
import json
import os
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional

from .parser import ParseResult, ScanStatus
from audit_logger import AuditLogger


class QuarantineManager:
    def __init__(self, audit_logger: Optional[AuditLogger] = None, quarantine_dir=None):
        if quarantine_dir is None:
            quarantine_dir = os.environ.get(
                "SANDBOX_QUARANTINE_DIR",
                str(Path(__file__).resolve().parent.parent / "data" / "quarantine"),
            )
        self.quarantine_dir = Path(quarantine_dir)
        self.quarantine_dir.mkdir(parents=True, exist_ok=True)
        self.audit_logger = audit_logger or AuditLogger()
        self._counter = 0

    def quarantine(
        self,
        parsed: ParseResult,
        risk_level: str,
        reason: str,
        server_name: str = "default",
        tool_name: str = "",
    ) -> str:
        self._counter += 1
        q_id = f"q-{self._counter:06d}-{hashlib.sha256(os.urandom(8)).hexdigest()[:8]}"
        record = {
            "quarantine_id": q_id,
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "server_name": server_name,
            "tool_name": tool_name,
            "risk_level": risk_level,
            "reason": reason,
            "content_sha256": AuditLogger.sha256(parsed.content or ""),
            "source_id": parsed.source_id,
        }
        q_path = self.quarantine_dir / f"{q_id}.json"
        with open(q_path, "w", encoding="utf-8") as f:
            json.dump(record, f, ensure_ascii=False)
        # 不寫入明文內容；僅寫入審計雜湊
        self.audit_logger.log(
            timestamp=record["timestamp"],
            tool_name=f"{server_name}:{tool_name}",
            risk_level=risk_level,
            disposition="quarantined",
            content_sha256=record["content_sha256"],
            reason=f"quarantine_id={q_id}; {reason}",
        )
        return q_id
