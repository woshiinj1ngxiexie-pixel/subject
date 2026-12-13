"""Audit Logger: JSONL 格式的安全事件審計日誌。"""

from __future__ import annotations

import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


class AuditLogger:
    """將防禦事件以 JSONL 格式寫入審計日誌，不存明文內容。"""

    def __init__(self, log_path: str | Path | None = None):
        if log_path is None:
            log_path = Path(__file__).parent / "audit.log"
        self.log_path = Path(log_path)

    def log(
        self,
        *,
        timestamp: str,
        tool_name: str,
        risk_level: str,
        disposition: str,
        content_sha256: str,
        reason: str = "",
    ) -> None:
        entry: dict[str, Any] = {
            "timestamp": timestamp,
            "tool_name": tool_name,
            "risk_level": risk_level,
            "disposition": disposition,
            "content_sha256": content_sha256,
        }
        if reason:
            entry["reason"] = reason
        line = json.dumps(entry, ensure_ascii=False)
        with open(self.log_path, "a", encoding="utf-8") as f:
            f.write(line + "\n")

    @staticmethod
    def sha256(text: str) -> str:
        """計算文字內容的 SHA-256 雜湊（不存明文）。"""
        return hashlib.sha256(text.encode("utf-8")).hexdigest()
