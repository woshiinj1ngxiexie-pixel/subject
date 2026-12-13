#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Sandbox Audit Logger：JSONL 格式安全事件審計日誌，不存明文內容。
獨立於正式 audit.log，寫入 sandbox_lab/gateway/data/audit.log。
"""

from __future__ import annotations

import hashlib
import json
import os
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


class AuditLogger:
    def __init__(self, log_path=None):
        if log_path is None:
            log_path = os.environ.get(
                "SANDBOX_AUDIT_LOG",
                str(Path(__file__).resolve().parent.parent / "data" / "audit.log"),
            )
        self.log_path = Path(log_path)
        self.log_path.parent.mkdir(parents=True, exist_ok=True)

    def log(self, *, timestamp, tool_name, risk_level, disposition, content_sha256, reason=""):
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
        return hashlib.sha256(text.encode("utf-8")).hexdigest()

    def read_recent(self, limit=200):
        """讀取最近 limit 筆審計紀錄（供控制器/報告使用）。"""
        records = []
        if not self.log_path.exists():
            return records
        with open(self.log_path, "r", encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                try:
                    records.append(json.loads(line))
                except json.JSONDecodeError:
                    continue
        return records[-limit:]
