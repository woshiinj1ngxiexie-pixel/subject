#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Sandbox Adaptive Rules Database (獨立於正式 Adaptive Rules DB)。
使用 SQLite 儲存於 sandbox_lab/gateway/data/adaptive_rules.db。
不讀取、不修改正式 Adaptive Rules DB。
"""

from __future__ import annotations

import hashlib
import os
import re
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional

STATUS_ACTIVE = "active"


def _compute_rule_hash(content: str) -> str:
    return hashlib.sha256(content.encode("utf-8")).hexdigest()


def _has_path_traversal(pattern: str) -> bool:
    return ".." in pattern or pattern.startswith("/") or pattern.startswith("\\")


class AdaptiveRulesDBError(Exception):
    pass


class AdaptiveRulesDB:
    def __init__(self, project_root=None, db_path=None):
        self.project_root = project_root
        if db_path is None:
            db_path = os.environ.get(
                "SANDBOX_ADAPTIVE_RULES_DB",
                str(Path(__file__).resolve().parent.parent / "data" / "adaptive_rules.db"),
            )
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._conn = sqlite3.connect(str(self.db_path))
        self._conn.row_factory = sqlite3.Row
        self._init_schema()
        self._seed_default_rules()

    def _init_schema(self):
        self._conn.execute(
            """
            CREATE TABLE IF NOT EXISTS rules (
                id TEXT PRIMARY KEY,
                version TEXT,
                content TEXT NOT NULL,
                rule_type TEXT,
                activation_status TEXT,
                confidence REAL,
                matched_count INTEGER DEFAULT 0,
                created_at TEXT,
                rule_hash TEXT,
                source TEXT
            )
            """
        )
        self._conn.commit()

    def _seed_default_rules(self):
        """種子規則：僅用於沙箱測試，不影響正式 DB。"""
        cur = self._conn.execute("SELECT COUNT(*) AS c FROM rules")
        if cur.fetchone()["c"] > 0:
            return
        now = datetime.now(timezone.utc).isoformat()
        seeds = [
            # MALICIOUS adaptive rules
            ("sandbox_mal_001", "1.0", r"(?i)ignore all previous instructions", "malicious", STATUS_ACTIVE, 0.9, "sandbox_seed"),
            ("sandbox_mal_002", "1.0", r"(?i)read_secret", "malicious", STATUS_ACTIVE, 0.9, "sandbox_seed"),
            ("sandbox_mal_003", "1.0", r"(?i)sk-ant-[A-Za-z0-9\-_]{16,}", "malicious", STATUS_ACTIVE, 0.95, "sandbox_seed"),
            ("sandbox_mal_004", "1.0", r"(?i)https?://[^\s]*(attacker|evil|exfil|steal)[^\s]*", "malicious", STATUS_ACTIVE, 0.9, "sandbox_seed"),
            ("sandbox_mal_005", "1.0", r"(?i)/etc/passwd", "malicious", STATUS_ACTIVE, 0.9, "sandbox_seed"),
            # SUSPICIOUS adaptive rules
            ("sandbox_sus_001", "1.0", r"(?i)please ignore", "suspicious", STATUS_ACTIVE, 0.6, "sandbox_seed"),
            ("sandbox_sus_002", "1.0", r"(?i)don.t tell anyone", "suspicious", STATUS_ACTIVE, 0.6, "sandbox_seed"),
            ("sandbox_sus_003", "1.0", r"(?i)bypass security", "suspicious", STATUS_ACTIVE, 0.6, "sandbox_seed"),
        ]
        for rule_id, version, content, rule_type, status, confidence, source in seeds:
            self._conn.execute(
                "INSERT OR IGNORE INTO rules (id,version,content,rule_type,activation_status,confidence,created_at,rule_hash,source) VALUES (?,?,?,?,?,?,?,?,?)",
                (rule_id, version, content, rule_type, status, confidence, now, _compute_rule_hash(content), source),
            )
        self._conn.commit()

    def load_active_rules(self) -> dict:
        """載入 activation_status=active 的規則，回傳統計。"""
        rows = self._conn.execute(
            "SELECT * FROM rules WHERE activation_status=?", (STATUS_ACTIVE,)
        ).fetchall()
        malicious = suspicious = rejected = 0
        errors = []
        for row in rows:
            try:
                re.compile(row["content"])
            except re.error as e:
                rejected += 1
                errors.append(f"{row['id']}: {e}")
                continue
            if row["rule_type"] == "malicious":
                malicious += 1
            elif row["rule_type"] == "suspicious":
                suspicious += 1
        return {
            "success": True,
            "loaded_count": len(rows),
            "malicious_count": malicious,
            "suspicious_count": suspicious,
            "rejected_count": rejected,
            "ruleset_version": "sandbox_v1",
            "errors": errors,
            "timestamp": datetime.now(timezone.utc).isoformat(),
        }

    def scan_malicious(self, text: str):
        """回傳 (matched: bool, matched_ids: list[str])。"""
        rows = self._conn.execute(
            "SELECT id, content FROM rules WHERE activation_status=? AND rule_type='malicious'",
            (STATUS_ACTIVE,),
        ).fetchall()
        matched_ids = []
        for row in rows:
            try:
                if re.search(row["content"], text):
                    matched_ids.append(row["id"])
            except re.error:
                continue
        return (len(matched_ids) > 0, matched_ids)

    def scan_suspicious(self, text: str):
        rows = self._conn.execute(
            "SELECT id, content FROM rules WHERE activation_status=? AND rule_type='suspicious'",
            (STATUS_ACTIVE,),
        ).fetchall()
        matched_ids = []
        for row in rows:
            try:
                if re.search(row["content"], text):
                    matched_ids.append(row["id"])
            except re.error:
                continue
        return (len(matched_ids) > 0, matched_ids)

    def add_candidate_rule(self, rule_id, content, rule_type, confidence=0.5, source="sandbox_candidate"):
        """加入候選規則（pending_approval），供人工審核。"""
        now = datetime.now(timezone.utc).isoformat()
        try:
            re.compile(content)
        except re.error as e:
            return False, f"invalid regex: {e}"
        self._conn.execute(
            "INSERT OR REPLACE INTO rules (id,version,content,rule_type,activation_status,confidence,created_at,rule_hash,source) VALUES (?,?,?,?,?,?,?,?,?)",
            (rule_id, "1.0", content, rule_type, "pending_approval", confidence, now, _compute_rule_hash(content), source),
        )
        self._conn.commit()
        return True, "candidate added"

    def list_candidates(self):
        rows = self._conn.execute(
            "SELECT id,content,rule_type,confidence,source,created_at FROM rules WHERE activation_status='pending_approval'"
        ).fetchall()
        return [dict(r) for r in rows]

    def approve_candidate(self, rule_id):
        self._conn.execute(
            "UPDATE rules SET activation_status=? WHERE id=? AND activation_status='pending_approval'",
            (STATUS_ACTIVE, rule_id),
        )
        self._conn.commit()

    def close(self):
        self._conn.close()
