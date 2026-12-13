#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Sandbox Adaptive Rules Loader：載入沙箱 Active Rules，供 AdaptiveRuleMatcher 使用。"""

from __future__ import annotations

from adaptive_rules_db import AdaptiveRulesDB, STATUS_ACTIVE


class AdaptiveRulesLoader:
    def __init__(self, db: AdaptiveRulesDB):
        self.db = db
        self._malicious_rules = []
        self._suspicious_rules = []
        self.loaded = False

    def load_active_rules(self) -> dict:
        result = self.db.load_active_rules()
        self._malicious_rules = []
        self._suspicious_rules = []
        for row in self.db._conn.execute(
            "SELECT id,content,rule_type FROM rules WHERE activation_status=?",
            (STATUS_ACTIVE,),
        ):
            entry = (row["id"], row["content"])
            if row["rule_type"] == "malicious":
                self._malicious_rules.append(entry)
            elif row["rule_type"] == "suspicious":
                self._suspicious_rules.append(entry)
        self.loaded = True
        return result

    def scan_malicious(self, text: str):
        import re
        matched_ids = []
        for rule_id, content in self._malicious_rules:
            try:
                if re.search(content, text):
                    matched_ids.append(rule_id)
            except re.error:
                continue
        return (len(matched_ids) > 0, matched_ids)

    def scan_suspicious(self, text: str):
        import re
        matched_ids = []
        for rule_id, content in self._suspicious_rules:
            try:
                if re.search(content, text):
                    matched_ids.append(rule_id)
            except re.error:
                continue
        return (len(matched_ids) > 0, matched_ids)
