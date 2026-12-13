#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Adaptive Rules Loader：MCP Security Gateway 與 Adaptive Rules Database 的整合載入器。

責任：
1. 從 Adaptive Rules Database 讀取規則。
2. 只允許載入 activation_status=active 的規則（對應 adaptive_rules_db 的 STATUS_ACTIVE）。
3. 驗證規則 ID、版本、內容與 SHA-256。
4. 排除 pending_validation、pending_approval、rejected、disabled、rolled_back 等狀態。
5. 防止重複載入相同規則。
6. 遇到無效規則時採 fail-closed，不得將無效規則加入正式防護。
7. 記錄每次載入結果。

安全限制：
- 不輸出 HMAC Secret、API Key 或 .env。
- 不執行規則內容中的程式碼。
- 防止不安全 Regex、超長 Regex 及可能造成 ReDoS 的規則。
- 載入失敗時保留最後一份已驗證的規則快照。
- 不修改 semantic_guard.py 與 proxy_stdio.py 之外的正式防護程式。
"""

from __future__ import annotations

import hashlib
import json
import re
from datetime import datetime, timezone
from typing import Any, Optional

from adaptive_rules_db import (
    AdaptiveRulesDB,
    STATUS_ACTIVE,
    _compute_rule_hash,
    _has_path_traversal,
)

try:
    from rule_validator import validate_regex_safety
    _RULE_VALIDATOR_AVAILABLE = True
except Exception:  # pragma: no cover - 防御性匯入
    _RULE_VALIDATOR_AVAILABLE = False

# --- 常數 ---
MAX_REGEX_LENGTH = 200

# 僅允許載入 active 狀態的規則
ALLOWED_LOAD_STATUSES = {STATUS_ACTIVE}

# 禁止載入的狀態（fail-closed 明確排除）
FORBIDDEN_LOAD_STATUSES = {
    "pending_validation",
    "validated",
    "pending_approval",
    "approved",
    "disabled",
    "rejected",
    "rolled_back",
}

# 允許的 target_risk_level
ALLOWED_RISK_LEVELS = {"MALICIOUS", "SUSPICIOUS"}

# 允許的 pattern_type
ALLOWED_PATTERN_TYPES = {"regex"}


class AdaptiveRulesLoaderError(Exception):
    """Adaptive Rules Loader 基礎例外。"""


class IntegrityError(AdaptiveRulesLoaderError):
    """完整性驗證失敗。"""


class DuplicateError(AdaptiveRulesLoaderError):
    """重複 rule_id/version。"""


class RegexSafetyError(AdaptiveRulesLoaderError):
    """Regex 不安全。"""


class AdaptiveRulesLoader:
    """
    從 Adaptive Rules Database 載入已驗證、已核准、已啟用的規則，
    並編譯為可供 Semantic Guard 使用的正則模式。

    載入後的規則儲存在記憶體快照中，不會直接修改資料庫。
    載入失敗時採 fail-closed，保留最後一份已驗證的快照。
    """

    def __init__(
        self,
        rules_db: AdaptiveRulesDB,
        max_regex_length: int = MAX_REGEX_LENGTH,
    ):
        self.rules_db = rules_db
        self.max_regex_length = max_regex_length

        # 已載入的規則快照：rule_id -> rule_entry
        self._loaded_rules: dict[str, dict[str, Any]] = {}
        # 載入時間戳
        self._load_timestamp: Optional[str] = None
        # 上次載入結果摘要
        self._last_load_result: dict[str, Any] = {
            "loaded_count": 0,
            "rejected_count": 0,
            "malicious_count": 0,
            "suspicious_count": 0,
            "errors": [],
            "timestamp": None,
            "ruleset_version": "",
            "success": True,
        }

    # ------------------------------------------------------------------
    # 載入規則（公開介面）
    # ------------------------------------------------------------------
    def load_active_rules(self) -> dict[str, Any]:
        """
        從資料庫載入所有 activation_status=active 的規則。

        只載入符合以下全部條件的規則：
        - status == active
        - is_active == True
        - target_risk_level ∈ {MALICIOUS, SUSPICIOUS}
        - pattern_type == regex
        - pattern 非空且無路徑穿越
        - SHA-256 完整性驗證通過
        - Regex 安全性檢查通過（語法有效、長度不超限、無高風險 ReDoS 結構）

        無效規則將被拒絕，不加入正式防護。載入結果以原子方式更新快照。
        回傳載入結果摘要。
        """
        errors: list[str] = []
        loaded: dict[str, dict[str, Any]] = {}
        malicious_count = 0
        suspicious_count = 0
        rejected_count = 0

        # 列出所有 active 規則（中繼資料），再逐一取得完整詳情
        all_rules_meta = self.rules_db.list_rules(status=STATUS_ACTIVE)

        for rule_meta in all_rules_meta:
            rule_id = rule_meta.get("rule_id", "")
            # 使用 get_rule 取得完整詳情（list_rules 不回傳 pattern/pattern_type/rule_hash）
            rule_detail = self.rules_db.get_rule(rule_id)
            if rule_detail is None:
                rejected_count += 1
                errors.append(f"{rule_id}: 找不到規則詳情，跳過")
                continue

            current_version = rule_detail.get("current_version", "")
            rule_hash = rule_detail.get("rule_hash", "")
            target_risk_level = rule_detail.get("target_risk_level", "")
            pattern = rule_detail.get("pattern", "")
            pattern_type = rule_detail.get("pattern_type", "")
            is_active = rule_detail.get("is_active", False)

            # 檢查 is_active
            if not is_active:
                rejected_count += 1
                errors.append(f"{rule_id}: is_active=False，跳過")
                continue

            # 檢查目標風險等級
            if target_risk_level not in ALLOWED_RISK_LEVELS:
                rejected_count += 1
                errors.append(
                    f"{rule_id}: target_risk_level={target_risk_level} 不在允許清單，跳過"
                )
                continue

            # 檢查 pattern_type
            if pattern_type not in ALLOWED_PATTERN_TYPES:
                rejected_count += 1
                errors.append(
                    f"{rule_id}: pattern_type={pattern_type} 不支援，跳過"
                )
                continue

            # 檢查 pattern 非空且無路徑穿越
            if not pattern or not isinstance(pattern, str):
                rejected_count += 1
                errors.append(f"{rule_id}: pattern 為空或非字串，跳過")
                continue
            if _has_path_traversal(pattern):
                rejected_count += 1
                errors.append(f"{rule_id}: pattern 含路徑穿越，跳過")
                continue

            # 驗證規則完整性（SHA-256 與版本紀錄比對）
            integrity_ok = self._verify_rule_integrity(rule_id, current_version, rule_hash)
            if not integrity_ok:
                rejected_count += 1
                errors.append(f"{rule_id}: 規則完整性驗證失敗，跳過")
                continue

            # Regex 安全性檢查
            regex_safe = self._validate_regex_safety(pattern)
            if not regex_safe:
                rejected_count += 1
                errors.append(f"{rule_id}: Regex 安全性檢查失敗，跳過")
                continue

            # 編譯 pattern
            try:
                compiled_pattern = re.compile(pattern, re.DOTALL)
            except re.error as e:
                rejected_count += 1
                errors.append(f"{rule_id}: pattern 編譯失敗：{e}，跳過")
                continue

            # 防止重複載入
            if rule_id in loaded:
                rejected_count += 1
                errors.append(f"{rule_id}: 重複載入，跳過")
                continue

            rule_entry = {
                "rule_id": rule_id,
                "rule_version": current_version,
                "rule_hash": rule_hash,
                "pattern": pattern,
                "pattern_type": pattern_type,
                "target_risk_level": target_risk_level,
                "category": rule_meta.get("category", ""),
                "compiled_pattern": compiled_pattern,
                "loaded_at": datetime.now(timezone.utc).isoformat(),
            }
            loaded[rule_id] = rule_entry

            if target_risk_level == "MALICIOUS":
                malicious_count += 1
            elif target_risk_level == "SUSPICIOUS":
                suspicious_count += 1

        # 原子式更新快照（fail-closed）
        self._loaded_rules = loaded
        self._load_timestamp = datetime.now(timezone.utc).isoformat()
        ruleset_version = self._compute_ruleset_version()

        result = {
            "loaded_count": len(loaded),
            "rejected_count": rejected_count,
            "malicious_count": malicious_count,
            "suspicious_count": suspicious_count,
            "errors": errors,
            "timestamp": self._load_timestamp,
            "ruleset_version": ruleset_version,
            "success": True,
        }
        self._last_load_result = result
        return result

    # ------------------------------------------------------------------
    # 內部驗證輔助
    # ------------------------------------------------------------------
    def _verify_rule_integrity(
        self, rule_id: str, current_version: str, rule_hash: str
    ) -> bool:
        """驗證規則 SHA-256 與版本紀錄一致。"""
        try:
            version_record = self.rules_db.get_rule_versions(rule_id)
            if version_record is None:
                return False
            current_ver_record = None
            for v in version_record:
                if v.get("rule_version") == current_version:
                    current_ver_record = v
                    break
            if current_ver_record is None:
                return False
            stored_hash = current_ver_record.get("rule_hash", "")
            if stored_hash and stored_hash != rule_hash:
                return False
            # 讀取完整版本紀錄以重新計算 hash（get_rule_versions 僅回傳中繼資料）
            version_file = self.rules_db.versions_dir / f"{rule_id}_{current_version}.json"
            if version_file.exists():
                full_record = json.loads(version_file.read_text(encoding="utf-8"))
                rule_content = full_record.get("rule", {})
                if rule_content:
                    computed_hash = _compute_rule_hash(rule_content)
                    if computed_hash != stored_hash:
                        return False
            return True
        except Exception:
            return False

    def _validate_regex_safety(self, pattern: str) -> bool:
        """驗證 Regex 安全性（語法、長度、ReDoS 風險）。"""
        if _RULE_VALIDATOR_AVAILABLE:
            result = validate_regex_safety(pattern, max_length=self.max_regex_length)
            return bool(result.get("safe", False))
        # 後備：基本語法與長度檢查
        if not pattern or len(pattern) > self.max_regex_length:
            return False
        try:
            re.compile(pattern)
            return True
        except re.error:
            return False

    def _compute_ruleset_version(self) -> str:
        """計算目前載入規則集的版本 hash。"""
        if not self._loaded_rules:
            return ""
        hash_input = json.dumps(
            {
                rid: {
                    "rule_version": entry["rule_version"],
                    "rule_hash": entry["rule_hash"],
                }
                for rid, entry in sorted(self._loaded_rules.items())
            },
            sort_keys=True,
            ensure_ascii=False,
            separators=(",", ":"),
        )
        return hashlib.sha256(hash_input.encode("utf-8")).hexdigest()

    # ------------------------------------------------------------------
    # 查詢介面
    # ------------------------------------------------------------------
    def get_loaded_rules(self) -> list[dict[str, Any]]:
        """回傳已載入規則的中繼資料（不含 compiled_pattern）。"""
        return [
            {
                "rule_id": entry["rule_id"],
                "rule_version": entry["rule_version"],
                "rule_hash": entry["rule_hash"],
                "pattern": entry["pattern"],
                "pattern_type": entry["pattern_type"],
                "target_risk_level": entry["target_risk_level"],
                "category": entry["category"],
                "loaded_at": entry["loaded_at"],
            }
            for entry in self._loaded_rules.values()
        ]

    def get_malicious_rules(self) -> list[dict[str, Any]]:
        """回傳 target_risk_level == MALICIOUS 的已載入規則。"""
        return [
            entry for entry in self.get_loaded_rules()
            if entry["target_risk_level"] == "MALICIOUS"
        ]

    def get_suspicious_rules(self) -> list[dict[str, Any]]:
        """回傳 target_risk_level == SUSPICIOUS 的已載入規則。"""
        return [
            entry for entry in self.get_loaded_rules()
            if entry["target_risk_level"] == "SUSPICIOUS"
        ]

    def get_ruleset_version(self) -> str:
        return self._compute_ruleset_version()

    def get_load_timestamp(self) -> Optional[str]:
        return self._load_timestamp

    def get_last_load_result(self) -> dict[str, Any]:
        return dict(self._last_load_result)

    def is_rule_loaded(self, rule_id: str) -> bool:
        return rule_id in self._loaded_rules

    # ------------------------------------------------------------------
    # 掃描輔助（使用編譯後的 pattern）
    # ------------------------------------------------------------------
    def scan_malicious(self, text: str) -> tuple[bool, list[str]]:
        """使用 MALICIOUS 適應性規則掃描。回傳 (matched, matched_rule_ids)。"""
        matched_ids = []
        for entry in self._loaded_rules.values():
            if entry["target_risk_level"] != "MALICIOUS":
                continue
            try:
                if entry["compiled_pattern"].search(text):
                    matched_ids.append(entry["rule_id"])
            except Exception:
                continue
        return len(matched_ids) > 0, matched_ids

    def scan_suspicious(self, text: str) -> tuple[bool, list[str]]:
        """使用 SUSPICIOUS 適應性規則掃描。回傳 (matched, matched_rule_ids)。"""
        matched_ids = []
        for entry in self._loaded_rules.values():
            if entry["target_risk_level"] != "SUSPICIOUS":
                continue
            try:
                if entry["compiled_pattern"].search(text):
                    matched_ids.append(entry["rule_id"])
            except Exception:
                continue
        return len(matched_ids) > 0, matched_ids

    # ------------------------------------------------------------------
    # 管理操作（記憶體層，不修改資料庫）
    # ------------------------------------------------------------------
    def disable_rule(self, rule_id: str) -> bool:
        """從已載入規則中移除指定規則（記憶體層停用）。"""
        if rule_id in self._loaded_rules:
            del self._loaded_rules[rule_id]
            self._load_timestamp = datetime.now(timezone.utc).isoformat()
            return True
        return False

    def reload(self) -> dict[str, Any]:
        """重新載入規則。失敗時保留最後一份已驗證的快照。"""
        previous_rules = dict(self._loaded_rules)
        previous_timestamp = self._load_timestamp
        try:
            result = self.load_active_rules()
            return result
        except Exception as e:
            # Fail-closed：保留舊快照
            self._loaded_rules = previous_rules
            self._load_timestamp = previous_timestamp
            return {
                "loaded_count": len(previous_rules),
                "rejected_count": 0,
                "malicious_count": 0,
                "suspicious_count": 0,
                "errors": [f"重新載入失敗：{e}，保留上次快照"],
                "timestamp": previous_timestamp,
                "ruleset_version": self._compute_ruleset_version(),
                "success": False,
            }

    def clear(self) -> None:
        """清除所有已載入規則（緊急停用）。"""
        self._loaded_rules.clear()
        self._load_timestamp = datetime.now(timezone.utc).isoformat()
        self._last_load_result = {
            "loaded_count": 0,
            "rejected_count": 0,
            "malicious_count": 0,
            "suspicious_count": 0,
            "errors": [],
            "timestamp": self._load_timestamp,
            "ruleset_version": "",
            "success": True,
        }
