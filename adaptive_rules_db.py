#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Adaptive Rules Database：Adaptive Threat Learning 的第六個核心模組。

責任：建立獨立的版本化規則資料庫，負責管理經過 Rule Validator 驗證及
Human Approval 核准的規則。支援規則新增、查詢、版本管理、停用、回滾、
版本完整性驗證與部署狀態管理。

重要限制（嚴格遵守）：
1. 未通過 Rule Validator 的規則不能進入資料庫。
2. 未經 Human Approval 核准的規則不能進入 approved。
3. approved 不代表 active。
4. 只有管理端明確執行部署操作，才能轉為 active。
5. rejected 規則不能直接重新啟用。
6. 規則內容改變必須產生新版本，並重新驗證與審核。
7. 使用原子寫入，避免中途失敗造成資料損壞。
8. 防止重複 rule_id/version。
9. 使用 SHA-256 驗證版本完整性。
10. 防止路徑穿越。
11. 防止未授權修改。
12. Audit Log 使用 append-only Hash Chain。
13. 不輸出 API Key、HMAC Secret 或 .env。
14. 不允許候補規則直接進入 active_rules.json。
15. 不允許未核准規則被載入。
16. 不得修改 semantic_guard.py 或 proxy_stdio.py。
17. 不覆蓋 Stage 5～10.6 的既有結果。
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional

# --- 規則狀態 ---
STATUS_PENDING_VALIDATION = "pending_validation"
STATUS_VALIDATED = "validated"
STATUS_PENDING_APPROVAL = "pending_approval"
STATUS_APPROVED = "approved"
STATUS_ACTIVE = "active"
STATUS_DISABLED = "disabled"
STATUS_REJECTED = "rejected"
STATUS_ROLLED_BACK = "rolled_back"

VALID_STATUSES = {
    STATUS_PENDING_VALIDATION,
    STATUS_VALIDATED,
    STATUS_PENDING_APPROVAL,
    STATUS_APPROVED,
    STATUS_ACTIVE,
    STATUS_DISABLED,
    STATUS_REJECTED,
    STATUS_ROLLED_BACK,
}

# 允許的狀態轉移：(來源, 目標)
ALLOWED_TRANSITIONS = {
    (STATUS_PENDING_VALIDATION, STATUS_VALIDATED),
    (STATUS_VALIDATED, STATUS_PENDING_APPROVAL),
    (STATUS_PENDING_APPROVAL, STATUS_APPROVED),
    (STATUS_PENDING_APPROVAL, STATUS_REJECTED),
    (STATUS_APPROVED, STATUS_ACTIVE),
    (STATUS_ACTIVE, STATUS_DISABLED),
    (STATUS_DISABLED, STATUS_ACTIVE),
    (STATUS_ACTIVE, STATUS_ROLLED_BACK),
    (STATUS_DISABLED, STATUS_ROLLED_BACK),
}

# 敏感資訊遮罩模式
SECRET_PATTERNS = [
    re.compile(r"(?i)(api[_-]?key|secret|token|password|hmac[_-]?key|private[_-]?key)\s*[:=]\s*\S+"),
    re.compile(r"sk-[A-Za-z0-9]{20,}"),
]

# 資料庫檔案名稱
RULES_DB_FILE = "rules.json"
ACTIVE_RULES_FILE = "active_rules.json"
DATABASE_AUDIT_LOG = "database_audit.log"
VERSIONS_DIR = "versions"


def _sanitize(value: str) -> str:
    """遮罩可能的金鑰/密碼，防止寫入日誌或中繼資料。"""
    result = value
    for pat in SECRET_PATTERNS:
        result = pat.sub("[REDACTED]", result)
    return result


def _sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _compute_rule_hash(rule: dict[str, Any]) -> str:
    """計算規則內容的 SHA-256 Hash（不含版本相關欄位）。"""
    rule_without_meta = {
        k: v
        for k, v in rule.items()
        if k
        not in (
            "rule_id",
            "rule_version",
            "created_at",
            "updated_at",
            "status",
            "approval_id",
            "validation_report_id",
            "rule_hash",
        )
    }
    canonical = json.dumps(
        rule_without_meta, sort_keys=True, ensure_ascii=False, separators=(",", ":")
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def _has_path_traversal(reference: Any) -> bool:
    if not isinstance(reference, str) or not reference:
        return True
    if ".." in reference:
        return True
    if reference.startswith("/") or reference.startswith("\\\\"):
        return True
    try:
        from urllib.parse import unquote

        decoded = unquote(reference)
    except Exception:
        decoded = reference
    if ".." in decoded:
        return True
    return False


class AdaptiveRulesDBError(Exception):
    """Adaptive Rules Database 基礎例外。"""


class IntegrityError(AdaptiveRulesDBError):
    """完整性驗證失敗。"""


class DuplicateError(AdaptiveRulesDBError):
    """重複 rule_id/version。"""


class InvalidTransitionError(AdaptiveRulesDBError):
    """不允許的狀態轉移。"""


class UnauthorizedError(AdaptiveRulesDBError):
    """未授權操作。"""


class AdaptiveRulesDB:
    def __init__(
        self,
        project_root: Optional[str] = None,
        learning_dir: Optional[str] = None,
    ):
        if project_root is None:
            project_root = str(Path(__file__).resolve().parent)
        self.project_root = Path(project_root).resolve()
        if learning_dir is None:
            self.learning_dir = self.project_root / "learning"
        else:
            self.learning_dir = Path(learning_dir).resolve()
        self.db_dir = self.learning_dir / "adaptive_rules"
        self.rules_db_path = self.db_dir / RULES_DB_FILE
        self.active_rules_path = self.db_dir / ACTIVE_RULES_FILE
        self.versions_dir = self.db_dir / VERSIONS_DIR
        self.audit_log_path = self.db_dir / DATABASE_AUDIT_LOG

        self._ensure_dirs()
        self._ensure_files()

        # 記憶體快照
        self._rules: dict[str, dict[str, Any]] = {}  # rule_id -> 當前規則
        self._active_rules: dict[str, dict[str, Any]] = {}  # rule_id -> active 規則
        self._versions: dict[str, list[dict[str, Any]]] = {}  # rule_id -> 版本列表

        self._load_existing()

    # ------------------------------------------------------------------
    # 初始化
    # ------------------------------------------------------------------
    def _ensure_dirs(self) -> None:
        self.db_dir.mkdir(parents=True, exist_ok=True)
        self.versions_dir.mkdir(parents=True, exist_ok=True)
        os.chmod(self.db_dir, 0o700)
        os.chmod(self.versions_dir, 0o700)

    def _ensure_files(self) -> None:
        if not self.rules_db_path.exists():
            self._write_json(self.rules_db_path, {})
        if not self.active_rules_path.exists():
            self._write_json(self.active_rules_path, {})
        if not self.audit_log_path.exists():
            self.audit_log_path.write_text("", encoding="utf-8")
            os.chmod(self.audit_log_path, 0o600)

    def _read_json(self, path: Path) -> Any:
        try:
            return json.loads(path.read_text(encoding="utf-8"))
        except (json.JSONDecodeError, OSError):
            return None

    def _write_json(self, path: Path, data: Any) -> None:
        """原子寫入 JSON 檔案，避免中途失敗造成資料損壞。"""
        tmp = path.with_suffix(path.suffix + ".tmp")
        tmp.write_text(
            json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8"
        )
        os.chmod(tmp, 0o600)
        tmp.replace(path)
        os.chmod(path, 0o600)

    # ------------------------------------------------------------------
    # 載入既有資料
    # ------------------------------------------------------------------
    def _load_existing(self) -> None:
        rules = self._read_json(self.rules_db_path)
        if isinstance(rules, dict):
            self._rules = rules
        active = self._read_json(self.active_rules_path)
        if isinstance(active, dict):
            self._active_rules = active

        # 載入版本紀錄
        if self.versions_dir.exists():
            for ver_file in sorted(self.versions_dir.glob("*.json")):
                try:
                    ver_data = json.loads(ver_file.read_text(encoding="utf-8"))
                    rid = ver_data.get("rule_id", ver_file.stem)
                    if rid not in self._versions:
                        self._versions[rid] = []
                    self._versions[rid].append(ver_data)
                except (json.JSONDecodeError, OSError):
                    continue

    # ------------------------------------------------------------------
    # 稽核日誌（append-only Hash Chain）
    # ------------------------------------------------------------------
    def _log_audit(
        self,
        *,
        module: str,
        action: str,
        rule_id: str = "",
        rule_version: str = "",
        content_sha256: str = "",
        disposition: str = "",
        reason: str = "",
        operator: str = "",
    ) -> None:
        try:
            previous_hash = self._last_audit_hash()
            entry = {
                "timestamp": datetime.now(timezone.utc).isoformat(),
                "module": module,
                "action": action,
                "rule_id": rule_id,
                "rule_version": rule_version,
                "content_sha256": content_sha256,
                "disposition": disposition,
                "reason": _sanitize(reason),
                "operator": operator,
                "previous_hash": previous_hash,
            }
            entry["entry_hash"] = _sha256_text(
                json.dumps(entry, sort_keys=True, ensure_ascii=False, separators=(",", ":"))
            )
            with open(self.audit_log_path, "a", encoding="utf-8") as f:
                f.write(json.dumps(entry, ensure_ascii=False) + "\n")
        except Exception:
            pass

    def _last_audit_hash(self) -> str:
        try:
            lines = self.audit_log_path.read_text(encoding="utf-8").splitlines()
            for line in reversed(lines):
                line = line.strip()
                if not line:
                    continue
                try:
                    entry = json.loads(line)
                    return entry.get("entry_hash", "")
                except json.JSONDecodeError:
                    continue
        except OSError:
            pass
        return ""

    # ------------------------------------------------------------------
    # 版本完整性驗證
    # ------------------------------------------------------------------
    def _verify_version_integrity(self, version_record: dict[str, Any]) -> bool:
        """驗證單個版本紀錄的 SHA-256 Hash 完整性。"""
        stored_hash = version_record.get("rule_hash", "")
        if not stored_hash:
            return False
        # 重新計算 rule 內容的 hash
        rule_content = version_record.get("rule", {})
        expected_hash = _compute_rule_hash(rule_content)
        return hmac.compare_digest(stored_hash, expected_hash)

    # ------------------------------------------------------------------
    # 公開介面：list_rules
    # ------------------------------------------------------------------
    def list_rules(self, status: Optional[str] = None) -> list[dict[str, Any]]:
        """列出所有規則（不含完整版本內容，僅中繼資料）。"""
        results = []
        for rid, rule in self._rules.items():
            if status and rule.get("status") != status:
                continue
            results.append(
                {
                    "rule_id": rid,
                    "rule_name": rule.get("rule_name", ""),
                    "category": rule.get("category", ""),
                    "target_risk_level": rule.get("target_risk_level", ""),
                    "status": rule.get("status", ""),
                    "current_version": rule.get("current_version", ""),
                    "created_at": rule.get("created_at", ""),
                    "updated_at": rule.get("updated_at", ""),
                    "source_pattern_id": rule.get("source_pattern_id", ""),
                    "related_case_count": len(rule.get("related_case_ids", [])),
                    "is_active": rid in self._active_rules,
                }
            )
        return results

    # ------------------------------------------------------------------
    # 公開介面：get_rule
    # ------------------------------------------------------------------
    def get_rule(self, rule_id: str) -> Optional[dict[str, Any]]:
        """取得規則目前狀態與中繼資料（不含完整版本內容）。"""
        rule = self._rules.get(rule_id)
        if rule is None:
            return None
        return {
            "rule_id": rule_id,
            "rule_name": rule.get("rule_name", ""),
            "category": rule.get("category", ""),
            "pattern": rule.get("pattern", ""),
            "pattern_type": rule.get("pattern_type", ""),
            "target_risk_level": rule.get("target_risk_level", ""),
            "status": rule.get("status", ""),
            "current_version": rule.get("current_version", ""),
            "created_at": rule.get("created_at", ""),
            "updated_at": rule.get("updated_at", ""),
            "source_pattern_id": rule.get("source_pattern_id", ""),
            "related_case_ids": rule.get("related_case_ids", []),
            "validation_report_id": rule.get("validation_report_id", ""),
            "approval_id": rule.get("approval_id", ""),
            "rule_hash": rule.get("rule_hash", ""),
            "is_active": rule_id in self._active_rules,
        }

    # ------------------------------------------------------------------
    # 公開介面：get_rule_versions
    # ------------------------------------------------------------------
    def get_rule_versions(self, rule_id: str) -> Optional[list[dict[str, Any]]]:
        """取得規則的所有版本紀錄（不含完整規則內容，僅中繼資料）。"""
        versions = self._versions.get(rule_id)
        if versions is None:
            return None
        return [
            {
                "rule_version": v.get("rule_version", ""),
                "status": v.get("status", ""),
                "rule_hash": v.get("rule_hash", ""),
                "validation_report_id": v.get("validation_report_id", ""),
                "approval_id": v.get("approval_id", ""),
                "created_at": v.get("created_at", ""),
                "change_reason": v.get("change_reason", ""),
                "is_active_version": v.get("rule_version")
                == self._rules.get(rule_id, {}).get("current_version", ""),
            }
            for v in versions
        ]

    # ------------------------------------------------------------------
    # 公開介面：register_approved_rule
    # ------------------------------------------------------------------
    def register_approved_rule(
        self,
        rule: dict[str, Any],
        validation_report: dict[str, Any],
        approval_record: dict[str, Any],
        operator: str,
        reason: str,
    ) -> dict[str, Any]:
        """
        將經 Human Approval 核准的規則註冊進資料庫（狀態為 approved，非 active）。
        operator：管理者身分，不可為空。
        reason：操作原因，不可為空。
        """
        if not operator or not isinstance(operator, str):
            raise UnauthorizedError("operator 不可為空")
        if not reason or not isinstance(reason, str):
            raise AdaptiveRulesDBError("reason 不可為空")

        rule_id = rule.get("rule_id", "")
        if not rule_id:
            raise AdaptiveRulesDBError("rule_id 不可為空")

        # 前置條件：rule 必須有 pattern 與 target_risk_level
        if not rule.get("pattern"):
            raise AdaptiveRulesDBError("規則 pattern 不可為空")
        if not rule.get("target_risk_level"):
            raise AdaptiveRulesDBError("規則 target_risk_level 不可為空")

        # 前置條件：驗證報告必須存在且 status 為 passed
        if not isinstance(validation_report, dict):
            raise AdaptiveRulesDBError("缺少驗證報告")
        if validation_report.get("overall_status") != "passed":
            raise AdaptiveRulesDBError(
                f"驗證報告狀態不為 passed：{validation_report.get('overall_status')}"
            )

        # 前置條件：approval_record 必須存在且 decision 為 approved
        if not isinstance(approval_record, dict):
            raise AdaptiveRulesDBError("缺少核准紀錄")
        if approval_record.get("decision") != "approved":
            raise AdaptiveRulesDBError(
                f"核准紀錄決策不為 approved：{approval_record.get('decision')}"
            )
        if approval_record.get("rule_id") != rule_id:
            raise AdaptiveRulesDBError("核准紀錄的 rule_id 與規則不符")

        # 防止路徑穿越
        if _has_path_traversal(rule.get("pattern", "")):
            raise AdaptiveRulesDBError("規則 pattern 含路徑穿越")

        # 計算 rule_hash
        rule_hash = _compute_rule_hash(rule)

        # 防止路徑穿越
        if _has_path_traversal(rule.get("pattern", "")):
            raise AdaptiveRulesDBError("規則 pattern 含路徑穿越")

        # 版本號：v1, v2, ...
        existing_versions = self._versions.get(rule_id, [])
        existing_version_strings = {
            v.get("rule_version", "") for v in existing_versions
        }
        if existing_versions:
            # 找出最大版本號
            max_ver = 0
            for v in existing_versions:
                ver_str = v.get("rule_version", "v0")
                try:
                    ver_num = int(ver_str.lstrip("v"))
                    if ver_num > max_ver:
                        max_ver = ver_num
                except (ValueError, AttributeError):
                    continue
            new_version = f"v{max_ver + 1}"
        else:
            new_version = "v1"

        # 防止重複版本號
        if new_version in existing_version_strings:
            raise DuplicateError(
                f"版本 {rule_id}_{new_version} 已存在"
            )

        now = datetime.now(timezone.utc).isoformat()

        version_record: dict[str, Any] = {
            "rule_id": rule_id,
            "rule_version": new_version,
            "rule": dict(rule),
            "rule_hash": rule_hash,
            "status": STATUS_APPROVED,
            "validation_report_id": validation_report.get("stage", "") + ":" + validation_report.get("start_time", ""),
            "approval_id": approval_record.get("approval_id", ""),
            "created_at": now,
            "change_reason": reason,
        }

        # 原子寫入版本檔案
        version_file = self.versions_dir / f"{rule_id}_{new_version}.json"
        if version_file.exists():
            raise DuplicateError(f"版本 {rule_id}_{new_version} 已存在")
        self._write_json(version_file, version_record)

        # 更新記憶體
        self._rules[rule_id] = {
            "rule_id": rule_id,
            "rule_name": rule.get("rule_name", ""),
            "category": rule.get("category", ""),
            "pattern": rule.get("pattern", ""),
            "pattern_type": rule.get("pattern_type", ""),
            "target_risk_level": rule.get("target_risk_level", ""),
            "status": STATUS_APPROVED,
            "current_version": new_version,
            "created_at": now,
            "updated_at": now,
            "source_pattern_id": rule.get("source_pattern_id", ""),
            "related_case_ids": rule.get("related_case_ids", []),
            "validation_report_id": version_record["validation_report_id"],
            "approval_id": approval_record.get("approval_id", ""),
            "rule_hash": rule_hash,
        }

        if rule_id not in self._versions:
            self._versions[rule_id] = []
        self._versions[rule_id].append(version_record)

        # 持續化
        self._write_json(self.rules_db_path, self._rules)

        self._log_audit(
            module="adaptive_rules_db",
            action="register_approved_rule",
            rule_id=rule_id,
            rule_version=new_version,
            content_sha256=rule_hash,
            disposition="registered",
            reason=f"operator={operator}, reason={_sanitize(reason)}, status=approved",
            operator=operator,
        )

        return {
            "rule_id": rule_id,
            "rule_version": new_version,
            "status": STATUS_APPROVED,
            "rule_hash": rule_hash,
            "message": "規則已註冊為 approved，尚未 active。需呼叫 activate_rule() 部署。",
        }

    # ------------------------------------------------------------------
    # 公開介面：activate_rule
    # ------------------------------------------------------------------
    def activate_rule(
        self,
        rule_id: str,
        operator: str,
        reason: str,
    ) -> dict[str, Any]:
        """
        將 approved 規則部署為 active。
        只有管理端明確執行部署操作，才能轉為 active。
        """
        if not operator or not isinstance(operator, str):
            raise UnauthorizedError("operator 不可為空")
        if not reason or not isinstance(reason, str):
            raise AdaptiveRulesDBError("reason 不可為空")

        rule = self._rules.get(rule_id)
        if rule is None:
            raise AdaptiveRulesDBError(f"規則不存在：{rule_id}")

        current_status = rule.get("status", "")
        if current_status != STATUS_APPROVED:
            raise InvalidTransitionError(
                f"僅能從 approved 轉為 active，目前狀態：{current_status}"
            )

        # 驗證該版本完整性
        current_version = rule.get("current_version", "")
        version_record = self._get_version_record(rule_id, current_version)
        if version_record is None:
            raise IntegrityError(f"找不到版本紀錄：{rule_id} {current_version}")
        if not self._verify_version_integrity(version_record):
            raise IntegrityError(f"版本完整性驗證失敗：{rule_id} {current_version}")

        # 原子切換 active_rules
        new_active = dict(self._active_rules)
        new_active[rule_id] = {
            "rule_id": rule_id,
            "rule_version": current_version,
            "activated_at": datetime.now(timezone.utc).isoformat(),
            "activated_by": operator,
            "activation_reason": _sanitize(reason),
        }
        self._write_json(self.active_rules_path, new_active)
        self._active_rules = new_active

        # 更新規則狀態
        rule["status"] = STATUS_ACTIVE
        rule["updated_at"] = datetime.now(timezone.utc).isoformat()
        self._write_json(self.rules_db_path, self._rules)

        self._log_audit(
            module="adaptive_rules_db",
            action="activate_rule",
            rule_id=rule_id,
            rule_version=current_version,
            content_sha256=rule.get("rule_hash", ""),
            disposition="activated",
            reason=f"operator={operator}, reason={_sanitize(reason)}",
            operator=operator,
        )

        return {
            "rule_id": rule_id,
            "rule_version": current_version,
            "status": STATUS_ACTIVE,
            "message": "規則已部署為 active。",
        }

    # ------------------------------------------------------------------
    # 公開介面：disable_rule
    # ------------------------------------------------------------------
    def disable_rule(
        self,
        rule_id: str,
        operator: str,
        reason: str,
    ) -> dict[str, Any]:
        """停用 active 規則（狀態轉為 disabled）。"""
        if not operator or not isinstance(operator, str):
            raise UnauthorizedError("operator 不可為空")
        if not reason or not isinstance(reason, str):
            raise AdaptiveRulesDBError("reason 不可為空")

        rule = self._rules.get(rule_id)
        if rule is None:
            raise AdaptiveRulesDBError(f"規則不存在：{rule_id}")

        current_status = rule.get("status", "")
        if current_status not in (STATUS_ACTIVE, STATUS_DISABLED):
            raise InvalidTransitionError(
                f"僅能從 active/disabled 轉為 disabled，目前狀態：{current_status}"
            )

        # 從 active_rules 移除
        new_active = dict(self._active_rules)
        new_active.pop(rule_id, None)
        self._write_json(self.active_rules_path, new_active)
        self._active_rules = new_active

        # 更新規則狀態
        rule["status"] = STATUS_DISABLED
        rule["updated_at"] = datetime.now(timezone.utc).isoformat()
        self._write_json(self.rules_db_path, self._rules)

        self._log_audit(
            module="adaptive_rules_db",
            action="disable_rule",
            rule_id=rule_id,
            rule_version=rule.get("current_version", ""),
            content_sha256=rule.get("rule_hash", ""),
            disposition="disabled",
            reason=f"operator={operator}, reason={_sanitize(reason)}",
            operator=operator,
        )

        return {
            "rule_id": rule_id,
            "rule_version": rule.get("current_version", ""),
            "status": STATUS_DISABLED,
            "message": "規則已停用。",
        }

    # ------------------------------------------------------------------
    # 公開介面：rollback_rule
    # ------------------------------------------------------------------
    def rollback_rule(
        self,
        rule_id: str,
        target_version: str,
        operator: str,
        reason: str,
    ) -> dict[str, Any]:
        """
        回滾到指定版本。
        1. 目標版本必須存在。
        2. 回滾前驗證目標版本完整性。
        3. 目標版本必須具有有效的驗證與核准紀錄。
        4. 回滾必須產生新的操作紀錄。
        5. 不得刪除目前版本或歷史版本。
        6. 回滾後必須重新確認 active_rules.json。
        """
        if not operator or not isinstance(operator, str):
            raise UnauthorizedError("operator 不可為空")
        if not reason or not isinstance(reason, str):
            raise AdaptiveRulesDBError("reason 不可為空")

        rule = self._rules.get(rule_id)
        if rule is None:
            raise AdaptiveRulesDBError(f"規則不存在：{rule_id}")

        # 目標版本必須存在
        version_record = self._get_version_record(rule_id, target_version)
        if version_record is None:
            raise AdaptiveRulesDBError(f"目標版本不存在：{rule_id} {target_version}")

        # 目標版本必須具有有效的驗證與核准紀錄
        if not self._verify_version_integrity(version_record):
            raise IntegrityError(f"目標版本完整性驗證失敗：{rule_id} {target_version}")
        if not version_record.get("approval_id"):
            raise AdaptiveRulesDBError(f"目標版本缺少核准紀錄：{rule_id} {target_version}")
        if not version_record.get("validation_report_id"):
            raise AdaptiveRulesDBError(f"目標版本缺少驗證報告：{rule_id} {target_version}")

        # 不得刪除目前版本或歷史版本（rollback 只建立新版本記錄，不刪除舊版）
        current_version = rule.get("current_version", "")
        if target_version == current_version:
            raise AdaptiveRulesDBError(
                f"目標版本與目前版本相同：{target_version}，無需回滾"
            )

        # 建立新版本紀錄（以目標版本的 rule 內容為基礎，但 version 號遞增）
        existing_versions = self._versions.get(rule_id, [])
        max_ver = 0
        for v in existing_versions:
            ver_str = v.get("rule_version", "v0")
            try:
                ver_num = int(ver_str.lstrip("v"))
                if ver_num > max_ver:
                    max_ver = ver_num
            except (ValueError, AttributeError):
                continue
        new_version = f"v{max_ver + 1}"

        rolled_back_rule = dict(version_record.get("rule", {}))
        rolled_back_rule_hash = _compute_rule_hash(rolled_back_rule)

        now = datetime.now(timezone.utc).isoformat()

        version_record_new: dict[str, Any] = {
            "rule_id": rule_id,
            "rule_version": new_version,
            "rule": rolled_back_rule,
            "rule_hash": rolled_back_rule_hash,
            "status": STATUS_ROLLED_BACK,
            "validation_report_id": version_record.get("validation_report_id", ""),
            "approval_id": version_record.get("approval_id", ""),
            "created_at": now,
            "change_reason": f"rollback to {target_version}: {reason}",
            "rolled_back_from": current_version,
            "rolled_back_to": target_version,
        }

        # 原子寫入版本檔案
        version_file = self.versions_dir / f"{rule_id}_{new_version}.json"
        if version_file.exists():
            raise AdaptiveRulesDBError(f"版本 {rule_id}_{new_version} 已存在")
        self._write_json(version_file, version_record_new)

        # 更新規則狀態為 rolled_back（規則內容回滾到目標版本）
        rule["pattern"] = rolled_back_rule.get("pattern", "")
        rule["pattern_type"] = rolled_back_rule.get("pattern_type", "")
        rule["target_risk_level"] = rolled_back_rule.get("target_risk_level", "")
        rule["category"] = rolled_back_rule.get("category", "")
        rule["rule_name"] = rolled_back_rule.get("rule_name", "")
        rule["description"] = rolled_back_rule.get("description", "")
        rule["current_version"] = new_version
        rule["status"] = STATUS_ROLLED_BACK
        rule["updated_at"] = now
        rule["rule_hash"] = rolled_back_rule_hash
        self._write_json(self.rules_db_path, self._rules)

        if rule_id not in self._versions:
            self._versions[rule_id] = []
        self._versions[rule_id].append(version_record_new)

        # 回滾後必須重新確認 active_rules.json：
        # 如果該規則目前是 active，回滾後應從 active 移除（需重新部署）
        if rule_id in self._active_rules:
            new_active = dict(self._active_rules)
            new_active.pop(rule_id, None)
            self._write_json(self.active_rules_path, new_active)
            self._active_rules = new_active

        self._log_audit(
            module="adaptive_rules_db",
            action="rollback_rule",
            rule_id=rule_id,
            rule_version=new_version,
            content_sha256=rolled_back_rule_hash,
            disposition="rolled_back",
            reason=f"operator={operator}, reason={_sanitize(reason)}, from={current_version}, to={target_version}",
            operator=operator,
        )

        return {
            "rule_id": rule_id,
            "rule_version": new_version,
            "status": STATUS_ROLLED_BACK,
            "rolled_back_from": current_version,
            "rolled_back_to": target_version,
            "message": "規則已回滾。需重新呼叫 activate_rule() 部署。",
        }

    # ------------------------------------------------------------------
    # 公開介面：verify_database_integrity
    # ------------------------------------------------------------------
    def verify_database_integrity(self) -> dict[str, Any]:
        """驗證資料庫完整性：所有版本的 SHA-256 Hash 與 active_rules 一致性。"""
        result: dict[str, Any] = {
            "valid": True,
            "total_rules": len(self._rules),
            "total_versions": sum(len(v) for v in self._versions.values()),
            "total_active": len(self._active_rules),
            "integrity_errors": [],
            "reason": "",
        }

        # 驗證每個規則的當前版本 hash
        for rid, rule in self._rules.items():
            current_version = rule.get("current_version", "")
            ver_record = self._get_version_record(rid, current_version)
            if ver_record is None:
                result["valid"] = False
                result["integrity_errors"].append(
                    f"{rid}: 找不到當前版本紀錄 {current_version}"
                )
                continue
            if not self._verify_version_integrity(ver_record):
                result["valid"] = False
                result["integrity_errors"].append(
                    f"{rid}: 當前版本 {current_version} Hash 不符"
                )

        # 驗證所有歷史版本 hash
        for rid, versions in self._versions.items():
            for v in versions:
                if not self._verify_version_integrity(v):
                    result["valid"] = False
                    result["integrity_errors"].append(
                        f"{rid} {v.get('rule_version', '')}: 歷史版本 Hash 不符"
                    )

        # 驗證 active_rules 與 rules 一致性
        for rid in self._active_rules:
            if rid not in self._rules:
                result["valid"] = False
                result["integrity_errors"].append(
                    f"active_rules 包含不存在的規則：{rid}"
                )
            elif self._rules[rid].get("status") != STATUS_ACTIVE:
                result["valid"] = False
                result["integrity_errors"].append(
                    f"active_rules 中的規則 {rid} 狀態非 active"
                )

        if result["valid"]:
            result["reason"] = "資料庫完整性驗證通過，未偵測到竄改"
        else:
            result["reason"] = "資料庫完整性驗證失敗，偵測到竄改或不一致"

        self._log_audit(
            module="adaptive_rules_db",
            action="verify_database_integrity",
            rule_id="",
            rule_version="",
            content_sha256="",
            disposition="verified" if result["valid"] else "failed",
            reason=result["reason"],
            operator="system",
        )

        return result

    # ------------------------------------------------------------------
    # 內部輔助
    # ------------------------------------------------------------------
    def _get_version_record(
        self, rule_id: str, rule_version: str
    ) -> Optional[dict[str, Any]]:
        versions = self._versions.get(rule_id, [])
        for v in versions:
            if v.get("rule_version") == rule_version:
                return v
        return None

    # ------------------------------------------------------------------
    # 內部：從 human_approval 註冊規則的便捷方法
    # ------------------------------------------------------------------
    def register_from_human_approval(
        self,
        human_approval_record: dict[str, Any],
        rule: dict[str, Any],
        validation_report: dict[str, Any],
        operator: str,
        reason: str,
    ) -> dict[str, Any]:
        """
        從 Human Approval 的核准紀錄註冊規則進入 Adaptive Rules Database。
        這是連接 Stage 10.6 與 Stage 10.7 的便捷方法。
        """
        if human_approval_record.get("decision") != "approved":
            raise AdaptiveRulesDBError("Human Approval 決策非 approved，無法註冊")
        if human_approval_record.get("rule_id") != rule.get("rule_id"):
            raise AdaptiveRulesDBError("Human Approval 紀錄的 rule_id 與規則不符")
        return self.register_approved_rule(
            rule=rule,
            validation_report=validation_report,
            approval_record=human_approval_record,
            operator=operator,
            reason=reason,
        )
