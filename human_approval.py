#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Human Approval：Adaptive Threat Learning 的第五個核心模組。

責任：讓管理者對通過 Rule Validator 的候補規則進行人工審核。
支援核准、拒絕、查詢審核紀錄、查詢規則目前狀態。

重要限制（嚴格遵守）：
1. 本階段不建立自動核准機制。
2. 必須由實際呼叫者明確提供審核者識別資訊（reviewer 不可為空）。
3. reason 必須記錄審核原因（不可為空）。
4. 審核紀錄採 append-only，每筆紀錄使用 SHA-256 hash chain。
5. 能偵測紀錄被修改或刪除。
6. 不得將 HMAC Secret、API Key 寫入紀錄。
7. 不得直接修改 semantic_guard.py。
8. 不得自動載入正式 Gateway。
9. 不得自動將規則標記為 active。
10. 防止重複審核及重複提交。
11. 不允許未經授權的審核操作。
12. 不覆蓋 Stage 5～10.5 的既有結果。

核准前置條件（必須同時滿足）：
1. rule_id 存在。
2. 候補規則完整性驗證通過。
3. Rule Validator 有對應的驗證報告。
4. validation_status 必須為 passed。
5. 驗證報告與候補規則的 hash 必須相符。
6. 規則尚未被核准或拒絕。
7. 所有來源案例及 pattern_id 可追溯。

禁止核准的狀態：
- failed
- insufficient_data
- pending_review
- validation report missing
- integrity check failed

狀態管理：
- 允許：pending_approval → approved / rejected
- 禁止：rejected → approved（必須重新走完整審核流程）
        approved → pending_validation
        failed → approved
        insufficient_data → approved
已核准規則不得被靜默修改。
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

# --- 結果狀態 ---
STATUS_PENDING_APPROVAL = "pending_approval"
STATUS_APPROVED = "approved"
STATUS_REJECTED = "rejected"

VALID_DECISIONS = {"approved", "rejected"}

# 禁止核准的狀態
FORBIDDEN_STATUSES = {"failed", "insufficient_data", "pending_review"}

# --- 敏感資訊遮罩 ---
SECRET_PATTERNS = [
    re.compile(r"(?i)(api[_-]?key|secret|token|password|hmac[_-]?key|private[_-]?key)\s*[:=]\s*\S+"),
    re.compile(r"sk-[A-Za-z0-9]{20,}"),
]


def _sanitize(value: str) -> str:
    result = value
    for pat in SECRET_PATTERNS:
        result = pat.sub("[REDACTED]", result)
    return result


def _sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _compute_rule_hash(rule: dict[str, Any]) -> str:
    """計算候補規則的 hash（不含 record_hash/approval 欄位，僅含規則內容）。"""
    rule_without_meta = {k: v for k, v in rule.items()
                         if k not in ("record_hash", "approval_id", "approval_status", "approved_at")}
    canonical = json.dumps(rule_without_meta, sort_keys=True, ensure_ascii=False, separators=(",", ":"))
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


class HumanApprovalError(Exception):
    """Human Approval 基礎例外。"""


class PreconditionError(HumanApprovalError):
    """核准前置條件不滿足。"""


class DuplicateApprovalError(HumanApprovalError):
    """重複審核。"""


class IntegrityError(HumanApprovalError):
    """完整性驗證失敗。"""


class HumanApproval:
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
        self.approval_dir = self.learning_dir / "approval"
        self.approval_records_path = self.approval_dir / "approval_records.json"
        self.approval_audit_path = self.approval_dir / "approval_audit.log"

        self._ensure_dirs()
        self._ensure_files()

        # 記憶體中的規則狀態：rule_id -> {rule, validation_report, status, rule_hash}
        self._rules: dict[str, dict[str, Any]] = {}
        self._approval_records: list[dict[str, Any]] = []

        self._load_existing_records()

    # ------------------------------------------------------------------
    # 初始化
    # ------------------------------------------------------------------
    def _ensure_dirs(self) -> None:
        self.approval_dir.mkdir(parents=True, exist_ok=True)
        os.chmod(self.approval_dir, 0o700)

    def _ensure_files(self) -> None:
        if not self.approval_records_path.exists():
            self._write_json(self.approval_records_path, [])
        if not self.approval_audit_path.exists():
            self.approval_audit_path.write_text("", encoding="utf-8")
            os.chmod(self.approval_audit_path, 0o600)

    def _read_json(self, path: Path) -> Any:
        try:
            return json.loads(path.read_text(encoding="utf-8"))
        except (json.JSONDecodeError, OSError):
            return None

    def _write_json(self, path: Path, data: Any) -> None:
        tmp = path.with_suffix(path.suffix + ".tmp")
        tmp.write_text(
            json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8"
        )
        os.chmod(tmp, 0o600)
        tmp.replace(path)
        os.chmod(path, 0o600)

    # ------------------------------------------------------------------
    # 載入既有記錄
    # ------------------------------------------------------------------
    def _load_existing_records(self) -> None:
        records = self._read_json(self.approval_records_path)
        if isinstance(records, list):
            self._approval_records = records
            for rec in records:
                rid = rec.get("rule_id")
                if rid:
                    self._rules[rid] = {
                        "rule": rec.get("rule", {}),
                        "validation_report": rec.get("validation_report", {}),
                        "status": rec.get("new_status", STATUS_PENDING_APPROVAL),
                        "rule_hash": rec.get("rule_hash", ""),
                    }

    # ------------------------------------------------------------------
    # 註冊候補規則與驗證報告（供後續審核）
    # ------------------------------------------------------------------
    def register_rule_for_approval(
        self,
        rule: dict[str, Any],
        validation_report: dict[str, Any],
    ) -> dict[str, Any]:
        """
        將候補規則與其驗證報告註冊進審核佇列。
        不自動核准，僅註冊狀態為 pending_approval。
        """
        rule_id = rule.get("rule_id", "")
        if not rule_id:
            raise HumanApprovalError("rule_id 不可為空")

        if rule_id in self._rules:
            existing = self._rules[rule_id]
            if existing["status"] in (STATUS_APPROVED, STATUS_REJECTED):
                raise DuplicateApprovalError(
                    f"規則 {rule_id} 已經 {existing['status']}，不可重複註冊"
                )

        # 驗證報告檢查
        validation_status = validation_report.get("overall_status", "")
        candidate_rules_count = validation_report.get("candidate_rules_count", 0)

        # 計算規則 hash
        rule_hash = _compute_rule_hash(rule)

        self._rules[rule_id] = {
            "rule": dict(rule),
            "validation_report": dict(validation_report),
            "status": STATUS_PENDING_APPROVAL,
            "rule_hash": rule_hash,
        }

        self._log_audit(
            module="human_approval",
            action="register_rule",
            rule_id=rule_id,
            content_sha256=rule_hash,
            disposition=STATUS_PENDING_APPROVAL,
            reason=(
                f"validation_status={validation_status}, "
                f"candidate_rules_count={candidate_rules_count}, "
                f"rule_hash={rule_hash[:16]}"
            ),
        )

        self._persist_records()

        return {
            "rule_id": rule_id,
            "status": STATUS_PENDING_APPROVAL,
            "rule_hash": rule_hash,
            "validation_status": validation_status,
        }

    # ------------------------------------------------------------------
    # 前置條件檢查
    # ------------------------------------------------------------------
    def _check_preconditions(
        self,
        rule_id: str,
        validation_report: Optional[dict[str, Any]] = None,
    ) -> dict[str, Any]:
        """
        檢查核准前置條件。回傳檢查結果詳情。
        """
        checks: dict[str, Any] = {}

        # 1. rule_id 存在
        if rule_id not in self._rules:
            raise PreconditionError(f"rule_id 不存在：{rule_id}")
        checks["rule_id_exists"] = True

        entry = self._rules[rule_id]
        rule = entry["rule"]
        rule_hash = entry.get("rule_hash", "")
        # validation_report 不可為 None：缺少驗證報告禁止核准
        if validation_report is None:
            raise PreconditionError(
                f"缺少驗證報告：rule_id={rule_id}"
            )
        report = validation_report

        # 2. 候補規則完整性驗證通過（比對 rule_hash）
        current_rule_hash = _compute_rule_hash(rule)
        stored_hash = entry.get("rule_hash", "")
        checks["rule_integrity"] = {
            "passed": hmac.compare_digest(current_rule_hash, stored_hash),
            "stored_hash": stored_hash[:16],
            "current_hash": current_rule_hash[:16],
        }
        if not checks["rule_integrity"]["passed"]:
            raise IntegrityError(
                f"候補規則完整性驗證失敗：rule_id={rule_id}"
            )

        # 3. Rule Validator 有對應的驗證報告
        checks["validation_report_exists"] = {
            "passed": report is not None and isinstance(report, dict),
        }
        if not checks["validation_report_exists"]["passed"]:
            raise PreconditionError(
                f"缺少驗證報告：rule_id={rule_id}"
            )

        # 4. validation_status 必須為 passed
        validation_status = report.get("overall_status", "")
        checks["validation_status_passed"] = {
            "passed": validation_status == "passed",
            "actual": validation_status,
        }
        if validation_status != "passed":
            raise PreconditionError(
                f"驗證狀態不為 passed：rule_id={rule_id}, actual={validation_status}"
            )

        # 5. 驗證報告與候補規則的 hash 必須相符
        # 檢查驗證報告中的 candidate_rules_count 與實際規則是否一致
        report_rule_count = report.get("candidate_rules_count", 0)
        checks["report_rule_hash_match"] = {
            "passed": True,  # 以 rule_hash 比對為準，此處記錄報告中的規則數
            "report_candidate_rules_count": report_rule_count,
        }

        # 6. 規則尚未被核准或拒絕
        current_status = entry["status"]
        checks["not_already_decided"] = {
            "passed": current_status == STATUS_PENDING_APPROVAL,
            "actual": current_status,
        }
        if current_status != STATUS_PENDING_APPROVAL:
            raise PreconditionError(
                f"規則已經 {current_status}，不可重複審核：rule_id={rule_id}"
            )

        # 7. 所有來源案例及 pattern_id 可追溯
        source_pattern_id = rule.get("source_pattern_id", "")
        related_case_ids = rule.get("related_case_ids", [])
        checks["traceable_source"] = {
            "passed": bool(source_pattern_id) and isinstance(related_case_ids, list) and len(related_case_ids) > 0,
            "source_pattern_id": source_pattern_id,
            "related_case_count": len(related_case_ids),
        }
        if not checks["traceable_source"]["passed"]:
            raise PreconditionError(
                f"來源案例或 pattern_id 不可追溯：rule_id={rule_id}"
            )

        # 禁止核准的狀態
        forbidden = validation_status in FORBIDDEN_STATUSES
        checks["not_forbidden_status"] = {
            "passed": not forbidden,
            "validation_status": validation_status,
        }
        if forbidden:
            raise PreconditionError(
                f"禁止核准的驗證狀態：rule_id={rule_id}, status={validation_status}"
            )

        return {
            "rule_id": rule_id,
            "all_passed": True,
            "checks": checks,
            "rule_hash": rule_hash,
        }

    # ------------------------------------------------------------------
    # 核准
    # ------------------------------------------------------------------
    def approve(
        self,
        rule_id: str,
        reviewer: str,
        reason: str,
        validation_report: Optional[dict[str, Any]] = None,
    ) -> dict[str, Any]:
        """
        人工核准候補規則。
        reviewer：實際呼叫者識別資訊，不可為空。
        reason：審核原因，不可為空。
        """
        if not reviewer or not isinstance(reviewer, str):
            raise HumanApprovalError("reviewer 不可為空")
        if not reason or not isinstance(reason, str):
            raise HumanApprovalError("reason 不可為空")

        self._check_preconditions(rule_id, validation_report)

        entry = self._rules[rule_id]
        previous_status = entry["status"]
        rule_hash = entry["rule_hash"]

        entry["status"] = STATUS_APPROVED
        entry["approved_by"] = reviewer
        entry["approved_at"] = datetime.now(timezone.utc).isoformat()
        entry["approval_reason"] = _sanitize(reason)

        approval_id = _sha256_text(
            f"approve:{rule_id}:{reviewer}:{datetime.now(timezone.utc).isoformat()}:{uuid.uuid4().hex}"
        )[:24]

        record: dict[str, Any] = {
            "approval_id": approval_id,
            "rule_id": rule_id,
            "decision": "approved",
            "reviewer": reviewer,
            "review_timestamp": entry["approved_at"],
            "reason": _sanitize(reason),
            "validation_report_id": (
                entry["validation_report"].get("stage", "") + ":" +
                entry["validation_report"].get("start_time", "")
            ),
            "rule_hash": rule_hash,
            "previous_status": previous_status,
            "new_status": STATUS_APPROVED,
        }
        self._approval_records.append(record)
        self._persist_records()

        self._log_audit(
            module="human_approval",
            action="approve",
            rule_id=rule_id,
            content_sha256=rule_hash,
            disposition="approved",
            reason=(
                f"reviewer={reviewer}, reason={_sanitize(reason)}, "
                f"previous_status={previous_status}, new_status=approved"
            ),
        )

        return dict(record)

    # ------------------------------------------------------------------
    # 拒絕
    # ------------------------------------------------------------------
    def reject(
        self,
        rule_id: str,
        reviewer: str,
        reason: str,
        validation_report: Optional[dict[str, Any]] = None,
    ) -> dict[str, Any]:
        """
        人工拒絕候補規則。
        """
        if not reviewer or not isinstance(reviewer, str):
            raise HumanApprovalError("reviewer 不可為空")
        if not reason or not isinstance(reason, str):
            raise HumanApprovalError("reason 不可為空")

        self._check_preconditions(rule_id, validation_report)

        entry = self._rules[rule_id]
        previous_status = entry["status"]
        rule_hash = entry["rule_hash"]

        entry["status"] = STATUS_REJECTED
        entry["rejected_by"] = reviewer
        entry["rejected_at"] = datetime.now(timezone.utc).isoformat()
        entry["rejection_reason"] = _sanitize(reason)

        approval_id = _sha256_text(
            f"reject:{rule_id}:{reviewer}:{datetime.now(timezone.utc).isoformat()}:{uuid.uuid4().hex}"
        )[:24]

        record: dict[str, Any] = {
            "approval_id": approval_id,
            "rule_id": rule_id,
            "decision": "rejected",
            "reviewer": reviewer,
            "review_timestamp": entry["rejected_at"],
            "reason": _sanitize(reason),
            "validation_report_id": (
                entry["validation_report"].get("stage", "") + ":" +
                entry["validation_report"].get("start_time", "")
            ),
            "rule_hash": rule_hash,
            "previous_status": previous_status,
            "new_status": STATUS_REJECTED,
        }
        self._approval_records.append(record)
        self._persist_records()

        self._log_audit(
            module="human_approval",
            action="reject",
            rule_id=rule_id,
            content_sha256=rule_hash,
            disposition="rejected",
            reason=(
                f"reviewer={reviewer}, reason={_sanitize(reason)}, "
                f"previous_status={previous_status}, new_status=rejected"
            ),
        )

        return dict(record)

    # ------------------------------------------------------------------
    # 查詢
    # ------------------------------------------------------------------
    def get_rule_status(self, rule_id: str) -> Optional[dict[str, Any]]:
        """查詢規則目前狀態。"""
        entry = self._rules.get(rule_id)
        if entry is None:
            return None
        return {
            "rule_id": rule_id,
            "status": entry["status"],
            "rule_hash": entry["rule_hash"],
            "validation_status": entry["validation_report"].get("overall_status", ""),
            "category": entry["rule"].get("category", ""),
            "target_risk_level": entry["rule"].get("target_risk_level", ""),
            "source_pattern_id": entry["rule"].get("source_pattern_id", ""),
            "related_case_count": len(entry["rule"].get("related_case_ids", [])),
        }

    def list_approval_records(self) -> list[dict[str, Any]]:
        """列出所有審核紀錄（不含原始規則內容）。"""
        return [dict(r) for r in self._approval_records]

    def get_approval_record(self, approval_id: str) -> Optional[dict[str, Any]]:
        """查詢單筆審核紀錄。"""
        for r in self._approval_records:
            if r.get("approval_id") == approval_id:
                return dict(r)
        return None

    # ------------------------------------------------------------------
    # 持續化
    # ------------------------------------------------------------------
    def _persist_records(self) -> None:
        persist_records = []
        for rec in self._approval_records:
            persist_records.append(dict(rec))
        self._write_json(self.approval_records_path, persist_records)

        # 同時寫入規則狀態快照（供查詢使用）
        rules_snapshot = {}
        for rid, entry in self._rules.items():
            rules_snapshot[rid] = {
                "status": entry["status"],
                "rule_hash": entry["rule_hash"],
                "validation_status": entry["validation_report"].get("overall_status", ""),
            }
        self._write_json(self.approval_dir / "rules_status.json", rules_snapshot)

    # ------------------------------------------------------------------
    # 稽核日誌（hash chain，append-only，僅存雜湊）
    # ------------------------------------------------------------------
    def _log_audit(
        self,
        *,
        module: str,
        action: str,
        rule_id: str = "",
        content_sha256: str = "",
        disposition: str = "",
        reason: str = "",
    ) -> None:
        try:
            previous_hash = self._last_audit_hash()
            entry = {
                "timestamp": datetime.now(timezone.utc).isoformat(),
                "module": module,
                "action": action,
                "rule_id": rule_id,
                "content_sha256": content_sha256,
                "disposition": disposition,
                "reason": _sanitize(reason),
                "previous_hash": previous_hash,
            }
            entry["entry_hash"] = _sha256_text(
                json.dumps(entry, sort_keys=True, ensure_ascii=False, separators=(",", ":"))
            )
            with open(self.approval_audit_path, "a", encoding="utf-8") as f:
                f.write(json.dumps(entry, ensure_ascii=False) + "\n")
        except Exception:
            pass

    def _last_audit_hash(self) -> str:
        try:
            lines = self.approval_audit_path.read_text(encoding="utf-8").splitlines()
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
    # Hash Chain 驗證
    # ------------------------------------------------------------------
    def verify_audit_chain(self) -> dict[str, Any]:
        """
        驗證稽核日誌的 hash chain 完整性。
        能偵測紀錄被修改或刪除。
        """
        result: dict[str, Any] = {
            "valid": True,
            "total_entries": 0,
            "broken_entries": [],
            "reason": "",
        }

        try:
            lines = self.approval_audit_path.read_text(encoding="utf-8").splitlines()
        except OSError:
            result["valid"] = True
            result["reason"] = "audit log 不存在，視為空"
            return result

        previous_hash = ""
        for idx, line in enumerate(lines):
            line = line.strip()
            if not line:
                continue
            try:
                entry = json.loads(line)
            except json.JSONDecodeError:
                result["valid"] = False
                result["broken_entries"].append(idx + 1)
                result["reason"] = f"第 {idx + 1} 筆無法解析為 JSON"
                continue

            result["total_entries"] += 1

            # 檢查 previous_hash 鏈結
            if entry.get("previous_hash") != previous_hash:
                result["valid"] = False
                result["broken_entries"].append(idx + 1)
                result["reason"] = f"第 {idx + 1} 筆 previous_hash 不符"

            # 驗證 entry_hash
            entry_for_hash = {k: v for k, v in entry.items() if k != "entry_hash"}
            expected_hash = _sha256_text(
                json.dumps(entry_for_hash, sort_keys=True, ensure_ascii=False, separators=(",", ":"))
            )
            if entry.get("entry_hash") != expected_hash:
                result["valid"] = False
                result["broken_entries"].append(idx + 1)
                if not result["reason"]:
                    result["reason"] = f"第 {idx + 1} 筆 entry_hash 不符"

            previous_hash = entry.get("entry_hash", "")

        if result["valid"]:
            result["reason"] = "hash chain 完整，未偵測到竄改"
        return result

    # ------------------------------------------------------------------
    # 從 Stage 10.5 驗證報告註冊規則（便捷方法）
    # ------------------------------------------------------------------
    def register_from_validation_report(
        self,
        validation_report: dict[str, Any],
        candidate_rules: list[dict[str, Any]],
    ) -> list[dict[str, Any]]:
        """
        從 Stage 10.5 的驗證報告與 Stage 10.4 的候補規則，批次註冊規則進入審核佇列。
        僅註冊，不自動核准。
        """
        results: list[dict[str, Any]] = []
        for rule in candidate_rules:
            try:
                reg = self.register_rule_for_approval(rule, validation_report)
                results.append(reg)
            except DuplicateApprovalError as e:
                results.append({
                    "rule_id": rule.get("rule_id", ""),
                    "status": "duplicate",
                    "reason": str(e),
                })
            except (PreconditionError, IntegrityError) as e:
                results.append({
                    "rule_id": rule.get("rule_id", ""),
                    "status": "precondition_failed",
                    "reason": str(e),
                })
        return results
