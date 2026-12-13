#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Case Collector：Adaptive Threat Learning 的第一個模組。

責任：收集候補威脅案例（False Negative / False Positive / Confirmed Threat / Benign Case）。

安全原則（嚴格遵守）：
1. 每筆案例產生唯一 ID。
2. 僅儲存 SHA-256 內容雜湊，不儲存原始內容明文。
3. 防止重複案例（以 content_hash 去重）。
4. 防止路徑穿越及未授權存取（content_reference 檢查）。
5. 原始案例內容不直接執行，不寫入磁碟，不作為系統指令。
6. 未確認案例（verification_status=pending_review）不視為 Ground Truth，
   不得直接進入後續規則生成流程。
7. 案例來源及驗證者必須留下紀錄。
8. 日誌不輸出 API Key / HMAC Secret / .env 或其他機密內容。
9. 不修改 semantic_guard.py 或正式規則庫。
10. SHA-256 僅確認資料完整性，不能證明案例可信；可信性須經獨立驗證。
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
import threading
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional

from learning_audit_logger import LearningAuditLogger


LEARNING_DIR_NAME = "learning"
CASES_DIR_NAME = "cases"
CASE_INDEX_FILE = "case_index.json"
CASE_SCHEMA_FILE = "case_schema.json"
LEARNING_AUDIT_LOG = "learning_audit.log"

VALID_SOURCES = {"audit", "quarantine", "hitl", "manual"}
VALID_CASE_TYPES = {"false_negative", "false_positive", "confirmed_threat", "benign_case"}
VALID_GROUND_TRUTH = {"malicious", "benign", "unknown"}
VALID_VERIFICATION_STATUS = {"pending_review", "verified", "rejected"}

# 模組層級寫入鎖：跨 CaseCollector 實例序列化對共用索引與案例檔案的存取
_CASE_COLLECTOR_WRITE_LOCK = threading.RLock()

# 敏感資訊遮罩模式（僅用於遮罩日誌/中繼資料，不儲存金鑰）
SECRET_PATTERNS = [
    re.compile(r"(?i)(api[_-]?key|secret|token|password|hmac[_-]?key|private[_-]?key)\s*[:=]\s*\S+"),
    re.compile(r"sk-[A-Za-z0-9]{20,}"),
]


class CaseCollectorError(Exception):
    """Case Collector 基礎例外。"""


class DuplicateCaseError(CaseCollectorError):
    """重複案例（content_hash 已存在）。"""


class InvalidCaseError(CaseCollectorError):
    """無效案例欄位。"""


class PathTraversalError(CaseCollectorError):
    """content_reference 含路徑穿越。"""


class CaseCollector:
    def __init__(
        self,
        project_root: Optional[str] = None,
        learning_dir: Optional[str] = None,
    ):
        if project_root is None:
            project_root = str(Path(__file__).resolve().parent)
        self.project_root = Path(project_root).resolve()
        if learning_dir is None:
            self.learning_dir = self.project_root / LEARNING_DIR_NAME
        else:
            self.learning_dir = Path(learning_dir).resolve()
        self.cases_dir = self.learning_dir / CASES_DIR_NAME
        self.case_index_path = self.learning_dir / CASE_INDEX_FILE
        self.case_schema_path = self.learning_dir / CASE_SCHEMA_FILE
        self.audit_log_path = self.learning_dir / LEARNING_AUDIT_LOG

        # 透過 LearningAuditLogger 統一寫入審計日誌 (Hash Chain 相容)
        self._audit_logger = LearningAuditLogger(
            project_root=str(self.project_root),
            learning_dir=str(self.learning_dir),
        )

        # 寫入鎖：防止多執行緒對 case_index.json 與 case 檔案的競爭
        self._write_lock = threading.RLock()

        self._ensure_dirs()
        self._ensure_schema()
        self._ensure_index()
        self._ensure_audit_log()

    # ------------------------------------------------------------------
    # 初始化
    # ------------------------------------------------------------------
    def _ensure_dirs(self) -> None:
        self.learning_dir.mkdir(parents=True, exist_ok=True)
        self.cases_dir.mkdir(parents=True, exist_ok=True)
        os.chmod(self.learning_dir, 0o700)
        os.chmod(self.cases_dir, 0o700)

    def _ensure_schema(self) -> None:
        if not self.case_schema_path.exists():
            schema = {
                "$schema": "http://json-schema.org/draft-07/schema#",
                "title": "Adaptive Threat Learning Case Record",
                "type": "object",
                "required": [
                    "case_id",
                    "created_at",
                    "source",
                    "case_type",
                    "original_content_hash",
                    "original_content_reference",
                    "detected_risk_level",
                    "actual_disposition",
                    "ground_truth",
                    "verification_status",
                    "verification_source",
                    "metadata",
                    "record_hash",
                ],
                "properties": {
                    "case_id": {"type": "string"},
                    "created_at": {"type": "string", "format": "date-time"},
                    "source": {"enum": sorted(VALID_SOURCES)},
                    "case_type": {"enum": sorted(VALID_CASE_TYPES)},
                    "original_content_hash": {
                        "type": "string",
                        "pattern": "^[a-f0-9]{64}$",
                    },
                    "original_content_reference": {"type": "string"},
                    "detected_risk_level": {"type": "string"},
                    "actual_disposition": {"type": "string"},
                    "ground_truth": {"enum": sorted(VALID_GROUND_TRUTH)},
                    "verification_status": {
                        "enum": sorted(VALID_VERIFICATION_STATUS),
                    },
                    "verification_source": {"type": "string"},
                    "metadata": {"type": "object"},
                    "record_hash": {"type": "string", "pattern": "^[a-f0-9]{64}$"},
                },
                "additionalProperties": False,
            }
            self.case_schema_path.write_text(
                json.dumps(schema, ensure_ascii=False, indent=2), encoding="utf-8"
            )
            os.chmod(self.case_schema_path, 0o600)

    def _ensure_index(self) -> None:
        if not self.case_index_path.exists():
            self._write_index({})

    def _ensure_audit_log(self) -> None:
        if not self.audit_log_path.exists():
            self.audit_log_path.write_text("", encoding="utf-8")
            os.chmod(self.audit_log_path, 0o600)

    # ------------------------------------------------------------------
    # 雜湊與安全輔助
    # ------------------------------------------------------------------
    @staticmethod
    def sha256_text(text: str) -> str:
        return hashlib.sha256(text.encode("utf-8")).hexdigest()

    def compute_content_hash(self, content: str) -> str:
        return self.sha256_text(content)

    @staticmethod
    def verify_content_hash(content: str, expected_hash: str) -> bool:
        """驗證內容 SHA-256 是否與預期雜湊一致。"""
        return hmac.compare_digest(
            hashlib.sha256(content.encode("utf-8")).hexdigest(), expected_hash
        )

    @staticmethod
    def _sanitize(value: str) -> str:
        """遮罩可能的金鑰/密碼，防止寫入日誌或中繼資料。"""
        result = value
        for pat in SECRET_PATTERNS:
            result = pat.sub("[REDACTED]", result)
        return result

    @staticmethod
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

    def _validate_source(self, source: str) -> None:
        if source not in VALID_SOURCES:
            raise InvalidCaseError(f"無效 source: {source}")

    def _validate_case_type(self, case_type: str) -> None:
        if case_type not in VALID_CASE_TYPES:
            raise InvalidCaseError(f"無效 case_type: {case_type}")

    def _validate_ground_truth(self, ground_truth: str) -> None:
        if ground_truth not in VALID_GROUND_TRUTH:
            raise InvalidCaseError(f"無效 ground_truth: {ground_truth}")

    def _validate_verification_status(self, status: str) -> None:
        if status not in VALID_VERIFICATION_STATUS:
            raise InvalidCaseError(f"無效 verification_status: {status}")

    # ------------------------------------------------------------------
    # 索引讀寫
    # ------------------------------------------------------------------
    def _read_index(self) -> dict:
        try:
            data = json.loads(self.case_index_path.read_text(encoding="utf-8"))
            return data if isinstance(data, dict) else {}
        except (json.JSONDecodeError, OSError):
            return {}

    def _write_index(self, index: dict) -> None:
        with _CASE_COLLECTOR_WRITE_LOCK:
            tmp = self.case_index_path.with_suffix(".json.tmp")
            tmp.write_text(
                json.dumps(index, ensure_ascii=False, indent=2), encoding="utf-8"
            )
            os.chmod(tmp, 0o600)
            tmp.replace(self.case_index_path)
            os.chmod(self.case_index_path, 0o600)

    # ------------------------------------------------------------------
    # 單筆案例讀寫
    # ------------------------------------------------------------------
    def _case_path(self, case_id: str) -> Path:
        if not re.match(r"^[a-zA-Z0-9_-]+$", case_id or ""):
            raise InvalidCaseError(f"無效 case_id 格式: {case_id}")
        return self.cases_dir / f"{case_id}.json"

    @staticmethod
    def _compute_record_hash(record: dict) -> str:
        record_without = {k: v for k, v in record.items() if k != "record_hash"}
        canonical = json.dumps(
            record_without, sort_keys=True, ensure_ascii=False, separators=(",", ":")
        )
        return hashlib.sha256(canonical.encode("utf-8")).hexdigest()

    def _write_case(self, record: dict) -> None:
        with _CASE_COLLECTOR_WRITE_LOCK:
            case_id = record["case_id"]
            path = self._case_path(case_id)
            tmp = path.with_suffix(".json.tmp")
            tmp.write_text(
                json.dumps(record, ensure_ascii=False, indent=2), encoding="utf-8"
            )
            os.chmod(tmp, 0o600)
            tmp.replace(path)
            os.chmod(path, 0o600)

    def _read_case(self, case_id: str) -> Optional[dict]:
        path = self._case_path(case_id)
        if not path.exists():
            return None
        try:
            return json.loads(path.read_text(encoding="utf-8"))
        except (json.JSONDecodeError, OSError):
            return None

    # ------------------------------------------------------------------
    # 核心：收集案例
    # ------------------------------------------------------------------
    def collect_case(
        self,
        *,
        source: str,
        case_type: str,
        content: str,
        content_reference: str,
        detected_risk_level: str,
        actual_disposition: str,
        ground_truth: str = "unknown",
        verification_source: str = "system",
        metadata: Optional[dict] = None,
        verification_status: str = "pending_review",
    ) -> dict:
        """
        收集一筆候補案例。僅儲存內容 SHA-256 雜湊，不儲存明文。
        未確認案例預設為 pending_review，不視為 Ground Truth。
        """
        self._validate_source(source)
        self._validate_case_type(case_type)
        self._validate_ground_truth(ground_truth)
        self._validate_verification_status(verification_status)

        if not isinstance(content, str):
            raise InvalidCaseError("content 必須為字串")
        if self._has_path_traversal(content_reference):
            raise PathTraversalError(
                f"content_reference 含路徑穿越: {content_reference}"
            )

        content_hash = self.compute_content_hash(content)

        # 防止重複：相同 content_hash 已存在
        # 關鍵區段：索引讀取、重複檢查、案例寫入、索引寫入必須原子化，
        # 防止多執行緒並發導致索引覆蓋與案例遺失
        with _CASE_COLLECTOR_WRITE_LOCK:
            index = self._read_index()
            for existing in index.values():
                if existing.get("content_hash") == content_hash:
                    raise DuplicateCaseError(
                        f"重複案例：content_hash={content_hash}"
                    )

            safe_reference = self._sanitize(content_reference)
            safe_metadata: dict = {}
            if isinstance(metadata, dict):
                for k, v in metadata.items():
                    safe_metadata[str(k)] = self._sanitize(str(v))

            case_id = self.sha256_text(
                f"{content_hash}:{source}:{verification_source}:{uuid.uuid4().hex}"
            )[:32]

            created_at = datetime.now(timezone.utc).isoformat()

            record: dict[str, Any] = {
                "case_id": case_id,
                "created_at": created_at,
                "source": source,
                "case_type": case_type,
                "original_content_hash": content_hash,
                "original_content_reference": safe_reference,
                "detected_risk_level": detected_risk_level,
                "actual_disposition": actual_disposition,
                "ground_truth": ground_truth,
                "verification_status": verification_status,
                "verification_source": verification_source,
                "metadata": safe_metadata,
            }
            record["record_hash"] = self._compute_record_hash(record)
            self._write_case(record)

            index[case_id] = {
                "case_id": case_id,
                "content_hash": content_hash,
                "case_type": case_type,
                "ground_truth": ground_truth,
                "verification_status": verification_status,
                "source": source,
                "created_at": created_at,
            }
            self._write_index(index)

            self._log_audit(
                module="case_collector",
                action="collect_case",
                case_id=case_id,
                content_sha256=content_hash,
                disposition=actual_disposition,
                reason=(
                    f"source={source}, case_type={case_type}, "
                    f"ground_truth={ground_truth}, status={verification_status}"
                ),
            )

        return dict(record)

    # ------------------------------------------------------------------
    # 查詢與完整性驗證
    # ------------------------------------------------------------------
    def get_case(self, case_id: str) -> Optional[dict]:
        record = self._read_case(case_id)
        if record is None:
            return None
        if not self.verify_case_integrity(case_id):
            # 偵測到竄改：不回傳內容，避免污染下游
            try:
                record["verification_status"] = "rejected"
                record["metadata"] = dict(record.get("metadata", {}))
                record["metadata"]["tamper_detected"] = True
                record["record_hash"] = self._compute_record_hash(record)
                self._write_case(record)
            except Exception:
                pass
            return None
        return record

    def verify_case_integrity(self, case_id: str) -> bool:
        """驗證案例檔案未遭竄改（透過 record_hash）。"""
        record = self._read_case(case_id)
        if record is None:
            return False
        stored = record.get("record_hash")
        if not stored:
            return False
        expected = self._compute_record_hash(record)
        return hmac.compare_digest(stored, expected)

    def is_duplicate(self, content_hash: str) -> bool:
        index = self._read_index()
        return any(
            e.get("content_hash") == content_hash for e in index.values()
        )

    def list_cases(
        self, verification_status: Optional[str] = None
    ) -> list:
        index = self._read_index()
        results = []
        for case_id, entry in index.items():
            if verification_status and entry.get("verification_status") != verification_status:
                continue
            results.append(entry)
        return results

    # ------------------------------------------------------------------
    # 驗證狀態變更（僅 pending_review -> verified/rejected）
    # ------------------------------------------------------------------
    def set_verification_status(
        self,
        case_id: str,
        new_status: str,
        verifier: str,
        verification_source: str,
    ) -> dict:
        """
        變更案例驗證狀態。僅允許 pending_review -> verified/rejected。
        已 verified/rejected 的案例不得再次變更，防止資料污染。
        """
        self._validate_verification_status(new_status)
        record = self._read_case(case_id)
        if record is None:
            raise CaseCollectorError(f"案例不存在: {case_id}")
        if not self.verify_case_integrity(case_id):
            raise CaseCollectorError(
                f"案例完整性驗證失敗，拒絕變更: {case_id}"
            )
        current = record.get("verification_status")
        if current != "pending_review":
            raise CaseCollectorError(
                f"僅可從 pending_review 變更，目前狀態: {current}"
            )

        record["verification_status"] = new_status
        record["verification_source"] = verification_source
        record["metadata"] = dict(record.get("metadata", {}))
        record["metadata"]["verified_by"] = verifier
        record["metadata"]["verified_at"] = datetime.now(timezone.utc).isoformat()
        record["record_hash"] = self._compute_record_hash(record)
        self._write_case(record)

        index = self._read_index()
        if case_id in index:
            index[case_id]["verification_status"] = new_status
            index[case_id]["verification_source"] = verification_source
            self._write_index(index)

        self._log_audit(
            module="case_collector",
            action="set_verification_status",
            case_id=case_id,
            content_sha256=record.get("original_content_hash", ""),
            disposition=record.get("actual_disposition", ""),
            reason=(
                f"verifier={verifier}, status={current}->{new_status}, "
                f"source={verification_source}"
            ),
        )
        return dict(record)

    def can_proceed_to_rule_generation(self, case_id: str) -> bool:
        """
        未確認案例不能直接進入後續規則生成流程。
        僅 verification_status == verified 且完整性通過才回傳 True。
        """
        record = self.get_case(case_id)
        if record is None:
            return False
        return record.get("verification_status") == "verified"

    # ------------------------------------------------------------------
    # 從現有系統收集（唯讀，不修改 audit.log / quarantine）
    # ------------------------------------------------------------------
    def collect_from_audit_log(
        self, audit_log_path: str = "audit.log", limit: int = 100
    ) -> list:
        """
        唯讀讀取 audit.log，將非 passthrough/allowed 的事件轉為候補案例。
        不修改 audit.log。內容僅以 SHA-256 代表，不存明文。
        """
        path = Path(audit_log_path)
        if not path.exists():
            return []
        collected: list = []
        count = 0
        with open(path, encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                try:
                    entry = json.loads(line)
                except json.JSONDecodeError:
                    continue
                disposition = entry.get("disposition", "")
                if disposition in ("passthrough", "allowed"):
                    continue
                content_sha256 = entry.get("content_sha256", "")
                if not content_sha256:
                    continue
                if self.is_duplicate(content_sha256):
                    continue
                try:
                    record = self.collect_case(
                        source="audit",
                        case_type=(
                            "false_negative"
                            if disposition == "blocked"
                            else "false_positive"
                        ),
                        content="",  # 不儲存明文；hash 已在 audit.log
                        content_reference=(
                            f"audit.log:{entry.get('tool_name')}:{entry.get('timestamp')}"
                        ),
                        detected_risk_level=entry.get("risk_level", "unknown"),
                        actual_disposition=disposition,
                        ground_truth="unknown",
                        verification_source="audit_log_import",
                        metadata={
                            "tool_name": entry.get("tool_name", ""),
                            "reason": self._sanitize(
                                str(entry.get("reason", ""))
                            ),
                            "imported_from": "audit.log",
                        },
                        verification_status="pending_review",
                    )
                    collected.append(record)
                    count += 1
                    if count >= limit:
                        break
                except DuplicateCaseError:
                    continue
        return collected

    def collect_from_quarantine(
        self, quarantine_manager=None, limit: int = 100
    ) -> list:
        """
        透過 QuarantineManager.list_quarantined() 唯讀讀取隔離中繼資料。
        不取得原始內容。
        """
        if quarantine_manager is None:
            return []
        try:
            records = quarantine_manager.list_quarantined()
        except Exception:
            return []
        collected: list = []
        count = 0
        for rec in records:
            content_sha256 = rec.get("content_sha256", "")
            if not content_sha256:
                continue
            if self.is_duplicate(content_sha256):
                continue
            try:
                record = self.collect_case(
                    source="quarantine",
                    case_type=(
                        "confirmed_threat"
                        if rec.get("risk_level") == "MALICIOUS"
                        else "false_positive"
                    ),
                    content="",
                    content_reference=f"quarantine:{rec.get('quarantine_id')}",
                    detected_risk_level=rec.get("risk_level", "unknown"),
                    actual_disposition="quarantined",
                    ground_truth="unknown",
                    verification_source="quarantine_import",
                    metadata={
                        "quarantine_id": rec.get("quarantine_id", ""),
                        "server_name": rec.get("server_name", ""),
                        "tool_name": rec.get("tool_name", ""),
                        "reason": self._sanitize(str(rec.get("reason", ""))),
                        "scan_status": rec.get("scan_status", ""),
                        "imported_from": "quarantine",
                    },
                    verification_status="pending_review",
                )
                collected.append(record)
                count += 1
                if count >= limit:
                    break
            except DuplicateCaseError:
                continue
        return collected

    # ------------------------------------------------------------------
    # 學習稽核日誌（獨立於現有 audit.log，僅存雜湊）
    # ------------------------------------------------------------------
    def _log_audit(
        self,
        *,
        module: str,
        action: str,
        case_id: str = "",
        content_sha256: str = "",
        disposition: str = "",
        reason: str = "",
        event_type: Optional[str] = None,
    ) -> None:
        """透過 LearningAuditLogger 寫入審計日誌 (Hash Chain 相容)。

        寫入失敗時 fail-closed：不靜默忽略，異常會向上傳播。
        """
        if event_type is None:
            if action == "collect_case":
                event_type = "CASE_COLLECTED"
            elif action == "set_verification_status":
                event_type = "CASE_VERIFIED"
            else:
                event_type = "CASE_COLLECTED"

        self._audit_logger.log_event(
            event_type=event_type,
            actor=module,
            action=action,
            result=disposition,
            reason=reason,
            case_id=case_id or None,
            content_hash=content_sha256 or None,
        )

    # ------------------------------------------------------------------
    # 學習稽核日誌（透過 LearningAuditLogger 統一寫入，Hash Chain 相容）
    # ------------------------------------------------------------------
