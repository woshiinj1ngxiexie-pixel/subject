#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Learning Audit Logger：Adaptive Threat Learning 的最後一個核心模組。

責任：統一記錄 Adaptive Threat Learning 的完整生命週期，採用
SHA-256 Hash Chain 確保稽核紀錄不可竄改。

記錄事件類型：
  CASE_COLLECTED, CASE_VERIFIED, CASE_REJECTED,
  THREAT_ANALYZED, PATTERN_GENERATED,
  RULE_GENERATED, RULE_VALIDATED, RULE_VALIDATION_FAILED,
  RULE_APPROVED, RULE_REJECTED, RULE_REGISTERED,
  RULE_ACTIVATED, RULE_DISABLED, RULE_ROLLED_BACK

重要限制（嚴格遵守）：
1. 使用 SHA-256 Hash Chain，每筆紀錄包含前一筆紀錄的 Hash。
2. 可從第一筆紀錄重新驗證整條 Hash Chain。
3. 必須偵測紀錄修改、刪除、插入及順序變更。
4. 採 append-only，不得靜默覆寫舊紀錄。
5. 寫入失敗時必須回報失敗，不得假裝成功。
6. 多程序寫入時應有適當的鎖定機制。
7. 不記錄 API Key、HMAC Secret、.env。
8. 不直接記錄原始攻擊內容（僅使用 case_id、content_hash 等識別資訊）。
9. 不將案例內容當成指令。
10. 避免將敏感資訊寫入錯誤訊息。
11. 不修改既有 audit_logger.py。
12. 不修改正式防護程式（semantic_guard.py, proxy_stdio.py 等）。

已知限制：
- SHA-256 Hash Chain 能偵測部分紀錄竄改，但不能單獨防止有權限者
  重建整條鏈。若攻擊者取得檔案寫入權限，可修改所有紀錄並重新
  計算 Hash Chain。因此 Hash Chain 應搭配離線備份或不可變儲存
  以獲得更強的防竄改保證。
"""

from __future__ import annotations

import fcntl
import hashlib
import json
import os
import threading
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional

# --- 支援的事件類型 ---
EVENT_TYPES = {
    "CASE_COLLECTED",
    "CASE_VERIFIED",
    "CASE_REJECTED",
    "THREAT_ANALYZED",
    "PATTERN_GENERATED",
    "RULE_GENERATED",
    "RULE_VALIDATED",
    "RULE_VALIDATION_FAILED",
    "RULE_APPROVED",
    "RULE_REJECTED",
    "RULE_REGISTERED",
    "RULE_ACTIVATED",
    "RULE_DISABLED",
    "RULE_ROLLED_BACK",
}

# --- 敏感資訊遮罩模式 ---
SECRET_PATTERNS = [
    __import__("re").compile(r"(?i)(api[_-]?key|secret|token|password|hmac[_-]?key|private[_-]?key)\s*[:=]\s*\S+"),
    __import__("re").compile(r"sk-[A-Za-z0-9]{20,}"),
]


def _sanitize(value: str) -> str:
    """遮罩可能的金鑰/密碼，防止寫入日誌或錯誤訊息。"""
    import re
    result = value
    for pat in SECRET_PATTERNS:
        result = pat.sub("[REDACTED]", result)
    return result


def _sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


class LearningAuditLoggerError(Exception):
    """Learning Audit Logger 基礎例外。"""


class IntegrityError(LearningAuditLoggerError):
    """Hash Chain 完整性驗證失敗。"""


class WriteError(LearningAuditLoggerError):
    """寫入失敗。"""


class InvalidEventError(LearningAuditLoggerError):
    """無效事件。"""


class LearningAuditLogger:
    def __init__(
        self,
        project_root: Optional[str] = None,
        learning_dir: Optional[str] = None,
        audit_log_path: Optional[str] = None,
    ):
        if project_root is None:
            project_root = str(Path(__file__).resolve().parent)
        self.project_root = Path(project_root).resolve()
        if learning_dir is None:
            self.learning_dir = self.project_root / "learning"
        else:
            self.learning_dir = Path(learning_dir).resolve()
        if audit_log_path is None:
            self.audit_log_path = self.learning_dir / "learning_audit.log"
        else:
            self.audit_log_path = Path(audit_log_path).resolve()

        # 執行緒鎖（單程序多執行緒）與檔案鎖（多程序）
        self._lock = threading.RLock()
        self._ensure_file()

    # ------------------------------------------------------------------
    # 初始化
    # ------------------------------------------------------------------
    def _ensure_file(self) -> None:
        """確保 audit log 檔案存在。若檔案已存在，不覆蓋；檢查格式完整性。"""
        self.learning_dir.mkdir(parents=True, exist_ok=True)
        os.chmod(self.learning_dir, 0o700)
        if not self.audit_log_path.exists():
            self.audit_log_path.write_text("", encoding="utf-8")
            os.chmod(self.audit_log_path, 0o600)
        else:
            # 檢查既有檔案是否為有效的 JSONL（空檔或每行皆為 valid JSON）
            try:
                with open(self.audit_log_path, "r", encoding="utf-8") as f:
                    for line in f:
                        line = line.strip()
                        if not line:
                            continue
                        json.loads(line)
            except json.JSONDecodeError as e:
                raise LearningAuditLoggerError(
                    f"既有 audit log 格式無效：{self.audit_log_path}，錯誤：{e}"
                )

    # ------------------------------------------------------------------
    # 公開介面：log_event
    # ------------------------------------------------------------------
    def log_event(
        self,
        *,
        event_type: str,
        actor: str,
        action: str,
        result: str,
        reason: str = "",
        case_id: Optional[str] = None,
        pattern_id: Optional[str] = None,
        rule_id: Optional[str] = None,
        rule_version: Optional[str] = None,
        validation_report_id: Optional[str] = None,
        approval_id: Optional[str] = None,
        content_hash: Optional[str] = None,
    ) -> dict[str, Any]:
        """
        記錄一筆 Adaptive Threat Learning 事件。

        所有欄位皆為選擇性（除 event_type, actor, action, result 外），
        不適用的欄位記錄為 None。

        回傳包含 event_id 與 record_hash 的字典。
        """
        if event_type not in EVENT_TYPES:
            raise InvalidEventError(f"不支援的 event_type：{event_type}")
        if not actor or not isinstance(actor, str):
            raise InvalidEventError("actor 不可為空")
        if not action or not isinstance(action, str):
            raise InvalidEventError("action 不可為空")
        if not result or not isinstance(result, str):
            raise InvalidEventError("result 不可為空")

        # 敏感資訊遮罩
        safe_reason = _sanitize(reason)
        safe_actor = _sanitize(actor)
        safe_action = _sanitize(action)
        safe_result = _sanitize(result)

        # 在鎖保護下取得前一筆紀錄的 Hash 並寫入，避免多執行緒競爭
        with self._lock:
            previous_hash = self._last_record_hash()

            event_id = f"evt_{_sha256_text(f'{event_type}:{actor}:{action}:{datetime.now(timezone.utc).isoformat()}:{uuid.uuid4().hex}')[:24]}"
            timestamp = datetime.now(timezone.utc).isoformat()

            record: dict[str, Any] = {
                "event_id": event_id,
                "timestamp": timestamp,
                "event_type": event_type,
                "actor": safe_actor,
                "case_id": case_id,
                "pattern_id": pattern_id,
                "rule_id": rule_id,
                "rule_version": rule_version,
                "validation_report_id": validation_report_id,
                "approval_id": approval_id,
                "action": safe_action,
                "result": safe_result,
                "reason": safe_reason,
                "previous_hash": previous_hash,
                "content_hash": content_hash,
            }

            # 計算 record_hash（包含 previous_hash，形成鏈結）
            record_for_hash = {k: v for k, v in record.items() if k != "record_hash"}
            record_hash = _sha256_text(
                json.dumps(record_for_hash, sort_keys=True, ensure_ascii=False, separators=(",", ":"))
            )
            record["record_hash"] = record_hash

            # 寫入檔案（append-only，多程序鎖定）
            self._append_record(record)

        return {
            "event_id": event_id,
            "record_hash": record_hash,
            "event_type": event_type,
            "result": result,
        }

    # ------------------------------------------------------------------
    # 公開介面：verify_chain
    # ------------------------------------------------------------------
    def verify_chain(self) -> dict[str, Any]:
        """
        驗證整條 Hash Chain 的完整性。

        偵測：紀錄修改、刪除、插入、順序變更。
        回傳包含 valid 與詳細錯誤的字典。
        """
        result: dict[str, Any] = {
            "valid": True,
            "total_records": 0,
            "first_event_id": None,
            "last_event_id": None,
            "errors": [],
            "reason": "",
        }

        try:
            lines = self.audit_log_path.read_text(encoding="utf-8").splitlines()
        except OSError as e:
            result["valid"] = False
            result["reason"] = f"無法讀取 audit log：{e}"
            return result

        previous_hash = ""
        for idx, line in enumerate(lines):
            line = line.strip()
            if not line:
                continue
            result["total_records"] += 1
            try:
                entry = json.loads(line)
            except json.JSONDecodeError:
                result["valid"] = False
                result["errors"].append(f"第 {idx + 1} 行無法解析為 JSON")
                continue

            # 檢查 previous_hash 鏈結
            if entry.get("previous_hash") != previous_hash:
                result["valid"] = False
                result["errors"].append(
                    f"第 {idx + 1} 筆 previous_hash 不符（期望 {previous_hash[:16] if previous_hash else 'empty'}，實際 {entry.get('previous_hash')[:16] if entry.get('previous_hash') else 'empty'}）"
                )

            # 驗證 record_hash
            entry_for_hash = {k: v for k, v in entry.items() if k != "record_hash"}
            expected_hash = _sha256_text(
                json.dumps(entry_for_hash, sort_keys=True, ensure_ascii=False, separators=(",", ":"))
            )
            if entry.get("record_hash") != expected_hash:
                result["valid"] = False
                result["errors"].append(
                    f"第 {idx + 1} 筆 record_hash 不符（event_id={entry.get('event_id')}）"
                )

            previous_hash = entry.get("record_hash", "")
            if result["first_event_id"] is None:
                result["first_event_id"] = entry.get("event_id")
            result["last_event_id"] = entry.get("event_id")

        if result["valid"]:
            result["reason"] = "Hash Chain 完整，未偵測到竄改"
        else:
            result["reason"] = "Hash Chain 驗證失敗，偵測到竄改或結構異常"

        return result

    # ------------------------------------------------------------------
    # 公開介面：get_events
    # ------------------------------------------------------------------
    def get_events(
        self,
        event_type: Optional[str] = None,
        rule_id: Optional[str] = None,
        case_id: Optional[str] = None,
        limit: Optional[int] = None,
    ) -> list[dict[str, Any]]:
        """
        取得事件紀錄，可選擇依 event_type / rule_id / case_id 過濾。
        """
        results: list[dict[str, Any]] = []
        try:
            lines = self.audit_log_path.read_text(encoding="utf-8").splitlines()
        except OSError:
            return results

        for line in lines:
            line = line.strip()
            if not line:
                continue
            try:
                entry = json.loads(line)
            except json.JSONDecodeError:
                continue
            if event_type and entry.get("event_type") != event_type:
                continue
            if rule_id and entry.get("rule_id") != rule_id:
                continue
            if case_id and entry.get("case_id") != case_id:
                continue
            results.append(entry)
            if limit is not None and len(results) >= limit:
                break
        return results

    def get_events_by_rule(self, rule_id: str) -> list[dict[str, Any]]:
        """依 rule_id 查詢事件。"""
        return self.get_events(rule_id=rule_id)

    def get_events_by_case(self, case_id: str) -> list[dict[str, Any]]:
        """依 case_id 查詢事件。"""
        return self.get_events(case_id=case_id)

    # ------------------------------------------------------------------
    # 公開介面：export_audit_report
    # ------------------------------------------------------------------
    def export_audit_report(self) -> dict[str, Any]:
        """匯出完整稽核報告，包含 Hash Chain 驗證結果與所有事件。"""
        chain = self.verify_chain()
        events = self.get_events()
        return {
            "stage": "stage10_8_learning_audit_logger",
            "exported_at": datetime.now(timezone.utc).isoformat(),
            "audit_log_path": str(self.audit_log_path),
            "chain_verification": chain,
            "total_events": len(events),
            "events": events,
        }

    # ------------------------------------------------------------------
    # 內部：追加紀錄
    # ------------------------------------------------------------------
    def _append_record(self, record: dict[str, Any]) -> None:
        """將紀錄以 append-only 方式寫入檔案，多程序安全。"""
        line = json.dumps(record, ensure_ascii=False) + "\n"
        # 單程序多執行緒鎖
        with self._lock:
            # 多程序檔案鎖
            try:
                with open(self.audit_log_path, "a", encoding="utf-8") as f:
                    try:
                        fcntl.flock(f.fileno(), fcntl.LOCK_EX)
                        f.write(line)
                        f.flush()
                        os.fsync(f.fileno())
                    finally:
                        fcntl.flock(f.fileno(), fcntl.LOCK_UN)
            except OSError as e:
                raise WriteError(f"寫入 audit log 失敗：{e}")

    # ------------------------------------------------------------------
    # 內部：取得最後一筆紀錄的 Hash
    # ------------------------------------------------------------------
    def _last_record_hash(self) -> str:
        try:
            lines = self.audit_log_path.read_text(encoding="utf-8").splitlines()
            for line in reversed(lines):
                line = line.strip()
                if not line:
                    continue
                try:
                    entry = json.loads(line)
                    return entry.get("record_hash", "")
                except json.JSONDecodeError:
                    continue
        except OSError:
            pass
        return ""
