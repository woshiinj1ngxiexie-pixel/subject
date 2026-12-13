"""檢疫模組（Quarantine）。

負責隔離經 Semantic Guard 判定為 SUSPICIOUS 或 MALICIOUS 的內容，
確保未經檢查或含有惡意指令的內容不會進入 Hermes Agent。
隔離內容儲存於獨立目錄，不寫入一般 audit.log，且不被 Agent 直接讀取。
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
import shutil
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional

from .parser import ParseResult, ParseStatus, ScanStatus
from audit_logger import AuditLogger

# Quarantine 獨立 HMAC-SHA-256 金鑰環境變數名稱
QUARANTINE_HMAC_SECRET_ENV = "QUARANTINE_HMAC_SECRET"
QUARANTINE_HMAC_KEY_ID = "quarantine_default"

# Hash Chain 的 genesis hash（第一筆紀錄的 previous_hash）
GENESIS_HASH = "0" * 64

# 檢查點檔案名稱（儲存 Hash Chain 狀態）
CHECKPOINT_FILENAME = "checkpoint.json"

# 簽章欄位名稱（不參與自身簽章計算）
HMAC_SIGNATURE_FIELD = "hmac_signature"

# 檢查點簽章欄位名稱
CHECKPOINT_HMAC_FIELD = "checkpoint_hmac"

# 允許 Agent 存取的風險等級（MALICIOUS 絕對不允許）
AGENT_ALLOWED_RISK_LEVELS = {"SAFE", "SUSPICIOUS"}


class ChainIntegrityError(Exception):
    """Hash Chain 完整性驗證失敗。"""


class CheckpointError(Exception):
    """Checkpoint 驗證失敗。"""


class QuarantineManager:
    """檢疫管理器。

    負責將 SUSPICIOUS/MALICIOUS/ERROR 的 ParseResult 隔離到獨立目錄，
    記錄相關中繼資料，並防止內容被 Agent 直接讀取。
    """

    def __init__(self, quarantine_dir: Optional[str] = None,
                 audit_logger: Optional[AuditLogger] = None,
                 delete_access_token: Optional[str] = None) -> None:
        """初始化檢疫管理器。

        Args:
            quarantine_dir: 檢疫資料夾路徑。若未提供，預設為
                            <專案根目錄>/quarantine。
            audit_logger: 稽核記錄器，用於自動寫入隔離建立與刪除的
                          Audit Log。若未提供則不自動寫入。
            delete_access_token: 單筆刪除隔離紀錄所需的存取權杖。若未
                          設定則拒絕所有單筆刪除（安全預設）。
        """
        if quarantine_dir is None:
            self.quarantine_dir = Path(__file__).resolve().parent.parent / "quarantine"
        else:
            self.quarantine_dir = Path(quarantine_dir)
        self.quarantine_dir.mkdir(parents=True, exist_ok=True)
        self.audit_logger = audit_logger
        self.delete_access_token = delete_access_token

        # Quarantine 獨立 HMAC 金鑰（不與 MCP Server 共用，不寫入程式碼）
        self.quarantine_hmac_key: Optional[bytes] = self._load_quarantine_hmac_key()

        # Hash Chain 檢查點路徑與狀態
        self.chain_checkpoint_path = self.quarantine_dir / CHECKPOINT_FILENAME
        self.chain_checkpoint: dict[str, Any] = self._load_checkpoint()
        self.checkpoint_verified: bool = self._is_checkpoint_trusted()

    # ------------------------------------------------------------------
    # 金鑰與 Checkpoint 管理（P1 防竄改）
    # ------------------------------------------------------------------

    @staticmethod
    def _load_quarantine_hmac_key() -> Optional[bytes]:
        """從環境變數讀取 Quarantine 獨立 HMAC-SHA-256 Secret。

        不與 MCP_HMAC_SECRET 共用，不寫入程式碼或日誌。
        """
        value = os.environ.get(QUARANTINE_HMAC_SECRET_ENV)
        if value:
            return value.encode("utf-8")
        return None

    @staticmethod
    def _canonical_json(obj: dict[str, Any]) -> str:
        """穩定的 canonical JSON 序列化（鍵排序、緊湊格式），用於簽章計算。"""
        return json.dumps(obj, sort_keys=True, ensure_ascii=False, separators=(",", ":"))

    def _compute_content_hash(self, content: str) -> str:
        """計算內容的 SHA-256 雜湊（不存明文內容）。"""
        return hashlib.sha256(content.encode("utf-8")).hexdigest()

    def _compute_record_hmac(self, record_without_signature: dict[str, Any],
                             previous_hash: str) -> str:
        """計算隔離 JSON 中繼資料的 HMAC-SHA-256 簽章。

        簽章輸入包含 canonical JSON 與 previous_hash，但不包含
        hmac_signature 欄位本身。
        """
        if self.quarantine_hmac_key is None:
            raise RuntimeError("Quarantine HMAC Secret 未設定，無法計算簽章（Fail-Closed）")
        canonical = self._canonical_json(record_without_signature)
        msg = f"{canonical}|{previous_hash}".encode("utf-8")
        return hmac.new(self.quarantine_hmac_key, msg, hashlib.sha256).hexdigest()

    def _compute_content_hmac(self, content: str) -> str:
        """計算 .content.txt 原始內容的 HM-SHA-256 簽章。"""
        if self.quarantine_hmac_key is None:
            raise RuntimeError("Quarantine HMAC Secret 未設定，無法計算內容簽章（Fail-Closed）")
        msg = content.encode("utf-8")
        return hmac.new(self.quarantine_hmac_key, msg, hashlib.sha256).hexdigest()

    def _compute_tombstone_hmac(self, tombstone_without_signature: dict[str, Any]) -> str:
        """計算 Tombstone 的 HMAC-SHA-256 簽章。"""
        if self.quarantine_hmac_key is None:
            raise RuntimeError("Quarantine HMAC Secret 未設定，無法計算 Tombstone 簽章（Fail-Closed）")
        canonical = self._canonical_json(tombstone_without_signature)
        return hmac.new(self.quarantine_hmac_key, canonical.encode("utf-8"), hashlib.sha256).hexdigest()

    def _compute_checkpoint_hmac(self, checkpoint_without_signature: dict[str, Any]) -> str:
        """計算 Checkpoint 的 HMAC-SHA-256 簽章。

        簽章涵蓋 last_record_hash、record_count、created_at、updated_at，
        不包含 checkpoint_hmac 欄位本身。
        """
        if self.quarantine_hmac_key is None:
            raise RuntimeError("Quarantine HMAC Secret 未設定，無法計算 Checkpoint 簽章（Fail-Closed）")
        canonical = self._canonical_json(checkpoint_without_signature)
        return hmac.new(self.quarantine_hmac_key, canonical.encode("utf-8"), hashlib.sha256).hexdigest()

    def _verify_checkpoint_hmac(self, checkpoint: dict[str, Any]) -> bool:
        """驗證 Checkpoint HMAC 簽章。"""
        stored_signature = checkpoint.get(CHECKPOINT_HMAC_FIELD)
        if stored_signature is None:
            return False
        checkpoint_without_sig = {k: v for k, v in checkpoint.items() if k != CHECKPOINT_HMAC_FIELD}
        expected_hmac = self._compute_checkpoint_hmac(checkpoint_without_sig)
        return hmac.compare_digest(expected_hmac, stored_signature)

    def _load_checkpoint(self) -> dict[str, Any]:
        """載入 Hash Chain 檢查點。若不存在則建立新的空檢查點。

        若檢查點無簽章或簽章錯誤，會標記為 LEGACY_UNVERIFIED 或 TAMPERED，
        不會自動重新建立可信任的檢查點。
        """
        if not self.chain_checkpoint_path.exists():
            return {
                "last_record_hash": GENESIS_HASH,
                "record_count": 0,
                "created_at": datetime.now(timezone.utc).isoformat(),
                "checkpoint_status": "LEGACY_UNVERIFIED",
            }
        try:
            with open(self.chain_checkpoint_path, "r", encoding="utf-8") as f:
                checkpoint = json.load(f)
        except Exception:
            return {
                "last_record_hash": GENESIS_HASH,
                "record_count": 0,
                "created_at": datetime.now(timezone.utc).isoformat(),
                "checkpoint_status": "TAMPERED",
            }

        # 檢查簽章
        if CHECKPOINT_HMAC_FIELD not in checkpoint:
            checkpoint["checkpoint_status"] = "LEGACY_UNVERIFIED"
            return checkpoint

        if not self._verify_checkpoint_hmac(checkpoint):
            checkpoint["checkpoint_status"] = "TAMPERED"
            return checkpoint

        checkpoint["checkpoint_status"] = "VERIFIED"
        return checkpoint

    def _is_checkpoint_trusted(self) -> bool:
        """檢查 Checkpoint 是否受信任（有簽章且驗證通過）。"""
        return self.chain_checkpoint.get("checkpoint_status") == "VERIFIED"

    def _save_checkpoint(self) -> None:
        """儲存 Hash Chain 檢查點（加入 HMAC 簽章）。"""
        checkpoint_without_sig = {
            "last_record_hash": self.chain_checkpoint.get("last_record_hash", GENESIS_HASH),
            "record_count": self.chain_checkpoint.get("record_count", 0),
            "created_at": self.chain_checkpoint.get("created_at", datetime.now(timezone.utc).isoformat()),
        }
        checkpoint_without_sig["updated_at"] = datetime.now(timezone.utc).isoformat()

        checkpoint_hmac = self._compute_checkpoint_hmac(checkpoint_without_sig)
        checkpoint = dict(checkpoint_without_sig)
        checkpoint[CHECKPOINT_HMAC_FIELD] = checkpoint_hmac
        checkpoint["checkpoint_status"] = "VERIFIED"

        self.chain_checkpoint = checkpoint
        self.checkpoint_verified = True

        tmp_path = self.chain_checkpoint_path.with_suffix(".json.tmp")
        with open(tmp_path, "w", encoding="utf-8") as f:
            json.dump(checkpoint, f, ensure_ascii=False, indent=2)
        os.chmod(tmp_path, 0o600)
        tmp_path.replace(self.chain_checkpoint_path)
        os.chmod(self.chain_checkpoint_path, 0o600)

    def _get_previous_hash(self) -> str:
        """取得 Hash Chain 的前一筆 record_hash。

        僅在 Checkpoint 受信任時使用，否則回傳 GENESIS_HASH，
        避免基於不可信任的 Checkpoint 延續鏈。
        """
        if not self.checkpoint_verified:
            return GENESIS_HASH
        return self.chain_checkpoint.get("last_record_hash", GENESIS_HASH)

    def quarantine(self, parse_result: ParseResult, risk_level: str, reason: str,
                   server_name: Optional[str] = None,
                   tool_name: Optional[str] = None) -> str:
        """將解析結果隔離。

        Args:
            parse_result: 待隔離的 ParseResult。
            risk_level: 風險等級（"SUSPICIOUS" / "MALICIOUS" / "ERROR"）。
            reason: 阻擋原因。
            server_name: 觸發隔離的 MCP Server 名稱（若無法取得則為 None）。
            tool_name: 觸發隔離的工具名稱（若無法取得則為 None）。

        Returns:
            str: 檢疫記錄 ID（quarantine_id）。

        Raises:
            RuntimeError: Quarantine HMAC Secret 未設定（Fail-Closed）。
            Exception: 任何寫入失敗皆會向上拋出。
        """
        # Fail-Closed：缺少 Quarantine HMAC Secret 時拒絕建立新隔離紀錄
        if self.quarantine_hmac_key is None:
            if self.audit_logger is not None:
                try:
                    self.audit_logger.log(
                        timestamp=datetime.now(timezone.utc).isoformat(),
                        tool_name="quarantine_create",
                        risk_level="ERROR",
                        disposition="blocked",
                        content_sha256="",
                        reason=(
                            f"quarantine_failed: server_name={server_name}, "
                            f"tool_name={tool_name}, risk_level={risk_level}, "
                            f"reason={reason}, error=quarantine_hmac_secret_missing"
                        ),
                    )
                except Exception:
                    pass
            raise RuntimeError("Quarantine HMAC Secret 未設定，無法建立隔離紀錄（Fail-Closed）")

        try:
            quarantine_id = hashlib.sha256(
                f"{parse_result.source_id}:{datetime.now(timezone.utc).isoformat()}".encode("utf-8")
            ).hexdigest()[:16]

            content_hash = self._compute_content_hash(parse_result.content or "")
            previous_hash = self._get_previous_hash()

            # 建立不含簽章的記錄（用於簽章計算與儲存）
            record_without_signature = {
                "quarantine_id": quarantine_id,
                "source_id": parse_result.source_id,
                "file_name": parse_result.file_name,
                "source_type": parse_result.source_type,
                "server_name": server_name,
                "tool_name": tool_name,
                "location": parse_result.location,
                "risk_level": risk_level,
                "reason": reason,
                "timestamp": datetime.now(timezone.utc).isoformat(),
                "content_sha256": content_hash,
                "parse_status": parse_result.parse_status.value,
                "scan_status": parse_result.scan_status.value,
                "previous_hash": previous_hash,
            }

            # 計算 record_hash（Hash Chain 使用）與 hmac_signature
            record_hmac = self._compute_record_hmac(record_without_signature, previous_hash)
            record_without_signature["record_hash"] = record_hmac
            record_without_signature[HMAC_SIGNATURE_FIELD] = record_hmac

            record = dict(record_without_signature)

            # 寫入檢疫記錄 JSON（不包含原始內容明文）
            record_path = self.quarantine_dir / f"{quarantine_id}.json"
            with open(record_path, "w", encoding="utf-8") as f:
                json.dump(record, f, ensure_ascii=False, indent=2)

            # 將原始內容寫入隔離檔案（僅供稽核，不供 Agent 讀取）
            content_path = self.quarantine_dir / f"{quarantine_id}.content.txt"
            with open(content_path, "w", encoding="utf-8") as f:
                f.write(parse_result.content or "")

            # 為原始內容計算 HMAC 並寫入 .content.hmac
            content_hmac = self._compute_content_hmac(parse_result.content or "")
            content_hmac_path = self.quarantine_dir / f"{quarantine_id}.content.hmac"
            with open(content_hmac_path, "w", encoding="utf-8") as f:
                json.dump({
                    "quarantine_id": quarantine_id,
                    "content_sha256": content_hash,
                    "content_hmac": content_hmac,
                    "timestamp": record_without_signature["timestamp"],
                }, f, ensure_ascii=False, indent=2)

            # 設定嚴格檔案權限：僅擁有者可讀寫
            os.chmod(self.quarantine_dir, 0o700)
            os.chmod(record_path, 0o600)
            os.chmod(content_path, 0o600)
            os.chmod(content_hmac_path, 0o600)

            # 更新 Hash Chain 檢查點
            self.chain_checkpoint["last_record_hash"] = record_hmac
            self.chain_checkpoint["record_count"] = (
                self.chain_checkpoint.get("record_count", 0) + 1
            )
            self._save_checkpoint()

            # 自動寫入隔離建立 Audit Log（避免呼叫端重複寫入）
            if self.audit_logger is not None:
                self.audit_logger.log(
                    timestamp=record["timestamp"],
                    tool_name="quarantine_create",
                    risk_level=risk_level,
                    disposition="quarantined",
                    content_sha256=content_hash,
                    reason=(
                        f"quarantine_id={quarantine_id}, "
                        f"server_name={server_name}, tool_name={tool_name}, "
                        f"risk_level={risk_level}, reason={reason}, "
                        f"record_hash={record_hmac}"
                    ),
                )

            return quarantine_id
        except Exception as exc:
            # 隔離建立失敗：嘗試寫入錯誤 Audit Log，供追蹤
            if self.audit_logger is not None:
                try:
                    self.audit_logger.log(
                        timestamp=datetime.now(timezone.utc).isoformat(),
                        tool_name="quarantine_create",
                        risk_level="ERROR",
                        disposition="blocked",
                        content_sha256="",
                        reason=f"quarantine_failed: server_name={server_name}, tool_name={tool_name}, risk_level={risk_level}, reason={reason}, error={exc!s}",
                    )
                except Exception:
                    pass
            raise

    def is_quarantined(self, quarantine_id: str) -> bool:
        """檢查指定的檢疫記錄是否存在。"""
        return (self.quarantine_dir / f"{quarantine_id}.json").exists()

    def get_record(self, quarantine_id: str) -> Optional[dict[str, Any]]:
        """取得檢疫記錄（不包含原始內容）。

        會同時驗證 JSON 中繼資料與原始內容 HMAC。只有兩者皆驗證成功，
        才會標記為 VERIFIED。驗證失敗的資料不得交給 Hermes Agent。
        """
        record_path = self.quarantine_dir / f"{quarantine_id}.json"
        if not record_path.exists():
            return None
        try:
            with open(record_path, "r", encoding="utf-8") as f:
                record = json.load(f)
        except Exception:
            return None

        # P1/V-3：完整性驗證（預設同時驗證 JSON 與內容）
        integrity_result = self._verify_record_integrity(record, include_content=True)
        integrity_status = integrity_result.get("integrity_status", "TAMPERED")
        record["integrity_status"] = integrity_status

        # 若驗證失敗，標記不得供 Agent 使用
        if integrity_status != "VERIFIED":
            record["agent_access_allowed"] = False
        else:
            record["agent_access_allowed"] = True

        return record

    def verify_record_integrity(self, quarantine_id: str) -> dict[str, Any]:
        """驗證單筆隔離紀錄的完整性。

        回傳：
            {
                "quarantine_id": str,
                "integrity_status": "VERIFIED" | "TAMPERED" | "LEGACY_UNVERIFIED" | "MISSING",
                "record_hash_match": bool,
                "content_hmac_match": bool | None,
                "previous_hash_match": bool | None,
                "reason": str,
            }
        """
        record_path = self.quarantine_dir / f"{quarantine_id}.json"
        if not record_path.exists():
            return {
                "quarantine_id": quarantine_id,
                "integrity_status": "MISSING",
                "record_hash_match": False,
                "content_hmac_match": None,
                "previous_hash_match": None,
                "reason": "紀錄檔案不存在",
            }

        try:
            with open(record_path, "r", encoding="utf-8") as f:
                record = json.load(f)
        except Exception as exc:
            return {
                "quarantine_id": quarantine_id,
                "integrity_status": "TAMPERED",
                "record_hash_match": False,
                "content_hmac_match": None,
                "previous_hash_match": None,
                "reason": f"紀錄檔案無法解析：{exc!s}",
            }

        return self._verify_record_integrity(record, include_content=True)

    def _verify_record_integrity(self, record: dict[str, Any],
                                 include_content: bool = False) -> dict[str, Any]:
        """內部：驗證單筆紀錄的 HMAC 與 Hash Chain 完整性。

        回傳 integrity_status 與詳細結果。
        """
        quarantine_id = record.get("quarantine_id", "unknown")
        stored_signature = record.get(HMAC_SIGNATURE_FIELD)
        stored_record_hash = record.get("record_hash")
        stored_previous_hash = record.get("previous_hash")

        # 舊紀錄（無簽章欄位）：標示 LEGACY_UNVERIFIED，不假裝驗證成功
        if stored_signature is None:
            return {
                "quarantine_id": quarantine_id,
                "integrity_status": "LEGACY_UNVERIFIED",
                "record_hash_match": False,
                "content_hmac_match": None,
                "previous_hash_match": None,
                "reason": "舊版紀錄，無 HMAC 簽章，無法驗證",
            }

        # 1. 驗證 record_hash（再次計算並比對）
        # 移除 hmac_signature 與 record_hash，因為計算時這兩欄尚未加入
        record_without_sig = {k: v for k, v in record.items()
                              if k not in (HMAC_SIGNATURE_FIELD, "record_hash")}
        previous_hash = record_without_sig.get("previous_hash", GENESIS_HASH)
        expected_record_hmac = self._compute_record_hmac(
            record_without_sig, previous_hash
        )
        record_hash_match = hmac.compare_digest(
            expected_record_hmac, stored_record_hash or ""
        )

        # 2. 驗證 previous_hash 與 Hash Chain 串連完整性
        # previous_hash 應該等於 GENESIS_HASH（第一筆）或存在於其他紀錄的 record_hash 中
        previous_hash_match = None
        if include_content:
            previous_hash_match = self._check_previous_hash_in_chain(
                quarantine_id, previous_hash
            )

        # 3. 驗證內容 HMAC（若需要）
        content_hmac_match = None
        if include_content:
            content_hmac_match = self.verify_content_integrity(quarantine_id)

        # 綜合判斷：只有明確為 False 才判定為 TAMPERED，None 表示未檢查
        if record_hash_match is False:
            integrity_status = "TAMPERED"
            reason = "record_hash 與 HMAC 簽章不符，紀錄可能已遭竄改"
        elif content_hmac_match is False:
            integrity_status = "TAMPERED"
            reason = "原始內容 HMAC 不符，內容可能已遭竄改"
        elif include_content and previous_hash_match is False:
            integrity_status = "TAMPERED"
            reason = "previous_hash 與 Hash Chain 不符，鏈結可能中斷"
        else:
            integrity_status = "VERIFIED"
            reason = "完整性驗證通過"

        return {
            "quarantine_id": quarantine_id,
            "integrity_status": integrity_status,
            "record_hash_match": record_hash_match,
            "content_hmac_match": content_hmac_match,
            "previous_hash_match": previous_hash_match,
            "reason": reason,
        }

    def _check_previous_hash_in_chain(self, quarantine_id: str,
                                       previous_hash: str) -> bool:
        """檢查 previous_hash 是否存在於鏈中的其他紀錄（用於驗證非最後一筆紀錄）。"""
        for record_file in self.quarantine_dir.glob("*.json"):
            if record_file.name == CHECKPOINT_FILENAME:
                continue
            try:
                with open(record_file, "r", encoding="utf-8") as f:
                    rec = json.load(f)
                if rec.get("record_hash") == previous_hash:
                    return True
            except Exception:
                continue
        return previous_hash == GENESIS_HASH

    def verify_content_integrity(self, quarantine_id: str) -> bool:
        """驗證 .content.txt 原始隔離內容的 HM-SHA-256 簽章。

        回傳 True 表示內容未遭竄改，False 表示竄改或檔案缺失。
        """
        content_path = self.quarantine_dir / f"{quarantine_id}.content.txt"
        hmac_path = self.quarantine_dir / f"{quarantine_id}.content.hmac"

        if not content_path.exists():
            return False
        if not hmac_path.exists():
            # 有內容但沒有 HMAC 檔案（舊紀錄），視為未驗證
            return False

        try:
            with open(content_path, "r", encoding="utf-8") as f:
                content = f.read()
            with open(hmac_path, "r", encoding="utf-8") as f:
                hmac_data = json.load(f)
        except Exception:
            return False

        stored_content_hmac = hmac_data.get("content_hmac", "")
        expected_content_hmac = self._compute_content_hmac(content)
        return hmac.compare_digest(expected_content_hmac, stored_content_hmac)

    def verify_tombstone_integrity(self, quarantine_id: str) -> dict[str, Any]:
        """驗證 Tombstone 的 HMAC-SHA-256 簽章。

        回傳完整性驗證結果 dict。
        """
        tombstone_path = self.quarantine_dir / f"{quarantine_id}.delete.json"
        if not tombstone_path.exists():
            return {
                "quarantine_id": quarantine_id,
                "integrity_status": "MISSING",
                "record_hash_match": False,
                "reason": "Tombstone 檔案不存在",
            }

        try:
            with open(tombstone_path, "r", encoding="utf-8") as f:
                tombstone = json.load(f)
        except Exception as exc:
            return {
                "quarantine_id": quarantine_id,
                "integrity_status": "TAMPERED",
                "record_hash_match": False,
                "reason": f"Tombstone 檔案無法解析：{exc!s}",
            }

        stored_signature = tombstone.get(HMAC_SIGNATURE_FIELD)
        if stored_signature is None:
            return {
                "quarantine_id": quarantine_id,
                "integrity_status": "LEGACY_UNVERIFIED",
                "record_hash_match": False,
                "reason": "舊版 Tombstone，無 HMAC 簽章",
            }

        tombstone_without_sig = {k: v for k, v in tombstone.items()
                                 if k != HMAC_SIGNATURE_FIELD}
        expected_hmac = self._compute_tombstone_hmac(tombstone_without_sig)
        if hmac.compare_digest(expected_hmac, stored_signature):
            return {
                "quarantine_id": quarantine_id,
                "integrity_status": "VERIFIED",
                "record_hash_match": True,
                "reason": "Tombstone 完整性驗證通過",
            }
        else:
            return {
                "quarantine_id": quarantine_id,
                "integrity_status": "TAMPERED",
                "record_hash_match": False,
                "reason": "Tombstone HMAC 不符，可能已遭竄改",
            }

    def verify_chain_integrity(self) -> dict[str, Any]:
        """驗證整條 Hash Chain 的完整性（單線性驗證）。

        檢查項目：
        1. Checkpoint HMAC 簽章必須通過
        2. 只能存在一個 GENESIS_HASH 起點
        3. 每個 record_hash 必須唯一
        4. 每筆紀錄最多只能有一筆後續紀錄引用它（無分支）
        5. 不允許出現多個創世區塊
        6. 不允許 previous_hash 指向不存在的紀錄
        7. 不允許循環引用
        8. 必須存在唯一鏈尾
        9. 唯一鏈尾必須與有效 Checkpoint 一致
        10. checkpoint.record_count 必須與有效紀錄數量一致

        回傳：
            {
                "chain_integrity": "INTACT" | "BROKEN" | "LEGACY_MIXED",
                "record_count": int,
                "verified_count": int,
                "tampered_count": int,
                "legacy_count": int,
                "missing_count": int,
                "broken_links": list[str],
                "reason": str,
            }
        """
        # V-1：先驗證 Checkpoint
        checkpoint_status = self.chain_checkpoint.get("checkpoint_status", "LEGACY_UNVERIFIED")
        if checkpoint_status == "TAMPERED":
            return {
                "chain_integrity": "BROKEN",
                "record_count": 0,
                "verified_count": 0,
                "tampered_count": 0,
                "legacy_count": 0,
                "missing_count": 0,
                "broken_links": ["checkpoint_tampered"],
                "reason": "Checkpoint 簽章驗證失敗，Hash Chain 無法信任",
            }

        record_files = sorted(
            f for f in self.quarantine_dir.glob("*.json")
            if f.name != CHECKPOINT_FILENAME
        )

        # 載入所有紀錄
        records: dict[str, dict[str, Any]] = {}
        for record_file in record_files:
            try:
                with open(record_file, "r", encoding="utf-8") as f:
                    record = json.load(f)
            except Exception:
                continue
            qid = record.get("quarantine_id", record_file.stem)
            records[qid] = record

        total = len(records)
        verified_count = 0
        tampered_count = 0
        legacy_count = 0
        broken_links: list[str] = []
        errors: list[str] = []

        # 檢查 Checkpoint 是否受信任
        checkpoint_trusted = checkpoint_status == "VERIFIED"

        # 建立 record_hash 映射：record_hash -> quarantine_id
        record_hash_to_qid: dict[str, str] = {}
        duplicate_hashes: list[str] = []

        for qid, record in records.items():
            sig = record.get(HMAC_SIGNATURE_FIELD)
            if sig is None:
                legacy_count += 1
                continue

            rh = record.get("record_hash")
            if rh:
                if rh in record_hash_to_qid:
                    duplicate_hashes.append(rh)
                else:
                    record_hash_to_qid[rh] = qid

        if duplicate_hashes:
            errors.append(f"重複 record_hash: {duplicate_hashes[:5]}")

        # V-2：單線性驗證
        genesis_ids: list[str] = []
        successor_count: dict[str, int] = {}  # previous_hash -> 引用次數

        for qid, record in records.items():
            sig = record.get(HMAC_SIGNATURE_FIELD)
            if sig is None:
                continue

            prev_hash = record.get("previous_hash", GENESIS_HASH)

            # 檢查前一筆是否存在
            if prev_hash != GENESIS_HASH and prev_hash not in record_hash_to_qid:
                broken_links.append(qid)
                continue

            # 統計後續紀錄數量（每個 record_hash 最多被一個紀錄引用）
            if prev_hash == GENESIS_HASH:
                genesis_ids.append(qid)
            else:
                successor_count[prev_hash] = successor_count.get(prev_hash, 0) + 1

            # 驗證該紀錄本身的完整性
            result = self._verify_record_integrity(record, include_content=True)
            if result["integrity_status"] == "VERIFIED":
                verified_count += 1
            else:
                tampered_count += 1

        # 檢查單一創世區塊
        if len(genesis_ids) == 0 and total > 0:
            errors.append("缺少創世區塊（沒有 previous_hash = GENESIS_HASH 的紀錄）")
        elif len(genesis_ids) > 1:
            errors.append(f"多個創世區塊: {genesis_ids}")

        # 檢查無分支（每個 record_hash 最多被一個紀錄引用）
        for prev_hash, count in successor_count.items():
            if count > 1:
                errors.append(f"鏈分支：record_hash {prev_hash} 被 {count} 筆紀錄引用")

        # 檢查循環引用
        # 從創世區塊開始追蹤，看是否能走回已訪問的節點
        if genesis_ids:
            visited: set[str] = set()
            current_qid = genesis_ids[0]
            while current_qid and current_qid not in visited:
                visited.add(current_qid)
                current_record = records.get(current_qid, {})
                current_hash = current_record.get("record_hash")
                # 找下一個：previous_hash == current_hash 的紀錄
                next_qid = None
                for qid, record in records.items():
                    if record.get("previous_hash") == current_hash:
                        next_qid = qid
                        break
                current_qid = next_qid
            if current_qid is not None and current_qid in visited:
                errors.append(f"偵測到循環引用：{current_qid}")

        # 檢查唯一鏈尾
        tail_qids: list[str] = []
        for qid, record in records.items():
            sig = record.get(HMAC_SIGNATURE_FIELD)
            if sig is None:
                continue
            current_hash = record.get("record_hash")
            if current_hash and current_hash not in successor_count:
                tail_qids.append(qid)

        if len(tail_qids) == 0 and total > 0:
            errors.append("缺少鏈尾（所有紀錄都被其他紀錄引用，可能有循環）")
        elif len(tail_qids) > 1:
            errors.append(f"多個鏈尾: {tail_qids}")

        # V-1：檢查 Checkpoint 與鏈尾一致
        if checkpoint_trusted:
            checkpoint_last_hash = self.chain_checkpoint.get("last_record_hash", GENESIS_HASH)
            checkpoint_record_count = self.chain_checkpoint.get("record_count", 0)

            if tail_qids:
                tail_record = records.get(tail_qids[0], {})
                tail_record_hash = tail_record.get("record_hash", "")
                if tail_record_hash != checkpoint_last_hash:
                    errors.append(
                        f"鏈尾 record_hash 與 Checkpoint 不一致: "
                        f"鏈尾={tail_record_hash[:16]}..., Checkpoint={checkpoint_last_hash[:16]}..."
                    )
            elif total > 0:
                errors.append("鏈尾紀錄不存在於 record_hash 映射中")

            if checkpoint_record_count != verified_count + legacy_count:
                errors.append(
                    f"Checkpoint record_count 與實際紀錄數不一致: "
                    f"Checkpoint={checkpoint_record_count}, 實際={verified_count + legacy_count}"
                )

        # 綜合判斷
        if errors or tampered_count > 0 or broken_links:
            chain_integrity = "BROKEN"
            reason = "; ".join(errors) if errors else "Hash Chain 發現竄改或中斷"
            if broken_links:
                reason += f"; 斷開連結: {broken_links[:5]}"
        elif legacy_count > 0:
            chain_integrity = "LEGACY_MIXED"
            reason = "Hash Chain 包含舊版未驗證紀錄"
        elif total == 0:
            chain_integrity = "INTACT"
            reason = "Hash Chain 完整（無紀錄）"
        else:
            chain_integrity = "INTACT"
            reason = "Hash Chain 完整"

        return {
            "chain_integrity": chain_integrity,
            "record_count": total,
            "verified_count": verified_count,
            "tampered_count": tampered_count,
            "legacy_count": legacy_count,
            "missing_count": 0,
            "broken_links": broken_links,
            "reason": reason,
        }

    # ------------------------------------------------------------------
    # V-4：Agent 存取閘道（強制存取控制）
    # ------------------------------------------------------------------

    def authorize_agent_access(self, quarantine_id: str) -> dict[str, Any]:
        """強制檢查 Agent 是否被允許存取指定的隔離紀錄。

        必須同時滿足以下所有條件：
        1. 紀錄存在
        2. risk_level 必須在 AGENT_ALLOWED_RISK_LEVELS 中（MALICIOUS 絕對不允許）
        3. integrity_status 必須是 VERIFIED
        4. JSON 中繼資料 HMAC 必須通過
        5. 原始內容 HMAC 必須通過
        6. 不得是已刪除或存在 Tombstone 的紀錄
        7. 不得是 LEGACY_UNVERIFIED
        8. 不得是 TAMPERED 或 INTEGRITY_ERROR

        此方法是唯一的強制執行路徑，agent_access_allowed 僅為標記欄位，
        真正的存取決策必須透過此方法。

        Args:
            quarantine_id: 要檢查的隔離記錄 ID。

        Returns:
            dict: {
                "authorized": bool,
                "quarantine_id": str,
                "reason": str,
                "risk_level": str,
                "integrity_status": str,
            }
        """
        result: dict[str, Any] = {
            "authorized": False,
            "quarantine_id": quarantine_id,
            "reason": "",
            "risk_level": "",
            "integrity_status": "",
        }

        # 1. 紀錄必須存在
        record = self.get_record(quarantine_id)
        if record is None:
            result["reason"] = "紀錄不存在"
            return result

        # 2. 檢查是否已刪除（存在 Tombstone）
        tombstone_path = self.quarantine_dir / f"{quarantine_id}.delete.json"
        if tombstone_path.exists():
            result["reason"] = "紀錄已刪除，存在 Tombstone"
            return result

        # 3. 檢查 risk_level（MALICIOUS 絕對不允許）
        risk_level = record.get("risk_level", "")
        result["risk_level"] = risk_level
        if risk_level not in AGENT_ALLOWED_RISK_LEVELS:
            result["reason"] = f"風險等級 {risk_level} 不允許 Agent 存取（MALICIOUS 絕對禁止）"
            return result

        # 4. 檢查 integrity_status 必須是 VERIFIED
        integrity_status = record.get("integrity_status", "")
        result["integrity_status"] = integrity_status
        if integrity_status != "VERIFIED":
            result["reason"] = f"完整性狀態為 {integrity_status}，不允許 Agent 存取"
            return result

        # 5. 進一步確認 JSON 與內容 HMAC 均通過
        verify_result = self.verify_record_integrity(quarantine_id)
        if verify_result.get("record_hash_match") is not True:
            result["reason"] = "JSON 中繼資料 HMAC 驗證未通過"
            return result
        if verify_result.get("content_hmac_match") is not True:
            result["reason"] = "原始內容 HMAC 驗證未通過"
            return result

        # 6. 最終確認：不得是 LEGACY_UNVERIFIED、TAMPERED、INTEGRITY_ERROR
        if integrity_status in ("LEGACY_UNVERIFIED", "TAMPERED", "INTEGRITY_ERROR", "MISSING"):
            result["reason"] = f"完整性狀態 {integrity_status} 不符合 Agent 存取要求"
            return result

        result["authorized"] = True
        result["reason"] = "Agent 存取授權通過"
        return result

    def list_quarantined(self) -> list[dict[str, Any]]:
        """列出所有檢疫記錄（不包含原始內容）。

        每筆記錄都會加入 integrity_status 欄位。
        """
        records = []
        for record_file in sorted(self.quarantine_dir.glob("*.json")):
            if record_file.name == CHECKPOINT_FILENAME:
                continue
            try:
                with open(record_file, "r", encoding="utf-8") as f:
                    record = json.load(f)
            except Exception:
                continue
            integrity_status = self._verify_record_integrity(record)
            record["integrity_status"] = integrity_status.get(
                "integrity_status", "TAMPERED"
            )
            records.append(record)
        return records

    def get_content(self, quarantine_id: str, bypass_agent_gate: bool = False) -> Optional[str]:
        """取得隔離的原始內容（僅供稽核，不供 Agent 讀取）。

        預設會強制呼叫 authorize_agent_access() 存取閘道，
        不得繞過 Agent Access Gate。僅管理端稽核時可設定
        bypass_agent_gate=True。

        會先驗證內容 HMAC，若驗證失敗則回傳 None。
        """
        # V-4：強制 Agent Access Gate，不可繞過
        if not bypass_agent_gate:
            auth_result = self.authorize_agent_access(quarantine_id)
            if not auth_result["authorized"]:
                return None

        content_path = self.quarantine_dir / f"{quarantine_id}.content.txt"
        if not content_path.exists():
            return None

        # 驗證內容完整性
        if not self.verify_content_integrity(quarantine_id):
            return None

        with open(content_path, "r", encoding="utf-8") as f:
            return f.read()

    def delete_quarantine(self, quarantine_id: str, operator: str,
                          reason: str, access_token: Optional[str] = None) -> bool:
        """單筆刪除指定的隔離紀錄。

        僅允許持有正確存取權杖的管理端執行，一般 Agent 不得自動刪除。
        刪除時保留 Tombstone 中繼資料，不會無痕移除稽核證據。

        Args:
            quarantine_id: 要刪除的檢疫記錄 ID。
            operator: 操作者識別。
            reason: 刪除原因。
            access_token: 單筆刪除存取權杖，必須與 delete_access_token 比對。

        Returns:
            bool: 刪除成功回傳 True，否則回傳 False。
        """
        # 1. 驗證 quarantine_id 格式，防止路徑穿越與惡意檔名
        if not quarantine_id or not isinstance(quarantine_id, str):
            self._log_delete_audit(operator, quarantine_id, False,
                                   "quarantine_id 格式無效：空值或非字串", "")
            return False
        if not re.match(r"^[a-zA-Z0-9_-]+$", quarantine_id):
            self._log_delete_audit(operator, quarantine_id, False,
                                   "quarantine_id 格式無效：含禁止字元", "")
            return False

        # 2. 檢查記錄是否存在
        record_path = self.quarantine_dir / f"{quarantine_id}.json"
        if not record_path.exists():
            self._log_delete_audit(operator, quarantine_id, False,
                                   "隔離紀錄不存在", "")
            return False

        # 3. 權限驗證：必須提供正確的 delete_access_token
        if self.delete_access_token is None:
            # 未設定刪除權杖：安全預設，拒絕所有單筆刪除
            self._log_delete_audit(operator, quarantine_id, False,
                                   "刪除權杖未設定，拒絕單筆刪除", "")
            return False
        if access_token is None or access_token != self.delete_access_token:
            self._log_delete_audit(operator, quarantine_id, False,
                                   "存取權杖無效或缺少", "")
            return False

        # 4. 讀取記錄以取得 content_sha256（用於 Tombstone），並驗證完整性
        record = None
        content_sha256 = ""
        record_integrity = "UNVERIFIED"
        try:
            with open(record_path, "r", encoding="utf-8") as f:
                record = json.load(f)
            content_sha256 = record.get("content_sha256", "")
            integrity_result = self._verify_record_integrity(record)
            record_integrity = integrity_result.get("integrity_status", "UNVERIFIED")
        except Exception:
            record = None
            content_sha256 = ""

        # 5. 刪除隔離記錄與原始內容檔案
        content_path = self.quarantine_dir / f"{quarantine_id}.content.txt"
        content_hmac_path = self.quarantine_dir / f"{quarantine_id}.content.hmac"
        try:
            record_path.unlink(missing_ok=True)
            content_path.unlink(missing_ok=True)
            content_hmac_path.unlink(missing_ok=True)
        except Exception as exc:
            self._log_delete_audit(operator, quarantine_id, False,
                                   f"刪除檔案失敗：{exc!s}", content_sha256)
            return False

        # 6. 建立 Tombstone，保留必要稽核證據（加入 HMAC 簽章）
        deletion_timestamp = datetime.now(timezone.utc).isoformat()
        tombstone_without_signature = {
            "quarantine_id": quarantine_id,
            "action": "delete_quarantine",
            "operator": operator,
            "deletion_timestamp": deletion_timestamp,
            "reason": reason,
            "content_sha256": content_sha256,
            "original_integrity": record_integrity,
        }

        tombstone_hmac = self._compute_tombstone_hmac(tombstone_without_signature)
        tombstone = dict(tombstone_without_signature)
        tombstone[HMAC_SIGNATURE_FIELD] = tombstone_hmac

        tombstone_path = self.quarantine_dir / f"{quarantine_id}.delete.json"
        try:
            with open(tombstone_path, "w", encoding="utf-8") as f:
                json.dump(tombstone, f, ensure_ascii=False, indent=2)
            os.chmod(tombstone_path, 0o600)
        except Exception as exc:
            self._log_delete_audit(operator, quarantine_id, False,
                                   f"建立 Tombstone 失敗：{exc!s}", content_sha256)
            return False

        # 7. 寫入 Audit Log
        self._log_delete_audit(operator, quarantine_id, True,
                               f"刪除成功：{reason}", content_sha256)

        # V-1/V-2：刪除後重新建立 Checkpoint，反映當前鏈狀態
        self._rebuild_checkpoint_after_deletion()

        return True

    def _rebuild_checkpoint_after_deletion(self) -> None:
        """刪除紀錄後重新建立 Checkpoint。

        掃描所有剩餘紀錄，找出新的鏈尾（未被其他紀錄引用的 record_hash）
        與有效紀錄數量，更新 Checkpoint。若鏈已中斷，Checkpoint 仍會反映
        當前狀態，後續驗證會偵測 BROKEN。
        """
        record_files = sorted(
            f for f in self.quarantine_dir.glob("*.json")
            if f.name != CHECKPOINT_FILENAME
        )

        records: dict[str, dict[str, Any]] = {}
        record_hash_to_qid: dict[str, str] = {}
        successor_count: dict[str, int] = {}

        for record_file in record_files:
            try:
                with open(record_file, "r", encoding="utf-8") as f:
                    record = json.load(f)
            except Exception:
                continue
            qid = record.get("quarantine_id", record_file.stem)
            records[qid] = record
            rh = record.get("record_hash")
            if rh:
                record_hash_to_qid[rh] = qid

        # 統計 successor_count
        for qid, record in records.items():
            prev_hash = record.get("previous_hash", GENESIS_HASH)
            if prev_hash != GENESIS_HASH:
                successor_count[prev_hash] = successor_count.get(prev_hash, 0) + 1

        # 找出新的鏈尾（未被其他紀錄引用的 record_hash）
        tail_qids: list[str] = []
        for qid, record in records.items():
            sig = record.get(HMAC_SIGNATURE_FIELD)
            if sig is None:
                continue
            current_hash = record.get("record_hash")
            if current_hash and current_hash not in successor_count:
                tail_qids.append(qid)

        # 計算有效紀錄數
        verified_count = 0
        for qid, record in records.items():
            sig = record.get(HMAC_SIGNATURE_FIELD)
            if sig is None:
                continue
            result = self._verify_record_integrity(record, include_content=True)
            if result["integrity_status"] == "VERIFIED":
                verified_count += 1

        # 更新 Checkpoint
        new_last_hash = GENESIS_HASH
        if tail_qids:
            new_last_hash = records.get(tail_qids[0], {}).get("record_hash", GENESIS_HASH)

        self.chain_checkpoint = {
            "last_record_hash": new_last_hash,
            "record_count": verified_count,
            "created_at": self.chain_checkpoint.get("created_at", datetime.now(timezone.utc).isoformat()),
            "checkpoint_status": "VERIFIED",
        }
        self._save_checkpoint()
        self.checkpoint_verified = True

    def _log_delete_audit(self, operator: str, quarantine_id: Optional[str],
                          success: bool, reason: str,
                          content_sha256: str) -> None:
        """寫入單筆刪除的 Audit Log。"""
        if self.audit_logger is None:
            return
        try:
            self.audit_logger.log(
                timestamp=datetime.now(timezone.utc).isoformat(),
                tool_name="quarantine_delete",
                risk_level="INFO" if success else "WARNING",
                disposition="allowed" if success else "denied",
                content_sha256=content_sha256,
                reason=(
                    f"quarantine_id={quarantine_id}, operator={operator}, "
                    f"action=delete_quarantine, reason={reason}"
                ),
            )
        except Exception:
            # Audit Log 寫入失敗不應阻斷刪除流程
            pass

    def clear_all(self) -> int:
        """清除所有檢疫記錄（僅用於測試）。"""
        count = 0
        for f in self.quarantine_dir.iterdir():
            if f.is_file():
                f.unlink()
                count += 1
        return count


class QuarantineAccessControl:
    """檢疫存取控制層。

    包裝 QuarantineManager，提供權杖式存取控制與完整的存取稽核。
    只有擁有有效存取權杖的管理端才能讀取隔離內容。

    安全要求：
    - Agent 不得直接讀取 Quarantine 原始內容
    - Agent 不得透過其他 MCP Server 間接取得隔離內容
    - 只有授權管理端可以取得隔離內容
    - 所有存取嘗試都必須記錄稽核
    """

    def __init__(self, quarantine_manager: QuarantineManager,
                 access_token: Optional[str] = None,
                 audit_logger: Optional[AuditLogger] = None):
        """初始化檢疫存取控制。

        Args:
            quarantine_manager: 底層的 QuarantineManager 實例。
            access_token: 存取權杖，若未提供則產生隨機權杖。
            audit_logger: 稽核記錄器，若未提供則建立新實例。
        """
        self.quarantine_manager = quarantine_manager
        self.access_token = access_token or AuditLogger.sha256(
            f"quarantine:{datetime.now(timezone.utc).isoformat()}"
        )[:32]
        self.audit_logger = audit_logger or AuditLogger()
        self.access_log: list[dict] = []

    def _log_access(self, operator: str, action: str,
                    quarantine_id: Optional[str],
                    success: bool, reason: str) -> None:
        """記錄存取嘗試。"""
        entry = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "operator": operator,
            "action": action,
            "quarantine_id": quarantine_id,
            "success": success,
            "reason": reason,
        }
        self.access_log.append(entry)
        self.audit_logger.log(
            timestamp=entry["timestamp"],
            tool_name="quarantine_access_control",
            risk_level="INFO" if success else "WARNING",
            disposition="allowed" if success else "denied",
            content_sha256="",
            reason=f"{operator}:{action}:{quarantine_id}:{reason}",
        )

    def verify_token(self, token: str) -> bool:
        """驗證存取權杖。"""
        return token == self.access_token

    def get_record(self, quarantine_id: str,
                   operator: str = "unknown",
                   token: Optional[str] = None) -> Optional[dict]:
        """取得檢疫記錄（不含原始內容）。

        需要有效權杖，否則拒絕。
        """
        if not self.verify_token(token or ""):
            self._log_access(operator, "get_record", quarantine_id, False,
                             "無效或缺少存取權杖")
            return None
        record = self.quarantine_manager.get_record(quarantine_id)
        if record is None:
            self._log_access(operator, "get_record", quarantine_id, False,
                             "記錄不存在")
            return None
        self._log_access(operator, "get_record", quarantine_id, True,
                         "記錄讀取成功")
        return record

    def get_content(self, quarantine_id: str,
                    operator: str = "unknown",
                    token: Optional[str] = None) -> Optional[str]:
        """取得隔離的原始內容。

        需要有效權杖，且僅供管理端稽核使用。Agent 不得透過此路徑讀取。
        """
        if not self.verify_token(token or ""):
            self._log_access(operator, "get_content", quarantine_id, False,
                             "無效或缺少存取權杖")
            return None
        # 管理端稽核路徑：已通過權杖驗證，繞過 Agent 閘道但仍驗證內容完整性
        content = self.quarantine_manager.get_content(quarantine_id, bypass_agent_gate=True)
        if content is None:
            self._log_access(operator, "get_content", quarantine_id, False,
                             "內容不存在")
            return None
        self._log_access(operator, "get_content", quarantine_id, True,
                         "原始內容讀取成功（僅限管理端）")
        return content

    def list_quarantined(self, operator: str = "unknown",
                         token: Optional[str] = None) -> list[dict]:
        """列出所有檢疫記錄（不含原始內容）。

        需要有效權杖。
        """
        if not self.verify_token(token or ""):
            self._log_access(operator, "list_quarantined", None, False,
                             "無效或缺少存取權杖")
            return []
        records = self.quarantine_manager.list_quarantined()
        self._log_access(operator, "list_quarantined", None, True,
                         f"列出 {len(records)} 筆記錄")
        return records

    def is_quarantined(self, quarantine_id: str) -> bool:
        """檢查指定的檢疫記錄是否存在（無需權杖，僅回傳布林）。"""
        return self.quarantine_manager.is_quarantined(quarantine_id)

    def get_access_log(self, operator: str = "unknown",
                       token: Optional[str] = None) -> list[dict]:
        """取得所有存取嘗試記錄（僅限管理端）。"""
        if not self.verify_token(token or ""):
            self._log_access(operator, "get_access_log", None, False,
                             "無效或缺少存取權杖")
            return []
        self._log_access(operator, "get_access_log", None, True,
                         "讀取存取日誌")
        return list(self.access_log)

    def get_access_token(self) -> str:
        """取得存取權杖（僅供初始化時使用）。"""
        return self.access_token
