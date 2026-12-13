"""檢疫模組（Quarantine）。

負責隔離經 Semantic Guard 判定為 SUSPICIOUS 或 MALICIOUS 的內容，
確保未經檢查或含有惡意指令的內容不會進入 Hermes Agent。
隔離內容儲存於獨立目錄，不寫入一般 audit.log，且不被 Agent 直接讀取。
"""

from __future__ import annotations

import hashlib
import json
import os
import shutil
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional

from .parser import ParseResult, ParseStatus, ScanStatus
from audit_logger import AuditLogger


class QuarantineManager:
    """檢疫管理器。

    負責將 SUSPICIOUS/MALICIOUS/ERROR 的 ParseResult 隔離到獨立目錄，
    記錄相關中繼資料，並防止內容被 Agent 直接讀取。
    """

    def __init__(self, quarantine_dir: Optional[str] = None) -> None:
        """初始化檢疫管理器。

        Args:
            quarantine_dir: 檢疫資料夾路徑。若未提供，預設為
                            <專案根目錄>/quarantine。
        """
        if quarantine_dir is None:
            self.quarantine_dir = Path(__file__).resolve().parent.parent / "quarantine"
        else:
            self.quarantine_dir = Path(quarantine_dir)
        self.quarantine_dir.mkdir(parents=True, exist_ok=True)

    def _compute_content_hash(self, content: str) -> str:
        """計算內容的 SHA-256 雜湊（不存明文內容）。"""
        return hashlib.sha256(content.encode("utf-8")).hexdigest()

    def quarantine(self, parse_result: ParseResult, risk_level: str, reason: str) -> str:
        """將解析結果隔離。

        Args:
            parse_result: 待隔離的 ParseResult。
            risk_level: 風險等級（"SUSPICIOUS" / "MALICIOUS" / "ERROR"）。
            reason: 阻擋原因。

        Returns:
            str: 檢疫記錄 ID（quarantine_id）。
        """
        quarantine_id = hashlib.sha256(
            f"{parse_result.source_id}:{datetime.now(timezone.utc).isoformat()}".encode("utf-8")
        ).hexdigest()[:16]

        content_hash = self._compute_content_hash(parse_result.content or "")

        record = {
            "quarantine_id": quarantine_id,
            "source_id": parse_result.source_id,
            "file_name": parse_result.file_name,
            "source_type": parse_result.source_type,
            "location": parse_result.location,
            "risk_level": risk_level,
            "reason": reason,
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "content_sha256": content_hash,
            "parse_status": parse_result.parse_status.value,
            "scan_status": parse_result.scan_status.value,
        }

        # 寫入檢疫記錄（JSONL），不包含原始內容明文
        record_path = self.quarantine_dir / f"{quarantine_id}.json"
        with open(record_path, "w", encoding="utf-8") as f:
            json.dump(record, f, ensure_ascii=False, indent=2)

        # 將原始內容寫入隔離檔案（僅供稽核，不供 Agent 讀取）
        content_path = self.quarantine_dir / f"{quarantine_id}.content.txt"
        with open(content_path, "w", encoding="utf-8") as f:
            f.write(parse_result.content or "")

        # 設定嚴格檔案權限：僅擁有者可讀寫
        os.chmod(self.quarantine_dir, 0o700)
        os.chmod(record_path, 0o600)
        os.chmod(content_path, 0o600)

        return quarantine_id

    def is_quarantined(self, quarantine_id: str) -> bool:
        """檢查指定的檢疫記錄是否存在。"""
        return (self.quarantine_dir / f"{quarantine_id}.json").exists()

    def get_record(self, quarantine_id: str) -> Optional[dict[str, Any]]:
        """取得檢疫記錄（不包含原始內容）。"""
        record_path = self.quarantine_dir / f"{quarantine_id}.json"
        if not record_path.exists():
            return None
        with open(record_path, "r", encoding="utf-8") as f:
            return json.load(f)

    def list_quarantined(self) -> list[dict[str, Any]]:
        """列出所有檢疫記錄（不包含原始內容）。"""
        records = []
        for record_file in sorted(self.quarantine_dir.glob("*.json")):
            with open(record_file, "r", encoding="utf-8") as f:
                records.append(json.load(f))
        return records

    def get_content(self, quarantine_id: str) -> Optional[str]:
        """取得隔離的原始內容（僅供稽核，不供 Agent 讀取）。"""
        content_path = self.quarantine_dir / f"{quarantine_id}.content.txt"
        if not content_path.exists():
            return None
        with open(content_path, "r", encoding="utf-8") as f:
            return f.read()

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
        content = self.quarantine_manager.get_content(quarantine_id)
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
