"""資料解析器基礎定義。

定義統一的解析結果資料結構與解析狀態列舉，所有格式解析器均繼承此介面。
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Optional


class ParseStatus(Enum):
    """解析狀態列舉。"""

    SUCCESS = "success"          # 解析成功
    EMPTY = "empty"              # 檔案為空
    ERROR = "error"              # 解析錯誤（不得視為 SAFE）
    UNSUPPORTED = "unsupported"  # 不支援的格式
    NOT_FOUND = "not_found"      # 檔案不存在


class ScanStatus(Enum):
    """掃描狀態列舉。"""

    UNSCANNED = "unscanned"      # 尚未經過 Semantic Guard 掃描
    SAFE = "safe"                # 掃描後判定為安全
    SUSPICIOUS = "suspicious"    # 掃描後判定為可疑
    MALICIOUS = "malicious"      # 掃描後判定為惡意
    ERROR = "error"              # 掃描過程發生錯誤


@dataclass
class ParseResult:
    """統一解析結果資料結構。

    Attributes:
        source_id: 唯一來源識別碼（例如檔案路徑的雜湊或相對路徑）。
        source_type: 來源類型（例如 "txt", "csv", "pdf", "docx", "xlsx", "web", "email", "mcp"）。
        file_name: 原始檔案名稱（若無則為空字串）。
        content: 解析後的純文字內容。
        location: 來源位置資訊（TXT 為行號，CSV 為列號及欄位名稱等）。
        parse_status: 解析狀態。
        scan_status: 掃描狀態，預設為 UNSCANNED。只有 Semantic Guard 完成掃描
                      並判定為安全時，才會設為 SAFE。
        metadata: 額外中繼資料（例如編碼、欄位名稱等）。
        error_message: 當 parse_status 為 ERROR 時的錯誤訊息。
    """

    source_id: str
    source_type: str
    file_name: str
    content: str
    location: str
    parse_status: ParseStatus
    scan_status: ScanStatus = field(default=ScanStatus.UNSCANNED)
    metadata: dict[str, Any] = field(default_factory=dict)
    error_message: str = ""

    @property
    def is_safe_to_send(self) -> bool:
        """判斷內容是否可以安全送往下一層（Semantic Guard 或 Agent）。

        僅在 parse_status 為 SUCCESS/EMPTY 且 scan_status 為 SAFE 時回傳 True。
        解析錯誤、未掃描、或掃描為 SUSPICIOUS/MALICIOUS/ERROR 時一律回傳 False。
        """
        return (
            self.parse_status in (ParseStatus.SUCCESS, ParseStatus.EMPTY)
            and self.scan_status == ScanStatus.SAFE
            and self.content is not None
        )


class Parser:
    """資料解析器基礎類別，所有格式解析器應繼承此類別。"""

    def __init__(self, max_file_size_mb: int = 50) -> None:
        """初始化解析器。

        Args:
            max_file_size_mb: 最大允許檔案大小（MB），預設 50 MB。
        """
        self.max_file_size = max_file_size_mb * 1024 * 1024

    def parse(self, file_path: str, source_id: Optional[str] = None) -> ParseResult:
        """解析檔案並回傳統一結果。

        子類別應覆寫此方法。

        Args:
            file_path: 檔案路徑。
            source_id: 可選的來源識別碼，若未提供則使用檔案路徑。

        Returns:
            ParseResult: 統一解析結果。
        """
        raise NotImplementedError("子類別必須實作 parse 方法")

    def _check_file_size(self, file_path: str) -> Optional[str]:
        """檢查檔案大小是否超過限制。

        Returns:
            若超過限制則回傳錯誤訊息，否則回傳 None。
        """
        import os

        try:
            size = os.path.getsize(file_path)
            if size > self.max_file_size:
                return f"檔案大小 {size} bytes 超過限制 {self.max_file_size} bytes"
        except OSError as e:
            return f"無法讀取檔案大小: {e}"
        return None
