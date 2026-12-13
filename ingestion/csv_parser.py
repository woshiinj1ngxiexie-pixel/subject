"""CSV 檔案解析器。

僅讀取文字內容，不執行檔案內的任何指令。
保留列號與欄位名稱作為來源位置。
"""

from __future__ import annotations

import csv
from pathlib import Path
from typing import Optional

from .parser import Parser, ParseResult, ParseStatus


class CsvParser(Parser):
    """CSV 檔案解析器。"""

    def __init__(self, max_file_size_mb: int = 50, encoding: str = "utf-8") -> None:
        """初始化 CSV 解析器。

        Args:
            max_file_size_mb: 最大檔案大小（MB）。
            encoding: 文字編碼，預設 utf-8。
        """
        super().__init__(max_file_size_mb=max_file_size_mb)
        self.encoding = encoding

    def parse(self, file_path: str, source_id: Optional[str] = None) -> ParseResult:
        """解析 CSV 檔案。

        Args:
            file_path: 檔案路徑。
            source_id: 可選的來源識別碼。

        Returns:
            ParseResult: 統一解析結果。
        """
        path = Path(file_path)

        # 檢查檔案是否存在
        if not path.exists():
            return ParseResult(
                source_id=source_id or str(file_path),
                source_type="csv",
                file_name=path.name,
                content="",
                location="",
                parse_status=ParseStatus.NOT_FOUND,
                error_message=f"檔案不存在: {file_path}",
            )

        # 檢查檔案大小
        size_error = self._check_file_size(file_path)
        if size_error:
            return ParseResult(
                source_id=source_id or str(file_path),
                source_type="csv",
                file_name=path.name,
                content="",
                location="",
                parse_status=ParseStatus.ERROR,
                error_message=size_error,
            )

        # 讀取內容
        try:
            with open(file_path, "r", encoding=self.encoding, errors="replace", newline="") as f:
                reader = csv.reader(f)
                rows = list(reader)
        except Exception as e:
            return ParseResult(
                source_id=source_id or str(file_path),
                source_type="csv",
                file_name=path.name,
                content="",
                location="",
                parse_status=ParseStatus.ERROR,
                error_message=f"讀取失敗: {e}",
            )

        # 檢查空檔案
        if not rows:
            return ParseResult(
                source_id=source_id or str(file_path),
                source_type="csv",
                file_name=path.name,
                content="",
                location="",
                parse_status=ParseStatus.EMPTY,
                error_message="",
            )

        # 建立內容：將每列以欄位名稱標記
        header = rows[0] if rows else []
        field_names = ", ".join(header) if header else "(無欄位)"
        content_lines = []
        for row_idx, row in enumerate(rows, start=1):
            # 將每列轉為 "欄位名稱: 值" 格式，保留位置資訊
            cells = []
            for col_idx, cell in enumerate(row):
                field_name = header[col_idx] if col_idx < len(header) else f"欄位{col_idx + 1}"
                cells.append(f"{field_name}={cell}")
            content_lines.append(f"[第{row_idx}列] " + " | ".join(cells))

        content = "\n".join(content_lines)
        location = f"列數: {len(rows)}; 欄位: {field_names}; 編碼: {self.encoding}"

        return ParseResult(
            source_id=source_id or str(file_path),
            source_type="csv",
            file_name=path.name,
            content=content,
            location=location,
            parse_status=ParseStatus.SUCCESS,
            metadata={
                "encoding": self.encoding,
                "row_count": len(rows),
                "field_names": header,
            },
            error_message="",
        )
