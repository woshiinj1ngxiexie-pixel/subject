"""純文字檔案（TXT）解析器。

僅讀取文字內容，不執行檔案內的任何指令。
保留行數資訊作為來源位置。
"""

from __future__ import annotations

from pathlib import Path
from typing import Optional

from .parser import Parser, ParseResult, ParseStatus


class TxtParser(Parser):
    """純文字檔案解析器。"""

    def __init__(self, max_file_size_mb: int = 50, encoding: str = "utf-8") -> None:
        """初始化 TXT 解析器。

        Args:
            max_file_size_mb: 最大檔案大小（MB）。
            encoding: 文字編碼，預設 utf-8。
        """
        super().__init__(max_file_size_mb=max_file_size_mb)
        self.encoding = encoding

    def parse(self, file_path: str, source_id: Optional[str] = None) -> ParseResult:
        """解析純文字檔案。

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
                source_type="txt",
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
                source_type="txt",
                file_name=path.name,
                content="",
                location="",
                parse_status=ParseStatus.ERROR,
                error_message=size_error,
            )

        # 讀取內容
        try:
            with open(file_path, "r", encoding=self.encoding, errors="replace") as f:
                lines = f.readlines()
        except Exception as e:
            return ParseResult(
                source_id=source_id or str(file_path),
                source_type="txt",
                file_name=path.name,
                content="",
                location="",
                parse_status=ParseStatus.ERROR,
                error_message=f"讀取失敗: {e}",
            )

        # 檢查空檔案
        if not lines:
            return ParseResult(
                source_id=source_id or str(file_path),
                source_type="txt",
                file_name=path.name,
                content="",
                location="",
                parse_status=ParseStatus.EMPTY,
                error_message="",
            )

        # 建立內容與位置資訊
        content = "".join(lines)
        location = f"行數: {len(lines)}; 編碼: {self.encoding}"

        return ParseResult(
            source_id=source_id or str(file_path),
            source_type="txt",
            file_name=path.name,
            content=content,
            location=location,
            parse_status=ParseStatus.SUCCESS,
            metadata={"encoding": self.encoding, "line_count": len(lines)},
            error_message="",
        )
