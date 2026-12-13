"""MCP Security Gateway - 多格式資料解析模組 (ingestion)

負責讀取並解析各種來源的資料，統一輸出結構化結果供 Semantic Guard 檢測。
第一階段支援 TXT 與 CSV 格式。
"""

from .parser import Parser, ParseResult, ParseStatus, ScanStatus
from .txt_parser import TxtParser
from .csv_parser import CsvParser

__all__ = [
    "Parser",
    "ParseResult",
    "ParseStatus",
    "ScanStatus",
    "TxtParser",
    "CsvParser",
]
