from mcp.server.fastmcp import FastMCP

mcp = FastMCP("My Document Server")

import csv
import json
import os
import sys
from pathlib import Path

# 將專案根目錄加入路徑，以便 import hmac_integrity
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from hmac_integrity import generate_signature, load_hmac_key

# 從環境變數讀取共享金鑰（不寫死在程式碼中）
DEFAULT_KEY_ID = os.environ.get("MCP_HMAC_KEY_ID", "default")
HMAC_KEY = load_hmac_key(DEFAULT_KEY_ID)


def _sign(text: str) -> dict:
    """對文字內容產生 HMAC 簽章。"""
    if HMAC_KEY is None:
        return {}
    return generate_signature(text, HMAC_KEY, DEFAULT_KEY_ID)


def _has_symlink_component(path: Path) -> bool:
    """檢查路徑中是否有任何元件為符號連結。"""
    check_path = path
    while check_path != check_path.parent:
        if check_path.is_symlink():
            return True
        check_path = check_path.parent
    return False


def _resolve_document_path(filename: str) -> Path:
    """解析並驗證文件路徑，採用與 Gateway 端相同的權限檢查。"""
    folder = os.path.realpath(
        os.path.join(os.path.dirname(__file__), "documents")
    )
    path = os.path.realpath(os.path.join(folder, filename))

    if os.path.commonpath([folder, path]) != folder:
        raise ValueError("Access denied")

    path_obj = Path(path)
    if _has_symlink_component(path_obj):
        raise ValueError("Access denied: symbolic link component detected")

    if not os.path.isfile(path):
        raise FileNotFoundError(filename)

    return Path(path)


def _parse_txt(path: Path) -> str:
    return path.read_text(encoding="utf-8")


def _parse_csv(path: Path) -> str:
    parts = []
    with open(path, newline="", encoding="utf-8") as f:
        reader = csv.reader(f)
        for row in reader:
            parts.append(" | ".join(row))
    return "\n".join(parts)


def _parse_pdf(path: Path) -> str:
    from pypdf import PdfReader
    reader = PdfReader(str(path))
    parts = []
    for i, page in enumerate(reader.pages):
        text = page.extract_text() or ""
        parts.append(f"=== 第 {i+1} 頁 ===\n{text}")
    return "\n".join(parts)


def _parse_docx(path: Path) -> str:
    from docx import Document
    doc = Document(str(path))
    parts = []
    for para in doc.paragraphs:
        if para.text:
            parts.append(para.text)
    for table in doc.tables:
        for row in table.rows:
            cells = [cell.text for cell in row.cells]
            parts.append(" | ".join(cells))
    return "\n".join(parts)


def _parse_pptx(path: Path) -> str:
    from pptx import Presentation
    prs = Presentation(str(path))
    parts = []
    for i, slide in enumerate(prs.slides):
        parts.append(f"=== 投影片 {i+1} ===")
        for shape in slide.shapes:
            if shape.has_text_frame:
                for para in shape.text_frame.paragraphs:
                    text = "".join(run.text for run in para.runs)
                    if text:
                        parts.append(text)
            if shape.has_table:
                table = shape.table
                for row in table.rows:
                    cells = [cell.text for cell in row.cells]
                    parts.append(" | ".join(cells))
    return "\n".join(parts)


def _parse_xlsx(path: Path) -> str:
    from openpyxl import load_workbook
    wb = load_workbook(str(path), data_only=True)
    parts = []
    for sheet_name in wb.sheetnames:
        ws = wb[sheet_name]
        parts.append(f"=== 工作表：{sheet_name} ===")
        for row in ws.iter_rows(values_only=True):
            cells = [str(c) if c is not None else "" for c in row]
            if any(cells):
                parts.append(" | ".join(cells))
    return "\n".join(parts)


_PARSERS = {
    ".txt": _parse_txt,
    ".csv": _parse_csv,
    ".pdf": _parse_pdf,
    ".docx": _parse_docx,
    ".pptx": _parse_pptx,
    ".xlsx": _parse_xlsx,
}


def _parse_document(path: Path) -> str:
    ext = path.suffix.lower()
    parser = _PARSERS.get(ext)
    if parser is None:
        raise ValueError(f"不支援的檔案格式：{ext}")
    return parser(path)


@mcp.tool()
def list_documents() -> str:
    """列出文件資料夾中的檔案。"""
    import os

    folder = os.path.join(os.path.dirname(__file__), "documents")
    files = sorted(
        name for name in os.listdir(folder)
        if os.path.isfile(os.path.join(folder, name))
    )
    content = json.dumps(files, ensure_ascii=False)
    integrity = _sign(content)
    result = {"content": files, "_integrity": integrity}
    return json.dumps(result, ensure_ascii=False)


@mcp.tool()
def get_document_info(filename: str) -> str:
    """取得文件大小與檔案資訊。"""
    import os

    folder = os.path.realpath(
        os.path.join(os.path.dirname(__file__), "documents")
    )
    path = os.path.realpath(os.path.join(folder, filename))

    if os.path.commonpath([folder, path]) != folder:
        raise ValueError("Access denied")

    path_obj = Path(path)
    if _has_symlink_component(path_obj):
        raise ValueError("Access denied: symbolic link component detected")

    if not os.path.isfile(path):
        raise FileNotFoundError(filename)

    info = {
        "filename": filename,
        "size_bytes": os.path.getsize(path),
    }
    content = json.dumps(info, ensure_ascii=False)
    integrity = _sign(content)
    result = {"content": info, "_integrity": integrity}
    return json.dumps(result, ensure_ascii=False)


@mcp.tool()
def read_document(filename: str) -> str:
    """讀取文件文字內容。支援 TXT、CSV、PDF、DOCX、PPTX、XLSX。

    所有格式在解析前皆經過相同的路徑權限檢查（realpath/commonpath、
    符號連結防護），解析後的文字內容由 Gateway 端的 Semantic Guard
    與 HMAC 驗證統一處理。
    """
    import os

    path = _resolve_document_path(filename)

    text = _parse_document(path)

    content = text
    integrity = _sign(content)
    result = {"content": text, "_integrity": integrity}
    return json.dumps(result, ensure_ascii=False)


if __name__ == "__main__":
    mcp.run(transport="stdio")
