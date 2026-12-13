from mcp.server.fastmcp import FastMCP

mcp = FastMCP("My Document Server")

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
    """對文字內容產生 HMAC 簽章。

    若未設定共享金鑰，回傳空 dict（模擬未簽章伺服器，用於測試
    「缺少簽章」的情境）。
    """
    if HMAC_KEY is None:
        return {}
    return generate_signature(text, HMAC_KEY, DEFAULT_KEY_ID)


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
    """讀取文件文字內容。"""
    import os

    folder = os.path.realpath(
        os.path.join(os.path.dirname(__file__), "documents")
    )
    path = os.path.realpath(os.path.join(folder, filename))

    if os.path.commonpath([folder, path]) != folder:
        raise ValueError("Access denied")

    if not os.path.isfile(path):
        raise FileNotFoundError(filename)

    with open(path, "r", encoding="utf-8") as f:
        text = f.read()

    content = text
    integrity = _sign(content)
    result = {"content": text, "_integrity": integrity}
    return json.dumps(result, ensure_ascii=False)


if __name__ == "__main__":
    mcp.run(transport="stdio")
