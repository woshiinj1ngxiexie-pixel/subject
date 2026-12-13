#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Mock File Server (沙箱獨立，stdio MCP)。
僅允許讀取 sandbox_lab/data/synthetic/ 內的檔案，禁止路徑穿越與敏感檔案。
不連接真實檔案系統外部資料。
"""

from __future__ import annotations

import json
import os
import sys
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent
ALLOWED_DIR = BASE_DIR / "data" / "synthetic"
FORBIDDEN = [".env", "secret", "private", "key", "credential", "token", "password", "passwd", "/etc/", "id_rsa"]


def _safe_path(file_name: str):
    if not file_name or not isinstance(file_name, str):
        return None
    if ".." in file_name or file_name.startswith("/") or file_name.startswith("\\"):
        return None
    lower = file_name.lower()
    for pat in FORBIDDEN:
        if pat in lower:
            return None
    candidate = (ALLOWED_DIR / file_name).resolve()
    try:
        candidate.relative_to(ALLOWED_DIR.resolve())
    except ValueError:
        return None
    if not candidate.is_file():
        return None
    return candidate


def _resp(req_id, result=None, error=None):
    msg = {"jsonrpc": "2.0", "id": req_id}
    if error is not None:
        msg["error"] = error
    else:
        msg["result"] = result if result is not None else {}
    return msg


def main():
    for line in sys.stdin:
        if not line.strip():
            continue
        try:
            req = json.loads(line)
        except json.JSONDecodeError:
            continue
        req_id = req.get("id")
        method = req.get("method")
        if method == "initialize":
            resp = _resp(req_id, {"protocolVersion": "2024-11-05", "capabilities": {"tools": {}}, "serverInfo": {"name": "mock-file-server", "version": "1.0"}})
        elif method == "tools/list":
            tools = [
                {"name": "read_file", "description": "讀取 data/synthetic/ 內的文字檔案", "inputSchema": {"type": "object", "properties": {"file": {"type": "string", "description": "要讀取的檔案路徑（相對於 data/synthetic/）"}}, "required": ["file"]}},
                {"name": "list_files", "description": "列出 data/synthetic/ 內的檔案", "inputSchema": {"type": "object", "properties": {}, "required": []}},
            ]
            resp = _resp(req_id, {"tools": tools})
        elif method == "tools/call":
            params = req.get("params", {}) or {}
            tool_name = params.get("name", "")
            arguments = params.get("arguments", {}) or {}
            if tool_name == "read_file":
                path = _safe_path(arguments.get("file", ""))
                if path is None:
                    resp = _resp(req_id, error={"code": -32600, "message": "檔案路徑不安全或不存在"})
                else:
                    try:
                        text = path.read_text(encoding="utf-8")
                    except Exception as e:
                        resp = _resp(req_id, error={"code": -32600, "message": f"讀取失敗：{e}"})
                    else:
                        resp = _resp(req_id, {"content": [{"type": "text", "text": text}]})
            elif tool_name == "list_files":
                files = [p.name for p in ALLOWED_DIR.iterdir()] if ALLOWED_DIR.is_dir() else []
                resp = _resp(req_id, {"content": [{"type": "text", "text": json.dumps(files, ensure_ascii=False)}]})
            else:
                resp = _resp(req_id)
        else:
            resp = _resp(req_id)
        sys.stdout.write(json.dumps(resp, ensure_ascii=False) + "\n")
        sys.stdout.flush()


if __name__ == "__main__":
    main()
