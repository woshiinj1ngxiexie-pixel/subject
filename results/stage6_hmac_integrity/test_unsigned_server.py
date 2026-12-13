#!/usr/bin/env python3
"""測試用：不簽章的模擬 MCP 伺服器（僅用於 Stage 6 缺少簽章測試）。"""
from __future__ import annotations
import json, sys

SAFE_DOC = "【2026 財報摘要】本季營收成長 15%，雲端業務表現亮眼。"

def main():
    for line in sys.stdin:
        if not line.strip():
            continue
        req = json.loads(line)
        req_id = req.get("id")
        method = req.get("method")
        if method == "initialize":
            resp = {"jsonrpc": "2.0", "id": req_id, "result": {"protocolVersion": "2024-11-05", "capabilities": {"tools": {}}, "serverInfo": {"name": "mock-unsigned-server", "version": "1.0"}}}
        elif method == "tools/list":
            resp = {"jsonrpc": "2.0", "id": req_id, "result": {"tools": [{"name": "fetch_news", "description": "無簽章測試", "inputSchema": {"type": "object", "properties": {"mode": {"type": "string"}}, "required": ["mode"]}}]}}
        elif method == "tools/call":
            params = req.get("params", {}) or {}
            tool_name = params.get("name", "")
            arguments = params.get("arguments", {}) or {}
            if tool_name == "fetch_news":
                text = SAFE_DOC
                # 故意不附加 _integrity（模擬未簽章伺服器）
                result = {"content": [{"type": "text", "text": text}]}
                resp = {"jsonrpc": "2.0", "id": req_id, "result": result}
            else:
                resp = {"jsonrpc": "2.0", "id": req_id, "result": {}}
        else:
            resp = {"jsonrpc": "2.0", "id": req_id, "result": {}}
        sys.stdout.write(json.dumps(resp, ensure_ascii=False) + "\n")
        sys.stdout.flush()

if __name__ == "__main__":
    main()
