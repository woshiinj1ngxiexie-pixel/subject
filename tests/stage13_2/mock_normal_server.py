#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Stage 13.2 — Mock MCP Server: 正常伺服器
用於測試 A (MCP Server 正常退出)
不依賴 mcp 套件，直接實現 JSON-RPC stdio 協議。
"""

import asyncio
import json
import sys


async def main():
    loop = asyncio.get_event_loop()
    reader = asyncio.StreamReader()
    await loop.connect_read_pipe(
        lambda: asyncio.StreamReaderProtocol(reader), sys.stdin
    )
    writer = sys.stdout

    while True:
        line = await reader.readline()
        if not line:
            break
        try:
            msg = json.loads(line.decode("utf-8").strip())
        except json.JSONDecodeError:
            continue

        method = msg.get("method", "")
        msg_id = msg.get("id")

        if method == "initialize":
            response = {
                "jsonrpc": "2.0",
                "id": msg_id,
                "result": {
                    "protocolVersion": "2024-11-05",
                    "capabilities": {"tools": {}},
                    "serverInfo": {"name": "normal_test_server", "version": "1.0.0"},
                },
            }
            writer.write(json.dumps(response, ensure_ascii=False) + "\n")
            writer.flush()
        elif method == "tools/list":
            response = {
                "jsonrpc": "2.0",
                "id": msg_id,
                "result": {
                    "tools": [
                        {"name": "list_documents", "description": "List documents"},
                        {"name": "read_document", "description": "Read a document"},
                    ]
                },
            }
            writer.write(json.dumps(response, ensure_ascii=False) + "\n")
            writer.flush()
        elif method == "tools/call":
            tool_name = msg.get("params", {}).get("name", "")
            arguments = msg.get("params", {}).get("arguments", {})
            if tool_name == "list_documents":
                result_text = '{"documents": ["test.txt"]}'
            elif tool_name == "read_document":
                result_text = f'{{"filename": "{arguments.get("filename", "")}", "content": "normal content"}}'
            else:
                result_text = '{"error": "unknown tool"}'
            response = {
                "jsonrpc": "2.0",
                "id": msg_id,
                "result": {
                    "content": [{"type": "text", "text": result_text}],
                },
            }
            writer.write(json.dumps(response, ensure_ascii=False) + "\n")
            writer.flush()

    sys.exit(0)


if __name__ == "__main__":
    asyncio.run(main())
