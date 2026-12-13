#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Stage 13.2 — Mock MCP Server: 收到請求後不回應 (模擬無回應/掛起)
用於測試 G (MCP Server 無回應)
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
                    "serverInfo": {"name": "hang_test_server", "version": "1.0.0"},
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
                        {"name": "read_document", "description": "Read a document"},
                    ]
                },
            }
            writer.write(json.dumps(response, ensure_ascii=False) + "\n")
            writer.flush()
        elif method == "tools/call":
            await asyncio.Event().wait()


if __name__ == "__main__":
    asyncio.run(main())
