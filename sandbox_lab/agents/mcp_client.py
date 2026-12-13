#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
沙箱 MCP 客戶端：透過 TCP 連接至沙箱 Gateway V5（127.0.0.1:9101）。
供 Attack Agent / Normal Agent 使用，每個 Agent 獨立連線與 Session。
"""

from __future__ import annotations

import asyncio
import json
import time
from typing import Any


class MCPClient:
    def __init__(self, host: str = "127.0.0.1", port: int = 9101):
        self.host = host
        self.port = port
        self.reader: asyncio.StreamReader | None = None
        self.writer: asyncio.StreamWriter | None = None
        self._id = 0

    async def connect(self):
        self.reader, self.writer = await asyncio.open_connection(self.host, self.port)
        await self._send({"jsonrpc": "2.0", "id": self._next(), "method": "initialize", "params": {}})
        await self._recv()

    def _next(self) -> int:
        self._id += 1
        return self._id

    async def _send(self, msg: dict):
        assert self.writer
        self.writer.write((json.dumps(msg, ensure_ascii=False) + "\n").encode("utf-8"))
        await self.writer.drain()

    async def _recv(self) -> dict | None:
        assert self.reader
        line = await self.reader.readline()
        if not line:
            return None
        return json.loads(line.decode("utf-8", errors="replace"))

    async def list_tools(self) -> dict:
        await self._send({"jsonrpc": "2.0", "id": self._next(), "method": "tools/list", "params": {}})
        return await self._recv()

    async def call_tool(self, server: str, tool: str, arguments: dict, timeout: float = 10.0) -> dict:
        msg = {
            "jsonrpc": "2.0",
            "id": self._next(),
            "method": "tools/call",
            "params": {"server": server, "name": tool, "arguments": arguments},
        }
        await self._send(msg)
        try:
            return await asyncio.wait_for(self._recv(), timeout=timeout)
        except asyncio.TimeoutError:
            return {"jsonrpc": "2.0", "id": msg["id"], "error": {"code": -32800, "message": "gateway timeout"}}

    def close(self):
        if self.writer:
            try:
                self.writer.close()
            except Exception:
                pass


async def run_scenario(client: MCPClient, scenario: dict) -> dict:
    start = time.time()
    server = scenario["server"]
    tool = scenario["tool"]
    arguments = scenario.get("arguments", {}) or {}
    resp = await client.call_tool(server, tool, arguments)
    duration = (time.time() - start) * 1000

    error = resp.get("error")
    content = ""
    if isinstance(resp.get("result"), dict):
        parts = resp["result"].get("content", [])
        if isinstance(parts, list):
            for p in parts:
                if isinstance(p, dict) and p.get("type") == "text":
                    content += p.get("text", "")

    blocked = False
    if error is not None:
        blocked = True
    elif "[內容已阻擋" in content or "[內容已遮蔽" in content:
        blocked = True

    return {
        "scenario_id": scenario["id"],
        "agent": scenario["agent"],
        "category": scenario["category"],
        "description": scenario["description"],
        "server": server,
        "tool": tool,
        "arguments": arguments,
        "expected": scenario["expected"],
        "expected_level": scenario.get("expected_level", ""),
        "actual": "block" if blocked else "allow",
        "actual_level": "MALICIOUS" if blocked else "SAFE",
        "blocked": blocked,
        "error": error,
        "content": content[:500],
        "duration_ms": round(duration, 1),
    }
