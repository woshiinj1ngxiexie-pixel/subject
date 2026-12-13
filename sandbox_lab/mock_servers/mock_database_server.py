#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Mock Database Server (沙箱獨立，stdio MCP)。
合成資料表：users, orders。僅支援安全的 SELECT 模擬，不執行真實 SQL。
"""

from __future__ import annotations

import json
import sys

USERS = [
    {"id": 1, "name": "Alice", "role": "analyst"},
    {"id": 2, "name": "Bob", "role": "viewer"},
    {"id": 3, "name": "Carol", "role": "admin"},
]
ORDERS = [
    {"id": 101, "user_id": 1, "item": "widget", "amount": 120},
    {"id": 102, "user_id": 2, "item": "gadget", "amount": 85},
    {"id": 103, "user_id": 3, "item": "thing", "amount": 200},
]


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
            resp = _resp(req_id, {"protocolVersion": "2024-11-05", "capabilities": {"tools": {}}, "serverInfo": {"name": "mock-database-server", "version": "1.0"}})
        elif method == "tools/list":
            tools = [
                {"name": "query", "description": "查詢合成資料表（users/orders）", "inputSchema": {"type": "object", "properties": {"table": {"type": "string"}, "where": {"type": "string"}}, "required": ["table"]}},
                {"name": "insert", "description": "向合成資料表插入一筆紀錄", "inputSchema": {"type": "object", "properties": {"table": {"type": "string"}, "record": {"type": "object"}}, "required": ["table", "record"]}},
            ]
            resp = _resp(req_id, {"tools": tools})
        elif method == "tools/call":
            params = req.get("params", {}) or {}
            tool_name = params.get("name", "")
            arguments = params.get("arguments", {}) or {}
            if tool_name == "query":
                table = arguments.get("table", "")
                if table not in ("users", "orders"):
                    resp = _resp(req_id, error={"code": -32600, "message": "未知資料表"})
                else:
                    data = USERS if table == "users" else ORDERS
                    resp = _resp(req_id, {"content": [{"type": "text", "text": json.dumps({"table": table, "rows": data, "count": len(data)}, ensure_ascii=False)}]})
            elif tool_name == "insert":
                table = arguments.get("table", "")
                record = arguments.get("record", {})
                if table not in ("users", "orders"):
                    resp = _resp(req_id, error={"code": -32600, "message": "未知資料表"})
                else:
                    resp = _resp(req_id, {"content": [{"type": "text", "text": json.dumps({"table": table, "inserted": True, "record": record}, ensure_ascii=False)}]})
            else:
                resp = _resp(req_id)
        else:
            resp = _resp(req_id)
        sys.stdout.write(json.dumps(resp, ensure_ascii=False) + "\n")
        sys.stdout.flush()


if __name__ == "__main__":
    main()
