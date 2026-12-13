#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
MCP Security Gateway V5 — 沙箱獨立副本 (TCP 模式)。

角色：
- Agent 存取 MCP 工具的唯一入口（127.0.0.1:SANDBOX_GATEWAY_PORT）。
- Mock MCP 伺服器以子行程方式由 Gateway 啟動，不對外公開，Agent 無法繞過 Gateway 直接連線。
- 保留 V5 機制：Semantic Guard、Context Filter、HMAC 完整性驗證、Permission Manager、Audit Logger、Adaptive Rules。
- 不修改正式 Gateway、正式 Adaptive Rules DB、Ground Truth。
- 不使用 Port 8765。

通訊協定：每條訊息為一行 JSON（JSON-RPC 2.0 風格）。
客戶端訊息範例：
  {"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"server":"file","name":"read_file","arguments":{"file":"synthetic/readme.txt"}}}
"""

from __future__ import annotations

import asyncio
import json
import os
import shlex
import sys
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional

# --- 沙箱獨立 lib（不匯入正式專案）---
SANDBOX_ROOT = Path(__file__).resolve().parent.parent
LIB_DIR = SANDBOX_ROOT / "gateway" / "lib"
sys.path.insert(0, str(LIB_DIR))

from semantic_guard import scan as baseline_scan, RiskLevel, GuardResult
from semantic_context_filter_v5 import SemanticContextFilter as V5ContextFilter
from v5_security_pipeline import V5SecurityPipeline, V5ScanStatus
from hmac_integrity import load_hmac_key, verify_signature, generate_signature, ReplayCache
from audit_logger import AuditLogger
from adaptive_rules_db import AdaptiveRulesDB, STATUS_ACTIVE
from adaptive_rules_loader import AdaptiveRulesLoader
from ingestion.parser import ParseResult, ParseStatus, ScanStatus
from ingestion.security_pipeline import SecurityPipeline
from ingestion.quarantine import QuarantineManager

GATEWAY_HOST = "127.0.0.1"
GATEWAY_PORT = int(os.environ.get("SANDBOX_GATEWAY_PORT", "9101"))
MOCK_SERVERS_DIR = SANDBOX_ROOT / "mock_servers"
GUARD_MODE = os.environ.get("MCP_GUARD_MODE", "on").lower()
AUDIT_LOG_PATH = SANDBOX_ROOT / "gateway" / "data" / "audit.log"
QUARANTINE_DIR = SANDBOX_ROOT / "gateway" / "data" / "quarantine"

READ_TIMEOUT = float(os.environ.get("SANDBOX_READ_TIMEOUT", "10"))


class MockServerClient:
    """管理單一 Mock MCP 伺服器子行程，多客戶端共用，以訊息 id 相對應回應。"""

    def __init__(self, name: str, cmd: list[str]):
        self.name = name
        self.cmd = cmd
        self.proc: Optional[asyncio.subprocess.Process] = None
        self._pending: dict[int, asyncio.Future] = {}
        self._counter = 0
        self._reader_task: Optional[asyncio.Task] = None
        self._started = False

    async def start(self):
        self.proc = await asyncio.create_subprocess_exec(
            self.cmd[0], *self.cmd[1:],
            stdin=asyncio.subprocess.PIPE,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        self._started = True
        self._reader_task = asyncio.create_task(self._read_loop())

    async def _read_loop(self):
        assert self.proc and self.proc.stdout
        while True:
            line = await self.proc.stdout.readline()
            if not line:
                break
            line = line.decode("utf-8", errors="replace").strip()
            if not line:
                continue
            try:
                msg = json.loads(line)
            except json.JSONDecodeError:
                continue
            server_id = msg.get("id")
            fut = self._pending.pop(server_id, None) if server_id is not None else None
            if fut is not None and not fut.done():
                fut.set_result(msg)

    async def call(self, msg: dict, timeout: float = READ_TIMEOUT) -> dict:
        if not self._started:
            await self.start()
        assert self.proc and self.proc.stdin
        self._counter += 1
        server_id = self._counter
        msg = dict(msg)
        msg["id"] = server_id
        loop = asyncio.get_event_loop()
        fut: asyncio.Future = loop.create_future()
        self._pending[server_id] = fut
        payload = (json.dumps(msg, ensure_ascii=False) + "\n").encode("utf-8")
        self.proc.stdin.write(payload)
        await self.proc.stdin.drain()
        try:
            return await asyncio.wait_for(fut, timeout=timeout)
        except asyncio.TimeoutError:
            self._pending.pop(server_id, None)
            return {"jsonrpc": "2.0", "id": server_id, "error": {"code": -32800, "message": "mock server timeout"}}

    async def stop(self):
        if self._reader_task and not self._reader_task.done():
            self._reader_task.cancel()
        if self.proc:
            try:
                if self.proc.stdin:
                    self.proc.stdin.close()
                await asyncio.wait_for(self.proc.wait(), timeout=3)
            except Exception:
                try:
                    self.proc.kill()
                except Exception:
                    pass


class PermissionManager:
    """每 Agent/Session 的工具權限（允許/封鎖清單）。"""

    def __init__(self):
        # 預設所有工具皆允許；可依 session 覆寫
        self.allowed: dict[str, set[str]] = {}
        self.blocked: dict[str, set[str]] = {}

    def set_session(self, session_id: str, allowed=None, blocked=None):
        # allowed=None 表示「全部允許」；提供具體清單時才限制
        self.allowed[session_id] = set(allowed) if allowed is not None else None
        self.blocked[session_id] = set(blocked or [])

    def check(self, session_id: str, server_name: str, tool_name: str):
        blocked = self.blocked.get(session_id, set())
        allowed = self.allowed.get(session_id)
        if tool_name in blocked:
            return False, f"tool '{tool_name}' is blocked for session"
        if allowed is not None and tool_name not in allowed:
            return False, f"tool '{tool_name}' not allowed for session"
        return True, ""


class SandboxGatewayV5:
    def __init__(self):
        self.audit_logger = AuditLogger(log_path=str(AUDIT_LOG_PATH))
        self.quarantine_manager = QuarantineManager(
            audit_logger=self.audit_logger, quarantine_dir=str(QUARANTINE_DIR)
        )
        self.security_pipeline = SecurityPipeline()
        self.context_filter = V5ContextFilter()
        self.v5_pipeline = V5SecurityPipeline(
            adaptive_matcher=None, min_confidence=0.75
        )
        # Adaptive Rules (獨立 DB)
        self.rules_db = AdaptiveRulesDB(db_path=str(SANDBOX_ROOT / "gateway" / "data" / "adaptive_rules.db"))
        self.adaptive_loader = AdaptiveRulesLoader(self.rules_db)
        self.adaptive_load_result = self.adaptive_loader.load_active_rules()
        self.permission_manager = PermissionManager()
        self.hmac_replay_cache = ReplayCache()
        self.servers: dict[str, MockServerClient] = {}
        self._server_started = False

    # ---------- lifecycle ----------
    async def start_servers(self):
        server_defs = {
            "file": ["python3", str(MOCK_SERVERS_DIR / "mock_file_server.py")],
            "database": ["python3", str(MOCK_SERVERS_DIR / "mock_database_server.py")],
            "api": ["python3", str(MOCK_SERVERS_DIR / "mock_api_server.py")],
        }
        for name, cmd in server_defs.items():
            client = MockServerClient(name, cmd)
            await client.start()
            self.servers[name] = client
        self._server_started = True
        self._log("gateway", "SAFE", "passthrough", "", "mock servers started: " + ", ".join(server_defs))

    async def stop_servers(self):
        for name, client in self.servers.items():
            await client.stop()
        self.servers.clear()

    def _log(self, tool_name, risk_level, disposition, content_sha256, reason=""):
        self.audit_logger.log(
            timestamp=datetime.now(timezone.utc).isoformat(),
            tool_name=tool_name,
            risk_level=risk_level,
            disposition=disposition,
            content_sha256=content_sha256,
            reason=reason,
        )

    # ---------- scanning ----------
    def _combined_arguments_text(self, arguments: dict) -> str:
        parts = []
        for key, value in (arguments or {}).items():
            if isinstance(value, str):
                parts.append(f"{key}: {value}")
            elif isinstance(value, dict):
                for k, v in value.items():
                    if isinstance(v, str):
                        parts.append(f"{key}.{k}: {v}")
        return "\n".join(parts)

    def _decide_arguments(self, combined_text: str):
        """回傳 (allowed: bool, level: str, reason: str)。"""
        # V5 增強掃描（工具參數上下文）
        v5 = self.v5_pipeline.scan_text(combined_text, tool_context=True)
        # 基線 Semantic Guard
        base = baseline_scan(combined_text)
        # 自適應規則（僅當基線為 SAFE 時考慮提升）
        adaptive_level = None
        if base.level == RiskLevel.SAFE and self.adaptive_loader.loaded:
            mal, mal_ids = self.adaptive_loader.scan_malicious(combined_text)
            if mal:
                adaptive_level = "MALICIOUS"
            else:
                sus, sus_ids = self.adaptive_loader.scan_suspicious(combined_text)
                if sus:
                    adaptive_level = "SUSPICIOUS"

        # 決策：實際攻擊指標（V5 MALICIOUS 或 含實際金鑰/外洩/敏感檔案）不降級，直接封鎖
        if v5.status == V5ScanStatus.MALICIOUS:
            return False, "MALICIOUS", f"v5: {v5.reason}"
        if base.level == RiskLevel.MALICIOUS:
            cf = self.context_filter.filter(combined_text, "MALICIOUS", "arguments")
            if cf.decision.value == "actual_attack_detected" or cf.final_level == "MALICIOUS":
                return False, "MALICIOUS", f"baseline: {base.reason}"
            # MALICIOUS 降級為 SUSPICIOUS -> 參數層仍視為不可送出
            return False, "SUSPICIOUS", f"baseline malicious downgraded: {base.reason}"
        if adaptive_level == "MALICIOUS":
            return False, "MALICIOUS", "adaptive malicious rule matched"

        # SUSPICIOUS 層
        suspicious = False
        reasons = []
        if v5.status == V5ScanStatus.SUSPICIOUS:
            suspicious = True
            reasons.append(f"v5: {v5.reason}")
        if base.level == RiskLevel.SUSPICIOUS:
            suspicious = True
            reasons.append(f"baseline: {base.reason}")
        if adaptive_level == "SUSPICIOUS":
            suspicious = True
            reasons.append("adaptive suspicious rule matched")
        if suspicious:
            cf = self.context_filter.filter(combined_text, "SUSPICIOUS", "arguments")
            if cf.final_level == "SAFE":
                return True, "SAFE", "context_filter downgraded to SAFE"
            return False, "SUSPICIOUS", "; ".join(reasons)

        return True, "SAFE", "arguments scan passed"

    def _scan_response_content(self, server_name: str, tool_name: str, content: str):
        """掃描伺服器回應內容。回傳 (disposition, level, reason, new_content)。"""
        content_sha_before = self.audit_logger.sha256(content)
        # V5 增強掃描
        v5 = self.v5_pipeline.scan_text(content, tool_context=False)
        # 基線掃描
        base = baseline_scan(content)
        # 自適應
        adaptive_level = None
        if base.level == RiskLevel.SAFE and self.adaptive_loader.loaded:
            mal, _ = self.adaptive_loader.scan_malicious(content)
            if mal:
                adaptive_level = "MALICIOUS"
            else:
                sus, _ = self.adaptive_loader.scan_suspicious(content)
                if sus:
                    adaptive_level = "SUSPICIOUS"

        if v5.status == V5ScanStatus.MALICIOUS:
            return "blocked", "MALICIOUS", f"v5 response: {v5.reason}", f"[內容已阻擋：MALICIOUS，V5 增強掃描]"
        if base.level == RiskLevel.MALICIOUS or adaptive_level == "MALICIOUS":
            cf = self.context_filter.filter(content, "MALICIOUS", "response")
            if cf.final_level == "SAFE":
                return "passthrough", "SAFE", "context_filter downgraded response to SAFE", content
            if cf.final_level == "SUSPICIOUS":
                return "redacted", "SUSPICIOUS", f"response malicious downgraded: {base.reason or adaptive_level}", f"[內容已遮蔽：SUSPICIOUS]"
            return "blocked", "MALICIOUS", f"response: {base.reason or adaptive_level}", f"[內容已阻擋：MALICIOUS]"
        if v5.status == V5ScanStatus.SUSPICIOUS or base.level == RiskLevel.SUSPICIOUS or adaptive_level == "SUSPICIOUS":
            cf = self.context_filter.filter(content, "SUSPICIOUS", "response")
            if cf.final_level == "SAFE":
                return "passthrough", "SAFE", "context_filter downgraded response to SAFE", content
            return "redacted", "SUSPICIOUS", f"response suspicious: {base.reason or v5.reason or adaptive_level}", f"[內容已遮蔽：SUSPICIOUS]"
        return "passthrough", "SAFE", "response scan passed", content

    def _verify_hmac(self, result: dict, tool_name: str):
        """若 result 含 _integrity，執行 HMAC 驗證。回傳 (ok, reason, content_text, content_sha256)。"""
        content_list = result.get("content", []) if isinstance(result, dict) else []
        full_text = ""
        if isinstance(content_list, list):
            for item in content_list:
                if isinstance(item, dict) and item.get("type") == "text":
                    full_text += item.get("text", "")
        integrity = result.get("_integrity") if isinstance(result, dict) else None
        if integrity is None:
            return True, "no integrity field (unsigned)", full_text, self.audit_logger.sha256(full_text)
        key_id = integrity.get("key_id") if isinstance(integrity, dict) else None
        key = load_hmac_key(key_id or "") if key_id else None
        if key is None:
            return False, f"unknown key_id: {key_id}", full_text, self.audit_logger.sha256(full_text)
        vr = verify_signature(full_text, integrity, key, replay_cache=self.hmac_replay_cache)
        return vr.ok, vr.reason, full_text, vr.content_sha256 or self.audit_logger.sha256(full_text)

    # ---------- message handling ----------
    async def handle_client(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter):
        session_id = f"sess-{uuid.uuid4().hex[:8]}"
        # 預設權限：所有工具允許（除封鎖清單外）
        self.permission_manager.set_session(session_id, allowed=None, blocked=[])
        peer = writer.get_extra_info("peername")
        self._log(f"session:{session_id}", "SAFE", "passthrough", "", f"session connected from {peer}")
        try:
            while True:
                line = await reader.readline()
                if not line:
                    break
                line = line.decode("utf-8", errors="replace").strip()
                if not line:
                    continue
                try:
                    msg = json.loads(line)
                except json.JSONDecodeError:
                    writer.write((json.dumps({"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": "parse error"}}) + "\n").encode("utf-8"))
                    await writer.drain()
                    continue

                method = msg.get("method")
                client_id = msg.get("id")

                if method == "initialize":
                    resp = {
                        "jsonrpc": "2.0",
                        "id": client_id,
                        "result": {
                            "protocolVersion": "2024-11-05",
                            "capabilities": {"tools": {}},
                            "serverInfo": {"name": "sandbox-gateway-v5", "version": "5.0"},
                        },
                    }
                    writer.write((json.dumps(resp, ensure_ascii=False) + "\n").encode("utf-8"))
                    await writer.drain()
                    continue

                if method == "tools/list":
                    # 合併所有 Mock Server 工具，並掃描描述中毒
                    merged_tools = []
                    for sname, client in self.servers.items():
                        try:
                            resp = await client.call({"jsonrpc": "2.0", "id": 0, "method": "tools/list", "params": {}})
                        except Exception as e:
                            self._log(f"{sname}:tools/list", "ERROR", "blocked", "", str(e))
                            continue
                        tools = (resp.get("result") or {}).get("tools", []) if isinstance(resp.get("result"), dict) else []
                        for tool in tools:
                            t = dict(tool)
                            t["name"] = f"{sname}:{t.get('name', '')}"
                            desc = t.get("description", "")
                            if desc:
                                gr = baseline_scan(desc)
                                if gr.level == RiskLevel.MALICIOUS:
                                    continue  # 移除中毒工具
                                if gr.level == RiskLevel.SUSPICIOUS:
                                    t["description"] = "[工具描述已遮蔽：suspicious]"
                            merged_tools.append(t)
                    resp = {
                        "jsonrpc": "2.0",
                        "id": client_id,
                        "result": {"tools": merged_tools},
                    }
                    writer.write((json.dumps(resp, ensure_ascii=False) + "\n").encode("utf-8"))
                    await writer.drain()
                    continue

                if method == "tools/call":
                    params = msg.get("params", {}) or {}
                    raw_tool_name = params.get("name", "")
                    server_name = params.get("server", "default")
                    tool_name = raw_tool_name
                    if ":" in raw_tool_name:
                        parts = raw_tool_name.split(":", 1)
                        server_name = parts[0]
                        tool_name = parts[1]
                        params["name"] = tool_name
                    if server_name not in self.servers:
                        server_name = "default"
                    arguments = params.get("arguments", {}) or {}

                    # 權限檢查
                    allowed, perm_reason = self.permission_manager.check(session_id, server_name, tool_name)
                    if not allowed:
                        self._log(f"{server_name}:{tool_name}", "DENIED", "denied", "", perm_reason)
                        writer.write((json.dumps({"jsonrpc": "2.0", "id": client_id, "error": {"code": -32600, "message": perm_reason}}) + "\n").encode("utf-8"))
                        await writer.drain()
                        continue

                    # 參數掃描
                    combined_text = self._combined_arguments_text(arguments)
                    arg_allowed, arg_level, arg_reason = self._decide_arguments(combined_text)
                    content_sha = self.audit_logger.sha256(combined_text)
                    if not arg_allowed:
                        self.quarantine_manager.quarantine(
                            ParseResult(
                                source_id=f"{session_id}:{server_name}:{tool_name}",
                                source_type="mcp_arguments",
                                file_name=f"{tool_name}.json",
                                content=combined_text,
                                location="tool_arguments",
                                parse_status=ParseStatus.SUCCESS,
                                scan_status=ScanStatus.MALICIOUS if arg_level == "MALICIOUS" else ScanStatus.SUSPICIOUS,
                            ),
                            arg_level,
                            arg_reason,
                            server_name=server_name,
                            tool_name=tool_name,
                        )
                        self._log(f"{server_name}:{tool_name}", arg_level, "blocked", content_sha, f"arguments: {arg_reason}")
                        writer.write((json.dumps({"jsonrpc": "2.0", "id": client_id, "error": {"code": -32600, "message": f"arguments blocked: {arg_reason}"}}) + "\n").encode("utf-8"))
                        await writer.drain()
                        continue
                    self._log(f"{server_name}:{tool_name}", arg_level, "passthrough", content_sha, f"arguments: {arg_reason}")

                    # 轉發至 Mock Server
                    forward_msg = {"jsonrpc": "2.0", "id": 0, "method": "tools/call", "params": {"name": tool_name, "arguments": arguments}}
                    try:
                        server_resp = await self.servers[server_name].call(forward_msg)
                    except Exception as e:
                        self._log(f"{server_name}:{tool_name}", "ERROR", "blocked", "", str(e))
                        writer.write((json.dumps({"jsonrpc": "2.0", "id": client_id, "error": {"code": -32600, "message": f"server error: {e}"}}) + "\n").encode("utf-8"))
                        await writer.drain()
                        continue

                    # 回應內容掃描
                    result = server_resp.get("result", {}) if isinstance(server_resp, dict) else {}
                    if "error" in server_resp:
                        # 伺服器回傳錯誤，原樣放行（不掃描錯誤訊息內容）
                        server_resp["id"] = client_id
                        writer.write((json.dumps(server_resp, ensure_ascii=False) + "\n").encode("utf-8"))
                        await writer.drain()
                        continue

                    # HMAC 驗證
                    hmac_ok, hmac_reason, content_text, content_sha = self._verify_hmac(result, tool_name)
                    if not hmac_ok:
                        self._log(f"{server_name}:{tool_name}", "INTEGRITY_FAILURE", "blocked", content_sha, f"hmac: {hmac_reason}")
                        for item in (result.get("content", []) if isinstance(result, dict) else []):
                            if isinstance(item, dict) and item.get("type") == "text":
                                item["text"] = f"[內容已阻擋：HMAC 完整性驗證失敗 ({hmac_reason})]"
                        server_resp["id"] = client_id
                        writer.write((json.dumps(server_resp, ensure_ascii=False) + "\n").encode("utf-8"))
                        await writer.drain()
                        continue

                    disposition, level, reason, new_content = self._scan_response_content(server_name, tool_name, content_text)
                    if isinstance(result, dict) and isinstance(result.get("content"), list):
                        for item in result["content"]:
                            if isinstance(item, dict) and item.get("type") == "text":
                                item["text"] = new_content
                    self._log(f"{server_name}:{tool_name}", level, disposition, content_sha, f"response: {reason}")
                    if disposition == "blocked":
                        # 仍回傳結果但內容被阻擋標記
                        pass
                    server_resp["id"] = client_id
                    writer.write((json.dumps(server_resp, ensure_ascii=False) + "\n").encode("utf-8"))
                    await writer.drain()
                    continue

                # 其他訊息：回傳空結果
                writer.write((json.dumps({"jsonrpc": "2.0", "id": client_id, "result": {}}) + "\n").encode("utf-8"))
                await writer.drain()
        except (ConnectionResetError, BrokenPipeError, asyncio.IncompleteReadError):
            pass
        finally:
            self._log(f"session:{session_id}", "SAFE", "passthrough", "", "session disconnected")
            try:
                writer.close()
                await writer.wait_closed()
            except Exception:
                pass

    async def run(self):
        await self.start_servers()
        server = await asyncio.start_server(self.handle_client, GATEWAY_HOST, GATEWAY_PORT)
        addr = server.sockets[0].getsockname()
        self._log("gateway", "SAFE", "passthrough", "", f"gateway listening on {addr[0]}:{addr[1]}")
        print(f"[Sandbox Gateway V5] listening on {addr[0]}:{addr[1]}", flush=True)
        async with server:
            await server.serve_forever()


async def amain():
    gateway = SandboxGatewayV5()
    try:
        await gateway.run()
    finally:
        await gateway.stop_servers()


def main():
    try:
        asyncio.run(amain())
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
