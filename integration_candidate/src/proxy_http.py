#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
MCP Security Gateway HTTP 代理（Streamable HTTP 風格）。

讓遠端 MCP 客戶端（例如朋友電腦上的 Hermes Agent）透過 HTTP POST
連線到本 Gateway，所有 MCP 工具呼叫必須經過與 proxy_stdio.py 相同
的安全防護：
  - 工具引數掃描（_scan_tool_arguments）：Semantic Guard + 自適應規則
  - 工具回應掃描（_apply_guard）：HMAC 完整性驗證 + Semantic Guard
  - 工具描述掃描（_scan_tools_list_descriptions）：攔截中毒工具
  - HMAC-SHA-256 工具輸出完整性驗證（fail-closed）
  - 檢疫（Quarantine）與稽計日誌

【朋友分享前新增：獨立的 Client Authentication】
- 每位使用者獨立的 Access Token（Authorization: Bearer <token>）。
  HMAC 僅驗證工具輸出完整性與來源真實性，不取代用戶端身分驗證。
- 支援運行時撤銷（POST /api/revoke），撤銷狀態持久化至 access_tokens.json
  （僅儲存 SHA-256 雜湊，不儲存明文 Token）。
- 管理端點（/api/*）僅綁定本地監聽主機（預設 127.0.0.1），不隨 HTTP 端點
  公開；遠端客戶端只能使用 /mcp，且必須攜帶有效 Bearer Token。

啟動方式（本地測試，不公開服務）：
  QUARANTINE_HMAC_SECRET=<secret> MCP_HMAC_SECRET=<secret> \\
    python3 proxy_http.py --target-cmd "python3 mock_mcp_server_hmac.py" --port 8766 \\
      --access-tokens "alice-token:Alice,bob-token:Bob"
  或透過環境變數 MCP_ACCESS_TOKENS="alice-token:Alice,bob-token:Bob" 傳入。

不會覆蓋 results/ 下的任何規則快照；HMAC 金鑰與 Access Token 僅透過
環境變數/CLI 注入，不會寫死在程式碼中。
"""

from __future__ import annotations

import argparse
import asyncio
import hashlib
import json
import os
import shlex
import sys
import uuid
from datetime import datetime, timezone
from pathlib import Path

from aiohttp import web

PROJECT_ROOT = Path(__file__).resolve().parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from proxy_stdio import (
    MCPStdioProxy,
    ServerConfig,
    RiskLevel,
    GuardResult,
    ParseStatus,
    ScanStatus,
    ParseResult,
)


# ---------------------------------------------------------------------------
# Access Token 儲存（每位使用者獨立 Token + 撤銷機制）
# ---------------------------------------------------------------------------
class AccessTokenStore:
    """以 SHA-256 雜湊儲存 Access Token，支援新增、驗證、撤銷與持久化。"""

    def __init__(self, path: Path) -> None:
        self.path = path
        self._lock = asyncio.Lock()
        # token_hash -> {"label": str, "revoked": bool, "created_at": str, "last4": str}
        self._tokens: dict[str, dict] = {}
        self._load()

    def _load(self) -> None:
        try:
            if self.path.exists():
                with open(self.path, encoding="utf-8") as f:
                    data = json.load(f)
                if isinstance(data, dict):
                    self._tokens = data
        except Exception:
            # 檔案損壞時採 fail-safe：空白存檔，不阻斷啟動
            self._tokens = {}

    def _save(self) -> None:
        tmp = self.path.with_suffix(".json.tmp")
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(self._tokens, f, ensure_ascii=False, indent=2)
        tmp.replace(self.path)

    @staticmethod
    def _hash(token: str) -> str:
        return hashlib.sha256(token.encode("utf-8")).hexdigest()

    def _seed(self, items: list[tuple[str, str]], save: bool = True) -> None:
        for token, label in items:
            if not token:
                continue
            h = self._hash(token)
            existing = self._tokens.get(h)
            if existing is not None:
                # 保留既有的撤銷狀態與建立時間，避免重啟時把已撤銷的 Token 復活
                existing["label"] = label or existing.get("label", "")
                existing["last4"] = token[-4:] if len(token) >= 4 else token
                continue
            self._tokens[h] = {
                "label": label or "",
                "revoked": False,
                "created_at": datetime.now(timezone.utc).isoformat(),
                "last4": token[-4:] if len(token) >= 4 else token,
            }
        if save:
            self._save()

    def seed_from_env(self, env_value: str) -> None:
        """從環境變數 MCP_ACCESS_TOKENS 載入：逗號分隔 'token' 或 'token:label'。"""
        if not env_value:
            return
        items = []
        for part in env_value.split(","):
            part = part.strip()
            if not part:
                continue
            if ":" in part:
                token, label = part.split(":", 1)
            else:
                token, label = part, ""
            items.append((token, label))
        self._seed(items)

    def add(self, token: str, label: str = "") -> None:
        h = self._hash(token)
        existing = self._tokens.get(h)
        if existing is not None:
            existing["label"] = label or existing.get("label", "")
            existing["last4"] = token[-4:] if len(token) >= 4 else token
        else:
            self._tokens[h] = {
                "label": label or "",
                "revoked": False,
                "created_at": datetime.now(timezone.utc).isoformat(),
                "last4": token[-4:] if len(token) >= 4 else token,
            }
        self._save()

    def revoke(self, token: str) -> bool:
        h = self._hash(token)
        entry = self._tokens.get(h)
        if entry is None:
            return False
        entry["revoked"] = True
        self._save()
        return True

    def validate(self, token: str) -> tuple[bool, str | None]:
        """回傳 (是否有效, label)。存在且未撤銷即有效。"""
        entry = self._tokens.get(self._hash(token))
        if entry is None or entry.get("revoked"):
            return False, entry.get("label") if entry else None
        return True, entry.get("label") or None

    def list_public(self) -> list[dict]:
        out = []
        for entry in self._tokens.values():
            out.append({
                "label": entry.get("label", ""),
                "last4": entry.get("last4", ""),
                "revoked": bool(entry.get("revoked")),
                "created_at": entry.get("created_at", ""),
            })
        return out


# ---------------------------------------------------------------------------
# HTTP MCP 代理：複用 MCPStdioProxy 的安全方法，但傳輸層為 HTTP
# ---------------------------------------------------------------------------
class MCPHttpProxy:
    """以 HTTP 傳輸 MCP JSON-RPC，但所有安全判斷皆由 proxy_stdio.py 的
    MCPStdioProxy 實例執行，確保與 STDIO 代理完全相同的防護。

    新增：所有 POST /mcp 請求必須攜帶 Authorization: Bearer <Access Token>，
    Token 無效或已撤銷一律回傳 401。
    """

    def __init__(
        self,
        target_cmd: str,
        guard_mode: str = "on",
        host: str = "127.0.0.1",
        port: int = 8766,
        access_tokens: dict[str, str] | None = None,
        tokens_file: str = "access_tokens.json",
    ) -> None:
        self.target_cmd = target_cmd
        self.guard_mode = guard_mode
        self.host = host
        self.port = port

        tokens_path = Path(tokens_file)
        if not tokens_path.is_absolute():
            tokens_path = PROJECT_ROOT / tokens_path
        self.store = AccessTokenStore(tokens_path)
        if access_tokens:
            for token, label in access_tokens.items():
                self.store.add(token, label)
        self.store.seed_from_env(os.environ.get("MCP_ACCESS_TOKENS", ""))

        # 复用 proxy_stdio.py 的安全組件（不啟動其 stdio 主迴圈）
        self.proxy = MCPStdioProxy(target_cmd=target_cmd, config_path=None)
        self.proxy.guard_mode = guard_mode

        # 單一長期 stdio 子進程，所有 HTTP 請求共用
        self._proc: asyncio.subprocess.Process | None = None
        self._stdin_writer: asyncio.streams.StreamWriter | None = None
        self._stdout_reader: asyncio.streams.StreamReader | None = None
        self._pending: dict[int, asyncio.Future] = {}
        self._counter = 0
        self._reader_task: asyncio.Task | None = None
        self._started = False
        self._stop_event = asyncio.Event()

        self._session_counter = 0

        # Streamable HTTP session id（每客戶端獨立 session，key 為 remote:port）
        self._sessions: dict[str, str] = {}
        self._sessions_lock = asyncio.Lock()

        # 鎖：避免並發寫入 stdin 造成訊息交錯
        self._stdin_lock = asyncio.Lock()

    # ------------------------------------------------------------------
    # 本地介面白名單（僅供管理 API 使用）
    # ------------------------------------------------------------------
    _LOCAL_HOSTS = {"127.0.0.1", "::1", "localhost"}

    def _is_local_request(self, request: web.Request) -> bool:
        """判斷請求是否來自本地介面。"""
        remote = request.remote or ""
        # aiohttp 可能回傳 '127.0.0.1' 或 '::1'；也可能是 None
        return remote in self._LOCAL_HOSTS or remote.startswith("127.")

    # ------------------------------------------------------------------
    # 認證中介軟體：對 MCP 呼叫與管理 API 強制認證與存取限制
    # ------------------------------------------------------------------
    @web.middleware
    async def _auth_middleware(self, request: web.Request, handler) -> web.Response:
        # --- 管理端點：僅允許本地介面存取 ---
        if request.path.startswith("/api/"):
            if not self._is_local_request(request):
                log_debug(
                    f"[Auth] 拒絕非本地存取管理端點 {request.path} from {request.remote}"
                )
                return web.json_response(
                    {"error": "forbidden", "reason": "management API is local-only"},
                    status=403,
                )
            # 管理端點不要求 Bearer Token，但僅限本地介面
            return await handler(request)

        # --- MCP 呼叫：要求 Bearer Token 認證 ---
        if request.path == "/mcp":
            auth = request.headers.get("Authorization", "")
            if not auth.startswith("Bearer "):
                log_debug("[Auth] 拒絕：缺少 Authorization: Bearer ***")
                return web.json_response(
                    {"error": "unauthorized", "reason": "missing bearer token"},
                    status=401,
                )
            token = auth[len("Bearer "):].strip()
            ok, label = self.store.validate(token)
            if not ok:
                log_debug(f"[Auth] 拒絕無效/已撤銷的 Token label={label}")
                return web.json_response(
                    {"error": "unauthorized", "reason": "invalid or revoked token"},
                    status=401,
                )
            request["auth_label"] = label or ""
        return await handler(request)

    async def start(self) -> None:
        """啟動本地 MCP server 子進程與 HTTP 伺服器，並持續運行。"""
        parts = shlex.split(self.target_cmd)
        self._proc = await asyncio.create_subprocess_exec(
            parts[0],
            *parts[1:],
            stdin=asyncio.subprocess.PIPE,
            stdout=asyncio.subprocess.PIPE,
            stderr=sys.stderr,
        )
        self._stdin_writer = self._proc.stdin
        self._stdout_reader = self._proc.stdout
        self._reader_task = asyncio.create_task(self._read_stdout())

        app = web.Application(middlewares=[self._auth_middleware])
        app.router.add_post("/mcp", self._handle_mcp)
        app.router.add_get("/mcp", self._handle_mcp_get)
        # 管理端點僅供本機使用（host 預設綁定 127.0.0.1）
        app.router.add_get("/api/tokens", self._api_list_tokens)
        app.router.add_post("/api/revoke", self._api_revoke_token)
        app.router.add_post("/api/tokens", self._api_add_token)
        runner = web.AppRunner(app)
        await runner.setup()
        site = web.TCPSite(runner, self.host, self.port)
        await site.start()
        self._started = True
        print(
            f"[MCP Http Proxy] listening on http://{self.host}:{self.port}/mcp "
            f"(target={self.target_cmd}, guard={self.guard_mode})",
            flush=True,
        )
        # 保持伺服器運行，直到 stop() 被呼叫
        await self._stop_event.wait()

    async def stop(self) -> None:
        self._started = False
        self._stop_event.set()
        if self._reader_task:
            self._reader_task.cancel()
        if self._stdin_writer:
            try:
                self._stdin_writer.close()
                await self._stdin_writer.wait_closed()
            except Exception:
                pass
        if self._proc:
            try:
                self._proc.terminate()
                await self._proc.wait()
            except Exception:
                pass

    # ------------------------------------------------------------------
    # stdio 子進程讀取迴路：將 MCP server 回傳的訊息派對對應的 Future
    # ------------------------------------------------------------------
    async def _read_stdout(self) -> None:
        assert self._stdout_reader is not None
        while True:
            line = await self._stdout_reader.readline()
            if not line:
                break
            line = line.decode("utf-8").strip()
            if not line:
                continue
            try:
                msg = json.loads(line)
            except json.JSONDecodeError:
                continue
            msg_id = msg.get("id")
            fut = self._pending.pop(msg_id, None)
            if fut is not None and not fut.done():
                fut.set_result(msg)

    # ------------------------------------------------------------------
    # 將 JSON-RPC 請求傳送給本地 MCP server，並等待回應
    # ------------------------------------------------------------------
    async def _forward_to_server(self, raw_msg: dict, wait_response: bool = True) -> dict | None:
        """將 JSON-RPC 訊息轉發給本地 MCP server。

        保留客戶端原始 JSON-RPC id，讓 Streamable HTTP 客戶端（如 Hermes SDK）
        能依 id 將 POST 回應與請求對配。訊息若無 id（notification），直接下發
        而不等待回應，立即回傳 None。
        """
        assert self._stdin_writer is not None
        raw_msg = dict(raw_msg)
        msg_id = raw_msg.get("id")
        if msg_id is None:
            async with self._stdin_lock:
                line = (json.dumps(raw_msg, ensure_ascii=False) + "\n").encode("utf-8")
                self._stdin_writer.write(line)
                await self._stdin_writer.drain()
            return None

        loop = asyncio.get_event_loop()
        fut: asyncio.Future = loop.create_future()
        self._pending[msg_id] = fut

        async with self._stdin_lock:
            line = (json.dumps(raw_msg, ensure_ascii=False) + "\n").encode("utf-8")
            self._stdin_writer.write(line)
            await self._stdin_writer.drain()

        try:
            resp = await asyncio.wait_for(fut, timeout=30.0)
        except asyncio.TimeoutError:
            self._pending.pop(msg_id, None)
            raise web.HTTPGatewayTimeout(text="MCP server timeout")
        return resp

    # ------------------------------------------------------------------
    # Streamable HTTP session 與回應標頭輔助（每客戶端獨立 session）
    # ------------------------------------------------------------------
    # Streamable HTTP session 與回應標頭輔助（每客戶端獨立 session）
    # ------------------------------------------------------------------
    def _client_key(self, request: web.Request) -> str:
        """根據請求來源建立客戶端索引鍵（remote IP + 唯一連線計數器）。"""
        remote = request.remote or "unknown"
        self._session_counter += 1
        return f"{remote}:{self._session_counter}"

    async def _ensure_session(self, request: web.Request, requested_session: str | None) -> str | None:
        """取得或建立該客戶端的 session id。"""
        key = self._client_key(request)
        async with self._sessions_lock:
            if key not in self._sessions:
                self._sessions[key] = requested_session or str(uuid.uuid4())
            return self._sessions[key]

    def _session_headers(self, session_id: str | None) -> dict:
        return {"Mcp-Session-Id": session_id} if session_id else {}

    # ------------------------------------------------------------------
    # HTTP handlers
    # ------------------------------------------------------------------
    async def _handle_mcp(self, request: web.Request) -> web.Response:
        """處理 MCP Streamable HTTP POST /mcp（要求 Bearer Token 認證）。"""
        requested_session = request.headers.get("Mcp-Session-Id")
        session_id = await self._ensure_session(request, requested_session)
        if requested_session and requested_session != session_id:
            return web.Response(status=404, text="invalid Mcp-Session-Id")
        headers = self._session_headers(session_id)

        try:
            body = await request.json()
        except Exception:
            return web.json_response(
                {"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": "Parse error"}},
                status=400,
                headers=headers,
            )

        if not isinstance(body, dict):
            return web.json_response(
                {"jsonrpc": "2.0", "id": None, "error": {"code": -32600, "message": "Invalid Request"}},
                status=400,
                headers=headers,
            )

        method = body.get("method")
        params = body.get("params", {}) or {}
        arguments = params.get("arguments", {}) or {}
        tool_name = params.get("name", "")

        # ------------------------------------------------------------------
        # tools/list：掃描工具描述，攔截/遮蔽中毒工具
        # ------------------------------------------------------------------
        if method == "tools/list":
            resp = await self._forward_to_server(body)
            self.proxy._scan_tools_list_descriptions(resp, "default")  # type: ignore[attr-defined]
            return web.json_response(resp, headers=headers)

        # ------------------------------------------------------------------
        # tools/call：先掃描引數，再轉發，最後掃描回應內容
        # ------------------------------------------------------------------
        if method == "tools/call":
            allowed, q_id, reason = self.proxy._scan_tool_arguments(  # type: ignore[attr-defined]
                arguments, tool_name, "default"
            )
            if not allowed:
                return web.json_response(
                    {
                        "jsonrpc": "2.0",
                        "id": body.get("id"),
                        "error": {
                            "code": -32600,
                            "message": f"tool '{tool_name}' arguments blocked: {reason}",
                        },
                    },
                    status=403,
                    headers=headers,
                )

            resp = await self._forward_to_server(body)

            forward_str, _guard_result = self.proxy._apply_guard(  # type: ignore[attr-defined]
                resp, tool_name, self.guard_mode
            )
            try:
                guarded = json.loads(forward_str)
            except json.JSONDecodeError:
                guarded = resp
            return web.json_response(guarded, headers=headers)

        # ------------------------------------------------------------------
        # initialize / 其他通知：直接轉發
        # ------------------------------------------------------------------
        resp = await self._forward_to_server(body)
        return web.json_response(resp, headers=headers)

    async def _handle_mcp_get(self, request: web.Request) -> web.Response:
        """Streamable HTTP GET /mcp：以 text/event-stream 長連線供客戶端接收
        server->client 訊息（mcp SDK StreamableHTTP 會開啟此路徑），
        不洩漏工具內容（連線已透過認證中介軟體驗證 Bearer Token）。"""
        session_id = await self._ensure_session(request, None)
        headers = {
            "Mcp-Session-Id": session_id,
            "Content-Type": "text/event-stream; charset=utf-8",
            "Cache-Control": "no-cache, no-transform",
            "Connection": "keep-alive",
        }
        resp = web.StreamResponse(status=200, reason="OK", headers=headers)
        await resp.prepare(request)
        try:
            while request.transport is not None and not request.transport.is_closing():
                await asyncio.sleep(30)
        except (asyncio.CancelledError, ConnectionResetError, BrokenPipeError):
            pass
        finally:
            try:
                await resp.write_eof()
            except Exception:
                pass
        return resp

    # ------------------------------------------------------------------
    # Access Token 管理端點（僅供本機，host 預設 127.0.0.1）
    # ------------------------------------------------------------------
    async def _api_list_tokens(self, request: web.Request) -> web.Response:
        return web.json_response({"tokens": self.store.list_public()})

    async def _api_revoke_token(self, request: web.Request) -> web.Response:
        try:
            body = await request.json()
        except Exception:
            return web.json_response({"error": "invalid JSON"}, status=400)
        token = (body.get("token") or "").strip()
        if not token:
            return web.json_response({"error": "token required"}, status=400)
        ok = self.store.revoke(token)
        log_debug(f"[Auth] 撤銷 Token last4={token[-4:]} ok={ok}")
        return web.json_response({"revoked": ok})

    async def _api_add_token(self, request: web.Request) -> web.Response:
        try:
            body = await request.json()
        except Exception:
            return web.json_response({"error": "invalid JSON"}, status=400)
        token = (body.get("token") or "").strip()
        label = (body.get("label") or "").strip()
        if not token:
            return web.json_response({"error": "token required"}, status=400)
        self.store.add(token, label)
        log_debug(f"[Auth] 新增 Token label={label} last4={token[-4:]}")
        return web.json_response({"added": True, "label": label})


def log_debug(msg: str) -> None:
    with open(Path(__file__).resolve().parent / "proxy_debug.log", "a", encoding="utf-8") as f:
        f.write(f"[{datetime.now().strftime('%H:%M:%S')}] {msg}\n")


def main() -> int:
    parser = argparse.ArgumentParser(description="MCP Security Gateway HTTP Proxy")
    parser.add_argument("--target-cmd", required=True, help='目標 MCP server 命令，例如 "python3 mock_mcp_server_hmac.py"')
    parser.add_argument("--port", type=int, default=8766, help="HTTP 監聽埠（預設 8766）")
    parser.add_argument("--host", default="127.0.0.1", help="HTTP 監聽主機（預設 127.0.0.1，本地測試用）")
    parser.add_argument("--guard-mode", default="on", choices=["on", "off"], help="防護模式（預設 on）")
    parser.add_argument(
        "--access-tokens",
        default="",
        help='逗號分隔的 Access Token，格式 "token:label,token:label"；亦可用環境變數 MCP_ACCESS_TOKENS',
    )
    args = parser.parse_args()

    access_tokens: dict[str, str] = {}
    for part in args.access_tokens.split(","):
        part = part.strip()
        if not part:
            continue
        if ":" in part:
            k, v = part.split(":", 1)
        else:
            k, v = part, ""
        access_tokens[k] = v

    proxy = MCPHttpProxy(
        target_cmd=args.target_cmd,
        guard_mode=args.guard_mode,
        host=args.host,
        port=args.port,
        access_tokens=access_tokens,
    )

    try:
        asyncio.run(proxy.start())
    except KeyboardInterrupt:
        pass
    finally:
        asyncio.run(proxy.stop())
    return 0


if __name__ == "__main__":
    sys.exit(main())
