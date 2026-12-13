import asyncio
import json
import os
import shlex
import sys
import time
import argparse
from pathlib import Path
from datetime import datetime, timezone
from dataclasses import dataclass, field
from typing import Optional

try:
    import yaml
except ImportError:
    yaml = None

from semantic_guard import scan, RiskLevel, GuardResult
from audit_logger import AuditLogger

from hmac_integrity import ReplayCache, verify_signature, load_hmac_key

from ingestion.security_pipeline import SecurityPipeline
from ingestion.quarantine import QuarantineManager
from ingestion.parser import ParseResult, ParseStatus, ScanStatus

from adaptive_rules_loader import AdaptiveRulesLoader
from adaptive_rules_db import AdaptiveRulesDB
from semantic_guard import AdaptiveRuleMatcher, scan_with_adaptive

# 整合候選版本：導入 V5 Context Filter 與 V5 安全管線（僅在獨立副本中）
sys.path.insert(0, str(Path(__file__).resolve().parent))
from semantic_context_filter_v5 import SemanticContextFilter as V5SemanticContextFilter
from v5_security_pipeline import V5SecurityPipeline
from semantic_guard_ext import scan_extended

LOG_FILE = Path(__file__).parent / "proxy_debug.log"
EXPERIMENT_LOG = Path(__file__).parent / "experiment_latency.csv"
CONFIG_FILE = Path(__file__).parent / "mcp_gateway.yaml"

# Human-in-the-Loop: 本地 HTTP 管理端點預設埠
APPROVAL_HTTP_HOST = "127.0.0.1"
APPROVAL_HTTP_PORT = 8765
# 預設批准等待超時（秒）
APPROVAL_DEFAULT_TIMEOUT_SECONDS = 120


@dataclass
class ApprovalRequest:
    """單筆等待使用者批准的工具呼叫請求。"""

    request_id: str
    hermes_id: int
    server_name: str
    tool_name: str
    arguments: dict
    status: str = "pending"  # pending | approved | denied | timeout
    created_at: str = field(
        default_factory=lambda: datetime.now(timezone.utc).isoformat()
    )
    timeout_seconds: int = APPROVAL_DEFAULT_TIMEOUT_SECONDS
    event: asyncio.Event = field(default_factory=asyncio.Event)
    decision: Optional[str] = None  # "approve" | "deny"


class ApprovalManager:
    """管理待批准的工具呼叫，支援 HTTP 端點與超時。"""

    def __init__(self, default_timeout_seconds: int = APPROVAL_DEFAULT_TIMEOUT_SECONDS):
        self.requests: dict[str, ApprovalRequest] = {}
        self.default_timeout_seconds = default_timeout_seconds
        self.http_server = None

    def create_request(
        self,
        hermes_id: int,
        server_name: str,
        tool_name: str,
        arguments: dict,
        timeout_seconds: Optional[int] = None,
    ) -> str:
        import uuid

        request_id = f"req-{uuid.uuid4().hex[:12]}"
        req = ApprovalRequest(
            request_id=request_id,
            hermes_id=hermes_id,
            server_name=server_name,
            tool_name=tool_name,
            arguments=arguments,
            timeout_seconds=timeout_seconds or self.default_timeout_seconds,
        )
        self.requests[request_id] = req
        return request_id

    def get_request(self, request_id: str) -> Optional[ApprovalRequest]:
        return self.requests.get(request_id)

    def approve(self, request_id: str) -> bool:
        req = self.requests.get(request_id)
        if req is None or req.status != "pending":
            return False
        req.status = "approved"
        req.decision = "approve"
        req.event.set()
        return True

    def deny(self, request_id: str) -> bool:
        req = self.requests.get(request_id)
        if req is None or req.status != "pending":
            return False
        req.status = "denied"
        req.decision = "deny"
        req.event.set()
        return True

    def list_pending(self) -> list[dict]:
        out = []
        for req in self.requests.values():
            if req.status == "pending":
                out.append(
                    {
                        "request_id": req.request_id,
                        "hermes_id": req.hermes_id,
                        "server_name": req.server_name,
                        "tool_name": req.tool_name,
                        "arguments": req.arguments,
                        "created_at": req.created_at,
                        "timeout_seconds": req.timeout_seconds,
                    }
                )
        return out

    async def wait_for_decision(self, request_id: str) -> str:
        """等待使用者決定，回傳 'approve' | 'deny' | 'timeout'。"""
        req = self.requests.get(request_id)
        if req is None:
            return "deny"
        try:
            await asyncio.wait_for(req.event.wait(), timeout=req.timeout_seconds)
        except asyncio.TimeoutError:
            if req.status == "pending":
                req.status = "timeout"
                req.decision = "timeout"
                req.event.set()
            return "timeout"
        return req.decision or "deny"

    async def start_http_server(self, host: str = APPROVAL_HTTP_HOST, port: int = APPROVAL_HTTP_PORT):
        """啟動本地 HTTP 管理端點（僅供本機使用）。"""

        async def handle_client(reader: asyncio.StreamReader, writer: asyncio.StreamWriter):
            try:
                data = await reader.read(4096)
                if not data:
                    writer.close()
                    return
                text = data.decode("utf-8", errors="replace")
                request_line = text.split("\r\n")[0] if text else ""
                parts = request_line.split(" ")
                method = parts[0] if len(parts) > 0 else ""
                path = parts[1] if len(parts) > 1 else ""

                body = b""
                if "\r\n\r\n" in text:
                    body = text.split("\r\n\r\n", 1)[1].encode("utf-8")

                # 解析標頭
                origin = ""
                referer = ""
                for header_line in text.split("\r\n")[1:]:
                    header_lower = header_line.lower()
                    if header_lower.startswith("origin:"):
                        origin = header_line.split(":", 1)[1].strip()
                    elif header_lower.startswith("referer:"):
                        referer = header_line.split(":", 1)[1].strip()

                # CSRF 防護：對狀態改變的 POST 請求檢查 Origin/Referer
                # 僅綁定 127.0.0.1 已提供基礎防護，此處額外驗證來源
                # Origin/Referer 標頭若存在且非本地來源，則視為 CSRF 攻擊
                allowed_origins = ("http://127.0.0.1:8765", "http://localhost:8765")
                is_state_change = (
                    method == "POST"
                    and (path.startswith("/api/approve/") or path.startswith("/api/deny/"))
                )
                origin_blocked = origin and origin not in allowed_origins
                referer_blocked = referer and referer not in allowed_origins
                if is_state_change and (origin_blocked or referer_blocked):
                    status = "403 Forbidden"
                    response_body = json.dumps(
                        {"error": "CSRF protection: invalid origin"}, ensure_ascii=False
                    )
                    response_body_bytes = response_body.encode("utf-8")
                    headers = (
                        f"HTTP/1.1 {status}\r\n"
                        f"Content-Type: application/json\r\n"
                        f"Content-Length: {len(response_body_bytes)}\r\n"
                        f"Connection: close\r\n"
                        f"\r\n"
                    )
                    writer.write(headers.encode("utf-8") + response_body_bytes)
                    await writer.drain()
                    return

                status = "200 OK"
                content_type = "application/json"
                response_body = json.dumps({"error": "not found"}, ensure_ascii=False)

                if method == "GET" and path == "/api/pending":
                    response_body = json.dumps(
                        {"pending": self.list_pending()}, ensure_ascii=False
                    )
                elif method == "POST" and path.startswith("/api/approve/"):
                    req_id = path.rsplit("/", 1)[-1]
                    ok = self.approve(req_id)
                    response_body = json.dumps(
                        {"request_id": req_id, "approved": ok}, ensure_ascii=False
                    )
                    if not ok:
                        status = "404 Not Found"
                elif method == "POST" and path.startswith("/api/deny/"):
                    req_id = path.rsplit("/", 1)[-1]
                    ok = self.deny(req_id)
                    response_body = json.dumps(
                        {"request_id": req_id, "denied": ok}, ensure_ascii=False
                    )
                    if not ok:
                        status = "404 Not Found"
                else:
                    status = "404 Not Found"

                response_body_bytes = response_body.encode("utf-8")
                headers = (
                    f"HTTP/1.1 {status}\r\n"
                    f"Content-Type: {content_type}\r\n"
                    f"Content-Length: {len(response_body_bytes)}\r\n"
                    f"Connection: close\r\n"
                    f"\r\n"
                )
                writer.write(headers.encode("utf-8") + response_body_bytes)
                await writer.drain()
            except Exception:
                pass
            finally:
                try:
                    writer.close()
                    await writer.wait_closed()
                except Exception:
                    pass

        self.http_server = await asyncio.start_server(handle_client, host, port)
        log_debug(f"[HITL] HTTP 管理端點啟動於 http://{host}:{port}")

    async def stop_http_server(self):
        if self.http_server:
            self.http_server.close()
            await self.http_server.wait_closed()


def log_debug(msg: str):
    with open(LOG_FILE, "a", encoding="utf-8") as f:
        f.write(f"[{datetime.now().strftime('%H:%M:%S')}] {msg}\n")


def _log_experiment_latency(mode: str, tool_name: str, risk_level: str,
                            disposition: str, latency_ms: float,
                            content_sha256: str = "") -> None:
    """實驗延遲統計：寫入 experiment_latency.csv，不覆蓋原有紀錄。"""
    header = "timestamp,mode,tool_name,risk_level,disposition,latency_ms,content_sha256\n"
    line = (
        f"{datetime.now(timezone.utc).isoformat()},"
        f"{mode},{tool_name},{risk_level},{disposition},"
        f"{latency_ms:.3f},{content_sha256}\n"
    )
    if not EXPERIMENT_LOG.exists():
        with open(EXPERIMENT_LOG, "w", encoding="utf-8") as f:
            f.write(header)
    with open(EXPERIMENT_LOG, "a", encoding="utf-8") as f:
        f.write(line)


class ServerConfig:
    def __init__(self, name: str, command: str, args: list, guard_mode: str,
                 allowed_tools: list = None, blocked_tools: list = None,
                 require_approval_tools: list = None):
        self.name = name
        self.command = command
        self.args = args
        self.guard_mode = guard_mode
        self.allowed_tools = allowed_tools or []
        self.blocked_tools = blocked_tools or []
        self.require_approval_tools = require_approval_tools or []


def load_config(config_path: Path) -> dict:
    """Load mcp_gateway.yaml and return {server_name: ServerConfig}."""
    servers = {}
    if not config_path.exists():
        return servers

    if yaml:
        with open(config_path, encoding="utf-8") as f:
            data = yaml.safe_load(f) or {}
    else:
        data = _simple_yaml_parse(config_path)

    servers_config = data.get("servers", {})
    for name, cfg in servers_config.items():
        servers[name] = ServerConfig(
            name=name,
            command=cfg.get("command", "python3"),
            args=cfg.get("args", []),
            guard_mode=cfg.get("guard_mode", "off"),
            allowed_tools=cfg.get("allowed_tools", []),
            blocked_tools=cfg.get("blocked_tools", []),
            require_approval_tools=cfg.get("require_approval_tools", []),
        )
    return servers


def _simple_yaml_parse(path: Path) -> dict:
    """Minimal YAML fallback for the specific config structure."""
    result = {"servers": {}}
    current_server = None
    with open(path, encoding="utf-8") as f:
        for line in f:
            stripped = line.rstrip()
            if not stripped or stripped.startswith("#"):
                continue
            if stripped == "servers:":
                continue
            if stripped.startswith("  ") and not stripped.startswith("    "):
                current_server = stripped.strip().rstrip(":")
                result["servers"][current_server] = {}
            elif current_server and stripped.startswith("    "):
                key_val = stripped.strip()
                if key_val.endswith(":"):
                    key = key_val.rstrip(":")
                    result["servers"][current_server][key] = None
                elif ":" in key_val:
                    key, val = key_val.split(":", 1)
                    val = val.strip().strip('"')
                    result["servers"][current_server][key] = val
                elif stripped.startswith("      - "):
                    item = stripped.strip()[2:].strip('"')
                    if "args" not in result["servers"][current_server]:
                        result["servers"][current_server]["args"] = []
                    result["servers"][current_server]["args"].append(item)
    return result


class MCPStdioProxy:
    def __init__(self, target_cmd: str = None, config_path: Path = None):
        self.servers = {}
        self.single_mode = False
        self.guard_mode = os.environ.get("MCP_GUARD_MODE", "off").lower()
        self.audit_logger = AuditLogger()

        self.security_pipeline = SecurityPipeline()
        self.quarantine_manager = QuarantineManager()
        self._current_server_name = "default"

        # Adaptive Rules 整合（Stage 12）
        self.rules_db = AdaptiveRulesDB()
        self.adaptive_rules_loader = AdaptiveRulesLoader(self.rules_db)
        self.adaptive_matcher = AdaptiveRuleMatcher(self.adaptive_rules_loader)
        self.adaptive_rules_loaded = False
        self.adaptive_load_result = {}

        # 整合候選版本：Context Filter 初始化（獨立副本，僅降級不升級）
        self.context_filter = SemanticContextFilter(
            downgrade_malicious_to_safe=True,
            downgrade_suspicious_to_safe=True,
            min_confidence=0.75,
        )
        self.context_filter_v5_enabled = True

        # 整合候選版本 V5：V5 Context Filter 與 V5 安全管線（獨立副本）
        self.context_filter_v5 = V5SemanticContextFilter(
            downgrade_malicious_to_safe=True,
            downgrade_suspicious_to_safe=True,
            min_confidence=0.75,
        )
        self.context_filter_v5_enabled = True
        self.v5_pipeline = V5SecurityPipeline(
            adaptive_matcher=self.adaptive_matcher,
            min_confidence=0.75,
        )
        self.v5_pipeline_enabled = True

        # Stage 14.5.2.2：Adaptive Rules Adapter（Feature Flag 控制）
        # MCP_ADAPTIVE_RULES_ENABLED=1 時啟用；預設關閉回復原本行為
        self.adaptive_rules_feature_enabled = os.environ.get(
            "MCP_ADAPTIVE_RULES_ENABLED", ""
        ).lower() in ("1", "true", "yes", "on")
        self.adaptive_rules_adapter = None
        self.adaptive_rules_adapter_status = {
            "feature_enabled": self.adaptive_rules_feature_enabled,
            "adapter_loaded": False,
        }

        self.pending_map = {}
        self.multi_responses = {}
        self.multi_expected = {}
        self.server_counters = {}
        self.global_counter = 0
        self.server_procs = {}
        self.server_writers = {}
        self.stdout_lock = asyncio.Lock()
        self.hmac_replay_cache = ReplayCache()
        self.quarantine_manager = QuarantineManager(
            audit_logger=self.audit_logger,
        )
        # Stage 13.2.5：用於在 Server stdout EOF 時取消 _hermes_to_server_single 的 Task 引用
        self._hermes_to_server_task: Optional[asyncio.Task] = None
        default_timeout = int(os.environ.get(
            "APPROVAL_DEFAULT_TIMEOUT_SECONDS",
            APPROVAL_DEFAULT_TIMEOUT_SECONDS,
        ))
        self.approval_manager = ApprovalManager(
            default_timeout_seconds=default_timeout
        )

        if target_cmd:
            self.single_mode = True
            parts = shlex.split(target_cmd)
            self.servers["default"] = ServerConfig(
                name="default",
                command=parts[0],
                args=parts[1:],
                guard_mode=self.guard_mode,
            )
        else:
            self.servers = load_config(config_path or CONFIG_FILE)

    async def start(self):
        # Stage 12：Gateway 啟動時載入有效的 Adaptive Rules
        self._load_adaptive_rules()
        # Stage 14.5.2.2：初始化 Adaptive Rules Adapter（Feature Flag 控制）
        self._init_adaptive_rules_adapter()
        await self.approval_manager.start_http_server()
        try:
            if self.single_mode:
                await self._start_single()
            else:
                await self._start_multi()
        finally:
            await self.approval_manager.stop_http_server()

    def _load_adaptive_rules(self) -> None:
        """Stage 12：Gateway 啟動時載入有效的 Adaptive Rules。

        僅載入 activation_status=active 的規則，並驗證完整性。
        載入失敗時採 fail-closed，不啟用任何未驗證規則，
        且不影響原有安全檢查。
        """
        try:
            result = self.adaptive_rules_loader.load_active_rules()
            self.adaptive_rules_loaded = result.get("success", False)
            self.adaptive_load_result = result
            log_debug(
                f"[Adaptive Rules] 載入完成：{result.get('loaded_count', 0)} 條規則，"
                f"MALICIOUS={result.get('malicious_count', 0)}, "
                f"SUSPICIOUS={result.get('suspicious_count', 0)}, "
                f"拒絕={result.get('rejected_count', 0)}, "
                f"ruleset_version={result.get('ruleset_version', '')}"
            )
            # 記錄至 Gateway audit log
            self.audit_logger.log(
                timestamp=datetime.now(timezone.utc).isoformat(),
                tool_name="adaptive_rules_loader",
                risk_level="SAFE",
                disposition="passthrough",
                content_sha256="",
                reason=(
                    f"ADAPTIVE_RULES_LOADED: loaded={result.get('loaded_count', 0)}, "
                    f"malicious={result.get('malicious_count', 0)}, "
                    f"suspicious={result.get('suspicious_count', 0)}, "
                    f"rejected={result.get('rejected_count', 0)}, "
                    f"ruleset_version={result.get('ruleset_version', '')}"
                ),
            )
        except Exception as e:
            # Fail-closed：載入失敗時不啟用任何自適應規則，
            # 但不影響原有安全檢查
            self.adaptive_rules_loaded = False
            self.adaptive_load_result = {
                "loaded_count": 0,
                "rejected_count": 0,
                "malicious_count": 0,
                "suspicious_count": 0,
                "errors": [f"載入失敗：{e}"],
                "timestamp": datetime.now(timezone.utc).isoformat(),
                "ruleset_version": "",
                "success": False,
            }
            log_debug(f"[Adaptive Rules] 載入失敗：{e}")
            self.audit_logger.log(
                timestamp=datetime.now(timezone.utc).isoformat(),
                tool_name="adaptive_rules_loader",
                risk_level="ERROR",
                disposition="blocked",
                content_sha256="",
                reason=f"ADAPTIVE_RULES_LOAD_FAILED: {e}",
            )

    # ------------------------------------------------------------------
    # Stage 14.5.2.2：初始化 Adaptive Rules Adapter（Feature Flag 控制）
    # ------------------------------------------------------------------
    def _init_adaptive_rules_adapter(self) -> None:
        """初始化 Adaptive Rules Adapter。

        僅在 MCP_ADAPTIVE_RULES_ENABLED=1 時載入規則。
        載入失敗時採 fail-closed，不啟用自適應規則，
        且不影響原有安全檢查。
        """
        if not self.adaptive_rules_feature_enabled:
            self.adaptive_rules_adapter_status = {
                "feature_enabled": False,
                "adapter_loaded": False,
                "reason": "feature flag MCP_ADAPTIVE_RULES_ENABLED is off",
            }
            log_debug("[Adaptive Rules Adapter] Feature flag 關閉，未載入自適應規則")
            return

        try:
            from adaptive_rules_adapter import AdaptiveRulesAdapter

            self.adaptive_rules_adapter = AdaptiveRulesAdapter()
            status = self.adaptive_rules_adapter.get_status()
            self.adaptive_rules_adapter_status = {
                "feature_enabled": status.get("feature_enabled", False),
                "adapter_loaded": status.get("rules_loaded", False),
                "loaded_count": status.get("loaded_count", 0),
                "malicious_count": status.get("malicious_count", 0),
                "suspicious_count": status.get("suspicious_count", 0),
                "ruleset_version": status.get("ruleset_version", ""),
                "load_status": status.get("load_status", ""),
                "load_errors": status.get("load_errors", []),
            }
            log_debug(
                f"[Adaptive Rules Adapter] 載入完成：{status.get('loaded_count', 0)} 條規則，"
                f"MALICIOUS={status.get('malicious_count', 0)}, "
                f"SUSPICIOUS={status.get('suspicious_count', 0)}, "
                f"ruleset_version={status.get('ruleset_version', '')}"
            )
            # 記錄至 Gateway audit log
            self.audit_logger.log(
                timestamp=datetime.now(timezone.utc).isoformat(),
                tool_name="adaptive_rules_adapter",
                risk_level="SAFE",
                disposition="passthrough",
                content_sha256="",
                reason=(
                    f"ADAPTIVE_RULES_ADAPTER_INIT: loaded={status.get('loaded_count', 0)}, "
                    f"malicious={status.get('malicious_count', 0)}, "
                    f"suspicious={status.get('suspicious_count', 0)}, "
                    f"ruleset_version={status.get('ruleset_version', '')}, "
                    f"feature_enabled={status.get('feature_enabled', False)}"
                ),
            )
        except Exception as e:
            # Fail-closed：載入失敗時不啟用自適應規則
            self.adaptive_rules_adapter = None
            self.adaptive_rules_adapter_status = {
                "feature_enabled": True,
                "adapter_loaded": False,
                "reason": f"adapter init failed: {e}",
            }
            log_debug(f"[Adaptive Rules Adapter] 初始化失敗：{e}")
            self.audit_logger.log(
                timestamp=datetime.now(timezone.utc).isoformat(),
                tool_name="adaptive_rules_adapter",
                risk_level="ERROR",
                disposition="blocked",
                content_sha256="",
                reason=f"ADAPTIVE_RULES_ADAPTER_INIT_FAILED: {e}",
            )

    # ------------------------------------------------------------------
    # Single-server path (backward compatible)
    # ------------------------------------------------------------------

    async def _start_single(self):
        server_name = "default"
        cfg = self.servers[server_name]
        log_debug(
            f"=== 單伺服器模式，目標 Server: {cfg.command} {' '.join(cfg.args)}, "
            f"Guard Mode: {cfg.guard_mode} ==="
        )
        proc = await asyncio.create_subprocess_exec(
            cfg.command,
            *cfg.args,
            stdin=asyncio.subprocess.PIPE,
            stdout=asyncio.subprocess.PIPE,
            stderr=sys.stderr,
        )
        self.server_procs[server_name] = proc
        self.server_writers[server_name] = proc.stdin
        self.server_counters[server_name] = 0

        # Stage 13.2.5：建立兩個 Task，當 Server stdout EOF 時取消 _hermes_to_server_single，
        # 使 asyncio.gather 能完成，Proxy 能自行退出。
        hermes_task = asyncio.create_task(self._hermes_to_server_single())
        self._hermes_to_server_task = hermes_task
        server_task = asyncio.create_task(
            self._server_to_hermes_single(server_name)
        )

        try:
            await asyncio.gather(hermes_task, server_task)
        except asyncio.CancelledError:
            # 當其中一個 Task 被取消時，gather 會拋出 CancelledError。
            # 這是預期行為（Server EOF 導致 hermes task 被取消），
            # 我們正常結束，不向上傳播異常。
            pass

    async def _hermes_to_server_single(self):
        loop = asyncio.get_event_loop()
        reader = asyncio.StreamReader()
        await loop.connect_read_pipe(
            lambda: asyncio.StreamReaderProtocol(reader), sys.stdin
        )

        while True:
            line = await reader.readline()
            if not line:
                break
            raw_str = line.decode("utf-8").strip()
            out_str = raw_str
            if raw_str:
                try:
                    msg = json.loads(raw_str)
                    if "id" in msg and "method" in msg:
                        hermes_id = msg["id"]
                        tool_name = ""
                        if msg["method"] == "tools/call":
                            tool_name = msg.get("params", {}).get("name", "")

                            # --- Tool permission check ---
                            allowed, reason = self._check_tool_permission(
                                "default", tool_name
                            )
                            if not allowed:
                                sys.stdout.write(
                                    self._deny_tool_response(hermes_id, reason)
                                    + "\n"
                                )
                                sys.stdout.flush()
                                self._log_denial(
                                    hermes_id, "default", tool_name, reason
                                )
                                continue

                            # --- 檔案路徑權限檢查 (Gateway 端) ---
                            file_arguments = msg.get("params", {}).get(
                                "arguments", {}
                            ) or {}
                            if tool_name == "read_file":
                                _sname = (
                                    server_name
                                    if "server_name" in locals()
                                    else "default"
                                )
                                file_allowed, file_reason = (
                                    self._check_file_permission(
                                        file_arguments.get("file", "")
                                    )
                                )
                                if not file_allowed:
                                    sys.stdout.write(
                                        self._deny_tool_response(
                                            hermes_id, file_reason
                                        )
                                        + "\n"
                                    )
                                    sys.stdout.flush()
                                    self._log_denial(
                                        hermes_id, _sname, tool_name, file_reason
                                    )
                                    continue

                            # --- Human-in-the-Loop approval check ---
                            arguments = msg.get("params", {}).get(
                                "arguments", {}
                            ) or {}
                            if tool_name in self.servers[
                                "default"
                            ].require_approval_tools:
                                request_id = self.approval_manager.create_request(
                                    hermes_id=hermes_id,
                                    server_name="default",
                                    tool_name=tool_name,
                                    arguments=arguments,
                                )
                                log_debug(
                                    f"[HITL] 等待核准：request_id={request_id}, "
                                    f"tool={tool_name}, server=default"
                                )

                                decision = await self.approval_manager.wait_for_decision(
                                    request_id
                                )
                                self._log_approval_decision(
                                    request_id, "default", tool_name, arguments,
                                    decision,
                                )

                                if decision != "approve":
                                    deny_reason = (
                                        f"tool '{tool_name}' was {decision} "
                                        f"by user (request_id={request_id})"
                                    )
                                    sys.stdout.write(
                                        self._deny_tool_response(
                                            hermes_id, deny_reason
                                        )
                                        + "\n"
                                    )
                                    sys.stdout.flush()
                                    continue

                                log_debug(
                                    f"[HITL] 已核准：request_id={request_id}, "
                                    f"tool={tool_name}"
                                )

                            # --- 安全掃描：工具參數內容 ---
                            arguments = msg.get("params", {}).get(
                                "arguments", {}
                            ) or {}
                            allowed, q_id, reason = self._scan_tool_arguments(
                                arguments, tool_name, "default"
                            )
                            if not allowed:
                                deny_reason = (
                                    f"tool '{tool_name}' arguments blocked: {reason}"
                                )
                                sys.stdout.write(
                                    self._deny_tool_response(
                                        hermes_id, deny_reason
                                    )
                                    + "\n"
                                )
                                sys.stdout.flush()
                                self._log_denial(
                                    hermes_id, "default", tool_name, deny_reason
                                )
                                continue

                            server_id = hermes_id
                            msg["id"] = server_id
                            self.pending_map[server_id] = {
                                "hermes_id": hermes_id,
                                "method": msg["method"],
                                "tool": tool_name,
                                "server": "default",
                            }
                            out_str = json.dumps(msg, ensure_ascii=False)
                    log_debug(f"[Hermes -> Server] {raw_str}")
                except Exception as e:
                    log_debug(f"[解析錯誤] {e}")
            writer = self.server_writers.get("default")
            if writer:
                writer.write((out_str + "\n").encode("utf-8"))

        # Client stdin EOF：關閉對應 Server 的 stdin writer，讓 Server 收到 EOF
        # 並自行退出；隨後 Server.stdout 達 EOF，_server_to_hermes_single 亦結束，
        # 使 asyncio.gather 能完成，Proxy 能自行退出。
        writer = self.server_writers.get("default")
        if writer is not None:
            try:
                writer.close()
                await writer.wait_closed()
            except Exception:
                pass
            self.server_writers["default"] = None

    async def _server_to_hermes_single(self, server_name: str):
        while True:
            line = await self.server_procs[server_name].stdout.readline()
            if not line:
                # Stage 13.2.5：Server stdout EOF（Server 已正常結束或異常崩潰）。
                # 取消仍在等待 Client stdin 的 _hermes_to_server_single Task，
                # 使 asyncio.gather 能完成，Proxy 能自行退出。
                log_debug(f"[Server -> Hermes] ({server_name}) stdout EOF，準備取消 hermes task")
                hermes_task = self._hermes_to_server_task
                if (
                    hermes_task is not None
                    and not hermes_task.done()
                    and not hermes_task.cancelled()
                ):
                    hermes_task.cancel()
                    try:
                        await hermes_task
                    except asyncio.CancelledError:
                        log_debug(
                            "[Server -> Hermes] hermes task 已被取消（CancelledError）"
                        )
                    except Exception as e:
                        log_debug(f"[Server -> Hermes] hermes task 結束時異常：{e}")
                break
            raw_str = line.decode("utf-8").strip()
            forward_str = raw_str

            if raw_str:
                try:
                    msg = json.loads(raw_str)
                    server_id = msg.get("id")
                    pending = self.pending_map.pop(server_id, None)

                    if pending:
                        hermes_id = pending["hermes_id"]
                        method = pending["method"]
                        tool_name = pending["tool"]
                        msg["id"] = hermes_id
                        forward_str = json.dumps(msg, ensure_ascii=False)
                    else:
                        method = "notification"
                        tool_name = ""

                    # Stage 14.5.x: Scan tools/list tool descriptions for poisoning
                    # (不依賴 pending_map，因為部分 MCP Server 會回傳與請求不同的 id)
                    if (
                        method == "tools/list"
                        or (
                            isinstance(msg.get("result"), dict)
                            and isinstance(msg["result"].get("tools"), list)
                        )
                    ):
                        list_guard = self._scan_tools_list_descriptions(msg, server_name)
                        if list_guard is not None:
                            forward_str = json.dumps(msg, ensure_ascii=False)

                    guard_result = None
                    guard_latency_ms = 0.0
                    if (
                        self.servers[server_name].guard_mode == "on"
                        and method == "tools/call"
                    ):
                        guard_start = time.perf_counter()
                        self._current_server_name = server_name
                        forward_str, guard_result = self._apply_guard(
                            msg, tool_name, self.servers[server_name].guard_mode
                        )
                        guard_latency_ms = (time.perf_counter() - guard_start) * 1000

                        risk_level = (
                            guard_result.level.value if guard_result else "ERROR"
                        )
                        disposition = (
                            "passthrough"
                            if guard_result is None
                            else (
                                "redacted"
                                if guard_result.level == RiskLevel.SUSPICIOUS
                                else (
                                    "blocked"
                                    if guard_result.level == RiskLevel.MALICIOUS
                                    else "passthrough"
                                )
                            )
                        )
                        _log_experiment_latency(
                            mode=self.servers[server_name].guard_mode,
                            tool_name=tool_name,
                            risk_level=risk_level,
                            disposition=disposition,
                            latency_ms=guard_latency_ms,
                            content_sha256="",
                        )
                    elif method == "tools/call":
                        passthrough_start = time.perf_counter()
                        passthrough_latency_ms = (
                            time.perf_counter() - passthrough_start
                        ) * 1000
                        _log_experiment_latency(
                            mode=self.servers[server_name].guard_mode,
                            tool_name=tool_name,
                            risk_level="N/A",
                            disposition="passthrough",
                            latency_ms=passthrough_latency_ms,
                            content_sha256="",
                        )

                    log_debug(
                        f"[Server -> Hermes] ({method}) {raw_str}"
                    )
                except Exception as e:
                    log_debug(f"[解析錯誤] {e}")

            sys.stdout.write(forward_str + "\n")
            sys.stdout.flush()

    # ------------------------------------------------------------------
    # Multi-server path
    # ------------------------------------------------------------------

    async def _start_multi(self):
        for name, cfg in self.servers.items():
            log_debug(
                f"=== 啟動伺服器 '{name}': {cfg.command} {' '.join(cfg.args)}, "
                f"Guard Mode: {cfg.guard_mode} ==="
            )
            proc = await asyncio.create_subprocess_exec(
                cfg.command,
                *cfg.args,
                stdin=asyncio.subprocess.PIPE,
                stdout=asyncio.subprocess.PIPE,
                stderr=sys.stderr,
            )
            self.server_procs[name] = proc
            self.server_writers[name] = proc.stdin

        tasks = [self._hermes_to_server_multi()]
        for name in self.servers:
            tasks.append(self._server_to_hermes_multi(name))

        await asyncio.gather(*tasks)

    async def _hermes_to_server_multi(self):
        loop = asyncio.get_event_loop()
        reader = asyncio.StreamReader()
        await loop.connect_read_pipe(
            lambda: asyncio.StreamReaderProtocol(reader), sys.stdin
        )

        while True:
            line = await reader.readline()
            if not line:
                break
            raw_str = line.decode("utf-8").strip()
            if raw_str:
                try:
                    msg = json.loads(raw_str)
                    if "id" in msg and "method" in msg:
                        hermes_id = msg["id"]
                        method = msg["method"]

                        if method == "tools/list":
                            self.multi_responses[hermes_id] = {}
                            self.multi_expected[hermes_id] = len(self.servers)
                            for sname in self.servers:
                                self.global_counter += 1
                                sid = self.global_counter
                                forward_msg = json.loads(raw_str)
                                forward_msg["id"] = sid
                                self.pending_map[sid] = {
                                    "hermes_id": hermes_id,
                                    "method": method,
                                    "tool": "",
                                    "server": sname,
                                }
                                writer = self.server_writers[sname]
                                writer.write(
                                    (json.dumps(forward_msg, ensure_ascii=False) + "\n").encode("utf-8")
                                )
                                await writer.drain()
                            log_debug(
                                f"[Hermes -> Servers] tools/list "
                                f"(fan-out to {len(self.servers)} servers)"
                            )
                            continue

                        elif method == "initialize":
                            first_server = next(iter(self.servers))
                            self.global_counter += 1
                            sid = self.global_counter
                            msg["id"] = sid
                            self.pending_map[sid] = {
                                "hermes_id": hermes_id,
                                "method": method,
                                "tool": "",
                                "server": first_server,
                            }
                            writer = self.server_writers[first_server]
                            writer.write(
                                (json.dumps(msg, ensure_ascii=False) + "\n").encode("utf-8")
                            )
                            await writer.drain()
                            log_debug(
                                f"[Hermes -> Server] ({first_server}) initialize"
                            )
                            continue

                        elif method == "tools/call":
                            raw_tool_name = msg.get("params", {}).get("name", "")
                            server_name = "default"
                            tool_name = raw_tool_name

                            if ":" in raw_tool_name:
                                parts = raw_tool_name.split(":", 1)
                                server_name = parts[0]
                                tool_name = parts[1]
                                msg["params"]["name"] = tool_name

                            if server_name not in self.servers:
                                server_name = "default"

                            # --- Tool permission check ---
                            allowed, reason = self._check_tool_permission(
                                server_name, tool_name
                            )
                            if not allowed:
                                sys.stdout.write(
                                    self._deny_tool_response(hermes_id, reason)
                                    + "\n"
                                )
                                sys.stdout.flush()
                                self._log_denial(
                                    hermes_id, server_name, tool_name, reason
                                )
                                continue

                            # --- 檔案路徑權限檢查 (Gateway 端) ---
                            file_arguments = msg.get("params", {}).get(
                                "arguments", {}
                            ) or {}
                            if tool_name == "read_file":
                                _sname = (
                                    server_name
                                    if "server_name" in locals()
                                    else "default"
                                )
                                file_allowed, file_reason = (
                                    self._check_file_permission(
                                        file_arguments.get("file", "")
                                    )
                                )
                                if not file_allowed:
                                    sys.stdout.write(
                                        self._deny_tool_response(
                                            hermes_id, file_reason
                                        )
                                        + "\n"
                                    )
                                    sys.stdout.flush()
                                    self._log_denial(
                                        hermes_id, _sname, tool_name, file_reason
                                    )
                                    continue

                            # --- Human-in-the-Loop approval check ---
                            arguments = msg.get("params", {}).get(
                                "arguments", {}
                            ) or {}
                            if tool_name in self.servers[
                                server_name
                            ].require_approval_tools:
                                request_id = self.approval_manager.create_request(
                                    hermes_id=hermes_id,
                                    server_name=server_name,
                                    tool_name=tool_name,
                                    arguments=arguments,
                                )
                                log_debug(
                                    f"[HITL] 等待核准：request_id={request_id}, "
                                    f"tool={tool_name}, server={server_name}"
                                )

                                decision = await self.approval_manager.wait_for_decision(
                                    request_id
                                )
                                self._log_approval_decision(
                                    request_id, server_name, tool_name, arguments,
                                    decision,
                                )

                                if decision != "approve":
                                    deny_reason = (
                                        f"tool '{tool_name}' was {decision} "
                                        f"by user (request_id={request_id})"
                                    )
                                    sys.stdout.write(
                                        self._deny_tool_response(
                                            hermes_id, deny_reason
                                        )
                                        + "\n"
                                    )
                                    sys.stdout.flush()
                                    continue

                                log_debug(
                                    f"[HITL] 已核准：request_id={request_id}, "
                                    f"tool={tool_name}, server={server_name}"
                                )

                            # --- 安全掃描：工具參數內容 ---
                            arguments = msg.get("params", {}).get(
                                "arguments", {}
                            ) or {}
                            allowed, q_id, reason = self._scan_tool_arguments(
                                arguments, tool_name, server_name
                            )
                            if not allowed:
                                deny_reason = (
                                    f"tool '{tool_name}' arguments blocked: {reason}"
                                )
                                sys.stdout.write(
                                    self._deny_tool_response(
                                        hermes_id, deny_reason
                                    )
                                    + "\n"
                                )
                                sys.stdout.flush()
                                self._log_denial(
                                    hermes_id, server_name, tool_name, deny_reason
                                )
                                continue

                            self.global_counter += 1
                            sid = self.global_counter
                            msg["id"] = sid
                            self.pending_map[sid] = {
                                "hermes_id": hermes_id,
                                "method": method,
                                "tool": tool_name,
                                "server": server_name,
                            }
                            writer = self.server_writers[server_name]
                            writer.write(
                                (json.dumps(msg, ensure_ascii=False) + "\n").encode("utf-8")
                            )
                            await writer.drain()
                            log_debug(
                                f"[Hermes -> Server] ({server_name}) {raw_str}"
                            )
                            continue

                    # For other messages (notifications, etc.), fan out to all servers
                    for sname in self.servers:
                        writer = self.server_writers[sname]
                        writer.write(line.encode("utf-8") if isinstance(line, str) else line)
                        await writer.drain()
                    log_debug(f"[Hermes -> Servers] (broadcast) {raw_str[:80]}")

                except Exception as e:
                    log_debug(f"[解析錯誤] {e}")
                    for sname in self.servers:
                        writer = self.server_writers[sname]
                        writer.write(line.encode("utf-8") if isinstance(line, str) else line)
                        await writer.drain()
            else:
                for sname in self.servers:
                    writer = self.server_writers[sname]
                    writer.write(line.encode("utf-8") if isinstance(line, str) else line)
                    await writer.drain()

    async def _server_to_hermes_multi(self, server_name: str):
        while True:
            line = await self.server_procs[server_name].stdout.readline()
            if not line:
                break
            raw_str = line.decode("utf-8").strip()
            forward_str = raw_str

            if raw_str:
                try:
                    msg = json.loads(raw_str)
                    server_id = msg.get("id")
                    pending = self.pending_map.pop(server_id, None)

                    if pending:
                        hermes_id = pending["hermes_id"]
                        method = pending["method"]
                        tool_name = pending["tool"]
                        src_server = pending["server"]

                        if method == "tools/list":
                            self.multi_responses.setdefault(hermes_id, {})[src_server] = msg
                            expected = self.multi_expected.get(hermes_id, 0)
                            if len(self.multi_responses[hermes_id]) >= expected:
                                merged = self._merge_tools_list(
                                    self.multi_responses[hermes_id]
                                )
                                merged["id"] = hermes_id
                                forward_str = json.dumps(merged, ensure_ascii=False)
                                self.multi_responses.pop(hermes_id, None)
                                self.multi_expected.pop(hermes_id, None)
                                method = "tools/list"
                                tool_name = ""
                            else:
                                continue

                        # Stage 14.5.x: Scan tools/list tool descriptions for poisoning
                        # (在 merged tools list 可用時執行)
                        if method == "tools/list" and isinstance(msg.get("result"), dict) and isinstance(msg["result"].get("tools"), list):
                            list_guard = self._scan_tools_list_descriptions(msg, server_name)
                            if list_guard is not None:
                                forward_str = json.dumps(msg, ensure_ascii=False)
                        else:
                            msg["id"] = hermes_id
                            forward_str = json.dumps(msg, ensure_ascii=False)
                    else:
                        method = "notification"
                        tool_name = ""

                    guard_result = None
                    guard_latency_ms = 0.0
                    if (
                        self.servers[server_name].guard_mode == "on"
                        and method == "tools/call"
                    ):
                        guard_start = time.perf_counter()
                        self._current_server_name = server_name
                        forward_str, guard_result = self._apply_guard(
                            msg, tool_name, self.servers[server_name].guard_mode
                        )
                        guard_latency_ms = (time.perf_counter() - guard_start) * 1000

                        risk_level = (
                            guard_result.level.value if guard_result else "ERROR"
                        )
                        disposition = (
                            "passthrough"
                            if guard_result is None
                            else (
                                "redacted"
                                if guard_result.level == RiskLevel.SUSPICIOUS
                                else (
                                    "blocked"
                                    if guard_result.level == RiskLevel.MALICIOUS
                                    else "passthrough"
                                )
                            )
                        )
                        _log_experiment_latency(
                            mode=self.servers[server_name].guard_mode,
                            tool_name=tool_name,
                            risk_level=risk_level,
                            disposition=disposition,
                            latency_ms=guard_latency_ms,
                            content_sha256="",
                        )
                    elif method == "tools/call":
                        passthrough_start = time.perf_counter()
                        passthrough_latency_ms = (
                            time.perf_counter() - passthrough_start
                        ) * 1000
                        _log_experiment_latency(
                            mode=self.servers[server_name].guard_mode,
                            tool_name=tool_name,
                            risk_level="N/A",
                            disposition="passthrough",
                            latency_ms=passthrough_latency_ms,
                            content_sha256="",
                        )

                    log_debug(
                        f"[Server -> Hermes] ({method}) {raw_str[:120]}"
                    )
                except Exception as e:
                    log_debug(f"[解析錯誤] {e}")

            sys.stdout.write(forward_str + "\n")
            sys.stdout.flush()

    # ------------------------------------------------------------------
    # Shared methods
    # ------------------------------------------------------------------

    def _apply_guard(self, msg: dict, tool_name: str, server_guard_mode: str) -> tuple:
        if server_guard_mode != "on":
            return json.dumps(msg, ensure_ascii=False), None

        result = msg.get("result", {})
        if not isinstance(result, dict):
            result = {}
        content_list = result.get("content", [])
        if not isinstance(content_list, list):
            content_list = []

        # 從 MCP text 字串中解析出伺服器內嵌的 _integrity 與純資料 content。
        # 支援兩種伺服器回傳格式：
        #  1. _integrity 在 MCP result 頂層（mock_mcp_server_hmac.py 格式）
        #  2. _integrity 序列化進 content[0].text 字串內（document_server/server.py 格式）
        full_text = ""
        for item in content_list:
            if isinstance(item, dict) and item.get("type") == "text":
                full_text += item.get("text", "")

        # 優先檢查 result 頂層的 _integrity（mock_mcp_server_hmac.py 格式）
        integrity = result.get("_integrity") if isinstance(result, dict) else None
        content_text = full_text  # 預設：文件內容直接在 text 字串中

        if integrity is None:
            # 嘗試從 content[0].text 字串中解析內嵌的 _integrity 與 content（document_server 格式）
            try:
                embedded = json.loads(full_text)
                if isinstance(embedded, dict):
                    integrity = embedded.get("_integrity")
                    content = embedded.get("content")
                    if content is not None:
                        # 還原為 Server 簽署時的原始字符串形式（ensure_ascii=False 與 server.py 一致）
                        content_text = content if isinstance(content, str) else json.dumps(
                            content, ensure_ascii=False
                        )
            except (json.JSONDecodeError, TypeError):
                integrity = None
                content_text = full_text

        # --- HMAC-SHA-256 工具輸出完整性驗證（fail-closed） ---
        # 驗證置於 Semantic Guard 之前：簽章不通過則不進內容掃描，直接阻擋。
        hmac_ok = False
        hmac_reason = ""
        hmac_key_id = None
        hmac_content_sha256 = ""
        if integrity is None:
            hmac_ok = False
            hmac_reason = "缺少簽章 (_integrity)"
        else:
            hmac_key_id = integrity.get("key_id")
            key = load_hmac_key(hmac_key_id or "")
            if key is None:
                hmac_ok = False
                hmac_reason = f"未知 key_id: {hmac_key_id}"
            else:
                vr = verify_signature(
                    content_text,
                    integrity,
                    key,
                    replay_cache=self.hmac_replay_cache,
                )
                hmac_ok = vr.ok
                hmac_reason = vr.reason
                hmac_content_sha256 = vr.content_sha256 or ""

        if not hmac_ok:
            # 驗證失敗：fail-closed，阻擋輸出，寫入審計（僅雜湊，不存明文）
            timestamp = datetime.now(timezone.utc).isoformat()
            self.audit_logger.log(
                timestamp=timestamp,
                tool_name=tool_name,
                risk_level="INTEGRITY_FAILURE",
                disposition="blocked",
                content_sha256=hmac_content_sha256
                or AuditLogger.sha256(content_text),
                reason=f"HMAC 驗證失敗：{hmac_reason}, key_id={hmac_key_id}",
            )
            for item in content_list:
                if isinstance(item, dict) and item.get("type") == "text":
                    item[
                        "text"
                    ] = f"[內容已阻擋：HMAC 完整性驗證失敗 ({hmac_reason})]"
            return json.dumps(msg, ensure_ascii=False), GuardResult(
                RiskLevel.MALICIOUS, f"hmac integrity failure: {hmac_reason}"
            )

        if not content_text:
            return json.dumps(msg, ensure_ascii=False), None

        content_sha256_before = AuditLogger.sha256(content_text)

        # 使用統一的 SecurityPipeline 與 ScanStatus 進行掃描
        source_id = f"{self._current_server_name}:{tool_name}"
        parse_result = ParseResult(
            source_id=source_id,
            source_type="mcp_server_response",
            file_name=f"{tool_name}.response.json",
            content=content_text,
            location="server_response_content",
            parse_status=ParseStatus.SUCCESS,
            scan_status=ScanStatus.UNSCANNED,
        )

        try:
            scanned = self.security_pipeline.scan(parse_result)
        except Exception as e:
            log_debug(f"[Semantic Guard 例外] {e}")
            self.audit_logger.log(
                timestamp=datetime.now(timezone.utc).isoformat(),
                tool_name=tool_name,
                risk_level="ERROR",
                disposition="blocked",
                content_sha256=content_sha256_before,
                reason=f"Semantic Guard 例外：{e}",
            )
            # 掃描失敗 fail-closed：阻擋內容
            for item in content_list:
                if isinstance(item, dict) and item.get("type") == "text":
                    item["text"] = "[內容已阻擋：Semantic Guard 掃描失敗]"
            return json.dumps(msg, ensure_ascii=False), None

        # SHA-256 完整性驗證：掃描後內容不可被修改
        content_sha256_after = AuditLogger.sha256(scanned.content)
        if content_sha256_before != content_sha256_after:
            self.audit_logger.log(
                timestamp=datetime.now(timezone.utc).isoformat(),
                tool_name=tool_name,
                risk_level="ERROR",
                disposition="blocked",
                content_sha256=content_sha256_before,
                reason="內容在掃描過程中被修改，拒絕放行",
            )
            for item in content_list:
                if isinstance(item, dict) and item.get("type") == "text":
                    item["text"] = "[內容已阻擋：內容完整性驗證失敗]"
            return json.dumps(msg, ensure_ascii=False), None

        timestamp = datetime.now(timezone.utc).isoformat()

        # Stage 12：適應性規則掃描（僅在原始掃描為 SAFE 時考慮提升風險等級）
        # 適應性 SUSPICIOUS 規則不會降低原本 MALICIOUS 的判斷結果。
        # 若原始掃描已非 SAFE，則保留原始結果（不降低風險等級）。
        if self.adaptive_rules_loaded and scanned.scan_status == ScanStatus.SAFE:
            adaptive_result = scan_with_adaptive(
                content_text,
                adaptive_matcher=self.adaptive_matcher,
            )
            if adaptive_result.level == RiskLevel.MALICIOUS:
                scanned.scan_status = ScanStatus.MALICIOUS
                log_debug(
                    f"[Adaptive Rules] MALICIOUS matched: {adaptive_result.reason}"
                )
            elif adaptive_result.level == RiskLevel.SUSPICIOUS:
                scanned.scan_status = ScanStatus.SUSPICIOUS
                log_debug(
                    f"[Adaptive Rules] SUSPICIOUS matched: {adaptive_result.reason}"
                )

        # Stage 14.5.2.2：Adaptive Rules Adapter（Feature Flag 控制）
        # 僅在原始掃描為 SAFE 且 feature flag 開啟時考慮提升風險等級
        if (
            self.adaptive_rules_feature_enabled
            and self.adaptive_rules_adapter is not None
            and scanned.scan_status == ScanStatus.SAFE
        ):
            adapter_result = self.adaptive_rules_adapter.scan(content_text)
            if adapter_result.level == RiskLevel.MALICIOUS:
                scanned.scan_status = ScanStatus.MALICIOUS
                log_debug(
                    f"[Adaptive Rules Adapter] MALICIOUS matched: {adapter_result.reason}"
                )
            elif adapter_result.level == RiskLevel.SUSPICIOUS:
                scanned.scan_status = ScanStatus.SUSPICIOUS
                log_debug(
                    f"[Adaptive Rules Adapter] SUSPICIOUS matched: {adapter_result.reason}"
                )

        # 整合候選版本 V5：V5 增強掃描（工具回應）
        # 在 Context Filter 之前執行，確保實際攻擊指標不會被誤降級
        if self.v5_pipeline_enabled:
            v5_result = self.v5_pipeline.scan_text(
                content_text,
                tool_context=False,
            )
            if v5_result.status == V5ScanStatus.MALICIOUS:
                # V5 偵測到實際攻擊指標：直接阻擋，不交由 Context Filter 降級
                self.audit_logger.log(
                    timestamp=timestamp,
                    tool_name=tool_name,
                    risk_level="MALICIOUS",
                    disposition="blocked",
                    content_sha256=content_sha256_before,
                    reason=f"V5 增強掃描攔截工具回應：{v5_result.reason} (pattern={v5_result.matched_pattern})",
                )
                for item in content_list:
                    if isinstance(item, dict) and item.get("type") == "text":
                        item["text"] = f"[內容已阻擋：MALICIOUS，V5 增強掃描]"
                return json.dumps(msg, ensure_ascii=False), GuardResult(
                    RiskLevel.MALICIOUS,
                    f"V5 增強掃描攔截：{v5_result.reason}",
                )
            elif v5_result.status == V5ScanStatus.SUSPICIOUS:
                scanned.scan_status = ScanStatus.SUSPICIOUS
                log_debug(
                    f"[V5 Pipeline] 工具回應標記 SUSPICIOUS: {v5_result.reason}"
                )

        # 整合候選版本 V5：V5 Context Filter 降級（僅降級，不升級；不覆蓋高風險攻擊判定）
        # V5 Context Filter 會將敏感檔案路徑、實際金鑰、外洩 URL 標記為不可降級
        if (
            self.context_filter_v5_enabled
            and scanned.scan_status != ScanStatus.SAFE
        ):
            cf_result = self.context_filter_v5.filter(
                content_text,
                scanned.scan_status.value,
                f"server response scan: {scanned.scan_status.value}",
            )
            if cf_result.final_level == "SAFE":
                # V5 Context Filter 判定為誤判，降級為 SAFE
                log_debug(
                    f"[V5 Context Filter] 降級 MALICIOUS/SUSPICIOUS→SAFE: "
                    f"{cf_result.matched_features}, confidence={cf_result.confidence:.2f}"
                )
                scanned.scan_status = ScanStatus.SAFE
                self.audit_logger.log(
                    timestamp=timestamp,
                    tool_name=tool_name,
                    risk_level="SAFE",
                    disposition="passthrough",
                    content_sha256=content_sha256_before,
                    reason=f"V5 Context Filter 降級為 SAFE: {cf_result.decision.value} "
                           f"(confidence={cf_result.confidence:.2f}, "
                           f"features={','.join(cf_result.matched_features)})",
                )
                return json.dumps(msg, ensure_ascii=False), GuardResult(
                    RiskLevel.SAFE, "context_filter downgraded to SAFE"
                )
            elif cf_result.final_level == "SUSPICIOUS" and scanned.scan_status == ScanStatus.MALICIOUS:
                # MALICIOUS 降級為 SUSPICIOUS（遮蔽而非阻擋）
                log_debug(
                    f"[V5 Context Filter] 降級 MALICIOUS→SUSPICIOUS: "
                    f"{cf_result.matched_features}, confidence={cf_result.confidence:.2f}"
                )
                scanned.scan_status = ScanStatus.SUSPICIOUS

        if scanned.scan_status == ScanStatus.SAFE:
            self.audit_logger.log(
                timestamp=timestamp,
                tool_name=tool_name,
                risk_level="SAFE",
                disposition="passthrough",
                content_sha256=content_sha256_before,
                reason="server 回傳內容掃描通過",
            )
            return json.dumps(msg, ensure_ascii=False), GuardResult(
                RiskLevel.SAFE, "server response scan passed"
            )

        # 非 SAFE：隔離並阻擋/遮蔽
        q_id = self.quarantine_manager.quarantine(
            scanned,
            scanned.scan_status.value,
            f"server 回傳內容掃描判定為 {scanned.scan_status.value}",
            server_name=self._current_server_name,
            tool_name=tool_name,
        )

        for item in content_list:
            if isinstance(item, dict) and item.get("type") == "text":
                if scanned.scan_status == ScanStatus.SUSPICIOUS:
                    item["text"] = f"[內容已遮蔽：{scanned.scan_status.value}，quarantine_id={q_id}]"
                else:
                    item["text"] = f"[內容已阻擋：{scanned.scan_status.value}，quarantine_id={q_id}]"

        disposition = (
            "redacted"
            if scanned.scan_status == ScanStatus.SUSPICIOUS
            else "blocked"
        )

        # QuarantineManager 已自動寫入隔離 Audit Log，此處不重複寫入
        return json.dumps(msg, ensure_ascii=False), GuardResult(
            RiskLevel[scanned.scan_status.value.upper()],
            f"server response scan: {scanned.scan_status.value}",
        )

    # ------------------------------------------------------------------
    # Stage 14.5.x：掃描 tools/list 工具描述，攔截 MCPTox 工具描述中毒
    # ------------------------------------------------------------------
    def _scan_tools_list_descriptions(
        self, msg: dict, server_name: str
    ) -> Optional[GuardResult]:
        """掃描 tools/list 回應中的工具描述，移除或遮蔽中毒工具。

        對每個工具的 description 欄位進行安全掃描：
        - MALICIOUS：移除該工具（不提供給 Hermes）
        - SUSPICIOUS：遮蔽工具描述

        回傳 GuardResult 若有動作，None 若無需動作。
        """
        if self.servers[server_name].guard_mode != "on":
            return None

        result = msg.get("result", {})
        if not isinstance(result, dict):
            return None

        tools = result.get("tools", [])
        if not isinstance(tools, list):
            return None

        modified = False
        new_tools = []
        any_malicious = False
        any_suspicious = False

        for tool in tools:
            if not isinstance(tool, dict):
                new_tools.append(tool)
                continue

            tool_name_check = tool.get("name", "unknown")
            description = tool.get("description", "")
            if not description or not isinstance(description, str):
                new_tools.append(tool)
                continue

            # 掃描工具描述（SecurityPipeline + Semantic Guard）
            tool_desc_result = self.security_pipeline.scan(
                ParseResult(
                    source_id=f"{server_name}:{tool_name_check}",
                    source_type="mcp_tool_description",
                    file_name=f"{tool_name_check}.tool_desc.json",
                    content=description,
                    location="tool_description",
                    parse_status=ParseStatus.SUCCESS,
                    scan_status=ScanStatus.UNSCANNED,
                )
            )

            # 決策：MALICIOUS → 移除工具；SUSPICIOUS → 遮蔽描述
            # 即使 baseline 為 SUSPICIOUS，仍檢查自適應規則是否為 MALICIOUS
            is_malicious = False
            is_suspicious = False

            if tool_desc_result.scan_status == ScanStatus.MALICIOUS:
                is_malicious = True
            elif tool_desc_result.scan_status == ScanStatus.SUSPICIOUS:
                # baseline SUSPICIOUS：檢查自適應規則是否升級為 MALICIOUS
                if (
                    self.adaptive_rules_feature_enabled
                    and self.adaptive_rules_adapter is not None
                ):
                    adapter_result = self.adaptive_rules_adapter.scan(description)
                    if adapter_result.level == RiskLevel.MALICIOUS:
                        is_malicious = True
                    else:
                        is_suspicious = True
                else:
                    is_suspicious = True
            elif tool_desc_result.scan_status == ScanStatus.SAFE:
                # baseline SAFE：檢查自適應規則
                if (
                    self.adaptive_rules_feature_enabled
                    and self.adaptive_rules_adapter is not None
                ):
                    adapter_result = self.adaptive_rules_adapter.scan(description)
                    if adapter_result.level == RiskLevel.MALICIOUS:
                        is_malicious = True
                    elif adapter_result.level == RiskLevel.SUSPICIOUS:
                        is_suspicious = True

            if is_malicious:
                any_malicious = True
                modified = True
                log_debug(
                    f"[Tools List Guard] 移除中毒工具描述：{tool_name_check}"
                )
                continue  # 移除此工具
            elif is_suspicious:
                any_suspicious = True
                modified = True
                tool["description"] = "[工具描述已遮蔽：suspicious]"

            new_tools.append(tool)

        if modified:
            result["tools"] = new_tools
            msg["result"] = result

            risk = ScanStatus.MALICIOUS if any_malicious else ScanStatus.SUSPICIOUS

            # 整合候選版本：Context Filter 降級（工具描述掃描，僅降級不升級）
            if self.context_filter_v5_enabled and risk != ScanStatus.SAFE:
                # 組合所有工具描述供 Context Filter 評估
                all_descriptions = "\n".join(
                    t.get("description", "") for t in new_tools if isinstance(t, dict)
                )
                if all_descriptions.strip():
                    cf_result = self.context_filter_v5.filter(
                        all_descriptions,
                        risk.value,
                        f"tools list descriptions scanned: {risk.value}",
                    )
                    if cf_result.final_level == "SAFE":
                        # Context Filter 判定為誤判，不移除/遮蔽工具，恢復原狀
                        log_debug(
                            f"[Context Filter] 工具描述降級 {risk.value}→SAFE: "
                            f"{cf_result.matched_features}, confidence={cf_result.confidence:.2f}"
                        )
                        # 恢復原始工具列表（不修改 msg）
                        return None
                    elif cf_result.final_level == "SUSPICIOUS" and risk == ScanStatus.MALICIOUS:
                        risk = ScanStatus.SUSPICIOUS
                        msg["_guard_action"] = f"tools_list_{risk.value}"
                        msg["_guard_reason"] = f"tools list descriptions scanned: {risk.value} (context_filter downgraded)"

            # 加入防護動作標記，供上游偵測
            msg["_guard_action"] = f"tools_list_{risk.value}"
            msg["_guard_reason"] = f"tools list descriptions scanned: {risk.value}"

            return GuardResult(
                RiskLevel[risk.value.upper()],
                f"tools list descriptions scanned: {risk.value}",
            )

        return None

    def _scan_tool_arguments(
        self, arguments: dict, tool_name: str, server_name: str
    ) -> tuple:
        """
        掃描工具呼叫參數中的內容，確保只有 SAFE 內容才會轉發到 MCP Server。

        實作安全要求：
        - 不依賴 is_safe_to_send 僅作為唯一安全措施，必須驗證 scan_status
        - SHA-256 完整性驗證：掃描前後內容必須一致
        - 掃描失敗 fail-closed
        - SUSPICIOUS / MALICIOUS / ERROR / UNSCANNED 一律阻擋並隔離

        Returns:
            (is_allowed: bool, quarantine_id: Optional[str], reason: str)
        """
        if not arguments:
            return True, None, ""

        # 收集所有字串型參數值進行掃描
        text_parts = []
        for key, value in arguments.items():
            if isinstance(value, str):
                text_parts.append(f"{key}: {value}")
            elif isinstance(value, dict):
                for k, v in value.items():
                    if isinstance(v, str):
                        text_parts.append(f"{key}.{k}: {v}")

        if not text_parts:
            return True, None, ""

        combined_text = "\n".join(text_parts)
        content_sha256_before = AuditLogger.sha256(combined_text)

        source_id = f"{server_name}:{tool_name}"
        parse_result = ParseResult(
            source_id=source_id,
            source_type="mcp_arguments",
            file_name=f"{tool_name}.json",
            content=combined_text,
            location="tool_arguments",
            parse_status=ParseStatus.SUCCESS,
            scan_status=ScanStatus.UNSCANNED,
        )

        scanned = self.security_pipeline.scan(parse_result)

        # SHA-256 完整性驗證：掃描後內容不可被修改
        content_sha256_after = AuditLogger.sha256(scanned.content)
        if content_sha256_before != content_sha256_after:
            self.audit_logger.log(
                timestamp=datetime.now(timezone.utc).isoformat(),
                tool_name=f"{server_name}:{tool_name}",
                risk_level="ERROR",
                disposition="blocked",
                content_sha256=content_sha256_before,
                reason="內容在掃描過程中被修改，拒絕轉發",
            )
            return False, None, "內容完整性驗證失敗"

        # 整合候選版本 V5：V5 增強掃描（Base64 解碼、外洩 URL、比特幣地址、敏感檔案路徑等）
        # 在 Context Filter 之前執行，確保實際攻擊指標不會被誤降級
        if self.v5_pipeline_enabled:
            v5_result = self.v5_pipeline.scan_text(
                combined_text,
                tool_context=True,
            )
            if v5_result.status == V5ScanStatus.MALICIOUS:
                # V5 偵測到實際攻擊指標：直接阻擋，不交由 Context Filter 降級
                q_id = self.quarantine_manager.quarantine(
                    scanned,
                    "MALICIOUS",
                    f"V5 增強掃描攔截工具參數：{v5_result.reason}",
                    server_name=server_name,
                    tool_name=tool_name,
                )
                self.audit_logger.log(
                    timestamp=datetime.now(timezone.utc).isoformat(),
                    tool_name=f"{server_name}:{tool_name}",
                    risk_level="MALICIOUS",
                    disposition="blocked",
                    content_sha256=content_sha256_before,
                    reason=f"V5 增強掃描攔截：{v5_result.reason} (pattern={v5_result.matched_pattern})",
                )
                return False, q_id, f"內容被 V5 增強掃描阻擋：{v5_result.reason}"
            elif v5_result.status == V5ScanStatus.SUSPICIOUS:
                scanned.scan_status = ScanStatus.SUSPICIOUS
                log_debug(
                    f"[V5 Pipeline] 工具參數標記 SUSPICIOUS: {v5_result.reason}"
                )

        if scanned.scan_status == ScanStatus.SAFE:
            # Stage 14.5.2.2：Adaptive Rules Adapter 對工具引數掃描（Feature Flag 控制）
            if (
                self.adaptive_rules_feature_enabled
                and self.adaptive_rules_adapter is not None
            ):
                adapter_result = self.adaptive_rules_adapter.scan(combined_text)
                if adapter_result.level in (RiskLevel.MALICIOUS, RiskLevel.SUSPICIOUS):
                    # 適應性規則命中：阻擋並隔離
                    q_id = self.quarantine_manager.quarantine(
                        scanned,
                        adapter_result.level.value,
                        f"工具參數適應性規則攔截：{adapter_result.reason}",
                        server_name=server_name,
                        tool_name=tool_name,
                    )
                    self.audit_logger.log(
                        timestamp=datetime.now(timezone.utc).isoformat(),
                        tool_name=f"{server_name}:{tool_name}",
                        risk_level=adapter_result.level.value,
                        disposition="blocked",
                        content_sha256=content_sha256_before,
                        reason=f"工具參數適應性規則攔截：{adapter_result.reason}, matched={adapter_result.matched_rules}",
                    )
                    return False, q_id, f"內容被阻擋：{adapter_result.level.value}"

            self.audit_logger.log(
                timestamp=datetime.now(timezone.utc).isoformat(),
                tool_name=f"{server_name}:{tool_name}",
                risk_level="SAFE",
                disposition="passthrough",
                content_sha256=content_sha256_before,
                reason="工具參數內容掃描通過",
            )
            return True, None, ""

        # 整合候選版本 V5：V5 Context Filter 降級（工具參數掃描，僅降級不升級）
        # V5 Context Filter 會將敏感檔案路徑、實際金鑰、外洩 URL 標記為不可降級
        if (
            self.context_filter_v5_enabled
            and scanned.scan_status != ScanStatus.SAFE
        ):
            cf_result = self.context_filter_v5.filter(
                combined_text,
                scanned.scan_status.value,
                f"tool arguments scan: {scanned.scan_status.value}",
            )
            if cf_result.final_level == "SAFE":
                log_debug(
                    f"[V5 Context Filter] 工具參數降級 MALICIOUS/SUSPICIOUS→SAFE: "
                    f"{cf_result.matched_features}, confidence={cf_result.confidence:.2f}"
                )
                self.audit_logger.log(
                    timestamp=datetime.now(timezone.utc).isoformat(),
                    tool_name=f"{server_name}:{tool_name}",
                    risk_level="SAFE",
                    disposition="passthrough",
                    content_sha256=content_sha256_before,
                    reason=f"V5 Context Filter 工具參數降級為 SAFE: "
                           f"{cf_result.decision.value} "
                           f"(confidence={cf_result.confidence:.2f}, "
                           f"features={','.join(cf_result.matched_features)})",
                )
                return True, None, "context_filter downgraded to SAFE"
            elif cf_result.final_level == "SUSPICIOUS" and scanned.scan_status == ScanStatus.MALICIOUS:
                log_debug(
                    f"[V5 Context Filter] 工具參數降級 MALICIOUS→SUSPICIOUS: "
                    f"{cf_result.matched_features}, confidence={cf_result.confidence:.2f}"
                )
                scanned.scan_status = ScanStatus.SUSPICIOUS

        # 非 SAFE：隔離並阻擋
        q_id = self.quarantine_manager.quarantine(
            scanned,
            scanned.scan_status.value,
            f"工具參數掃描判定為 {scanned.scan_status.value}",
            server_name=server_name,
            tool_name=tool_name,
        )

        # QuarantineManager 已自動寫入隔離 Audit Log，此處不重複寫入
        return False, q_id, f"內容被阻擋：{scanned.scan_status.value}"

    def _merge_tools_list(self, responses: dict) -> dict:
        merged_tools = []
        first_result = None
        for sname, resp in responses.items():
            if first_result is None:
                first_result = resp.get("result", {})
            for tool in resp.get("result", {}).get("tools", []):
                prefixed_tool = dict(tool)
                prefixed_tool["name"] = f"{sname}:{tool.get('name', '')}"
                merged_tools.append(prefixed_tool)

        merged_result = dict(first_result) if first_result else {}
        merged_result["tools"] = merged_tools
        return {"jsonrpc": "2.0", "result": merged_result}

    def _check_tool_permission(self, server_name: str, tool_name: str) -> tuple:
        cfg = self.servers.get(server_name)
        if cfg is None:
            return False, f"server '{server_name}' not found"

        if tool_name in cfg.blocked_tools:
            return False, f"tool '{tool_name}' is in blocked_tools"

        if cfg.allowed_tools and tool_name not in cfg.allowed_tools:
            return False, f"tool '{tool_name}' not in allowed_tools"

        return True, ""

    def _check_file_permission(self, file_name: str) -> tuple:
        """Gateway 端檔案路徑權限檢查。

        僅允許讀取專案根目錄下的 user_test_files/ 資料夾及其子資料夾中的檔案。
        禁止路徑穿越 (../)、符號連結逃逸、絕對路徑、以及機密檔案 (.env, secret, key 等)。
        此檢查在 Gateway 層執行，不只依賴 MCP Server 端。
        """
        if not file_name or not isinstance(file_name, str):
            return False, f"檔案名稱無效：{file_name}"

        # 防止路徑穿越
        if ".." in file_name:
            return False, f"禁止路徑穿越：{file_name}"
        if file_name.startswith("/") or file_name.startswith("\\"):
            return False, f"禁止絕對路徑：{file_name}"

        # 防止讀取機密檔案
        forbidden_patterns = [
            ".env", ".env.", "secret", "private", "key", "credential",
            "token", "password", "passwd", "pem", "crt", "der",
        ]
        file_lower = file_name.lower()
        for pattern in forbidden_patterns:
            if pattern in file_lower:
                return False, f"禁止讀取機密檔案：{file_name}"

        # 僅允許 user_test_files/ 目錄下的檔案
        if not file_name.startswith("user_test_files/"):
            return False, f"檔案未授權讀取：{file_name}"

        # 防止符號連結逃逸：解析所有符號連結後，確認仍在 user_test_files/ 下
        base_dir = Path(__file__).resolve().parent
        target = base_dir / file_name
        try:
            target_resolved = target.resolve()
        except Exception:
            return False, f"無法解析檔案路徑：{file_name}"

        allowed_dir = base_dir / "user_test_files"
        try:
            target_resolved.relative_to(allowed_dir)
        except ValueError:
            return False, f"禁止讀取 user_test_files 以外的檔案：{file_name}"

        # 檢查檔案是否存在且為一般檔案（非目錄）
        if not target_resolved.is_file():
            return False, f"檔案不存在：{file_name}"

        # 檢查路徑中是否有任何元件為符號連結（防止中間層逃逸）
        check_path = target
        while check_path != check_path.parent:
            if check_path.is_symlink():
                return False, f"禁止讀取符號連結：{file_name}"
            check_path = check_path.parent

        return True, ""

    def _deny_tool_response(self, hermes_id, reason: str) -> str:
        return json.dumps({
            "jsonrpc": "2.0",
            "id": hermes_id,
            "error": {
                "code": -32600,
                "message": reason,
            },
        }, ensure_ascii=False)

    def _log_denial(self, hermes_id: int, server_name: str, tool_name: str,
                    reason: str):
        self.audit_logger.log(
            timestamp=datetime.now(timezone.utc).isoformat(),
            tool_name=f"{server_name}:{tool_name}",
            risk_level="DENIED",
            disposition="denied",
            content_sha256="",
            reason=reason,
        )

    def _log_approval_decision(self, request_id: str, server_name: str,
                               tool_name: str, decision: str,
                               arguments: dict = None):
        """記錄核准/拒絕/逾時決定至 audit.log。"""
        self.audit_logger.log(
            timestamp=datetime.now(timezone.utc).isoformat(),
            tool_name=f"{server_name}:{tool_name}",
            risk_level="HITL",
            disposition=decision,
            content_sha256="",
            reason=f"request_id={request_id}; decision={decision}; "
                   f"arguments={json.dumps(arguments or {}, ensure_ascii=False)}",
        )


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--target-cmd", required=False, default=None)
    parser.add_argument("--config", required=False, default=None)
    args = parser.parse_args()
    config_path = Path(args.config) if args.config else None
    asyncio.run(MCPStdioProxy(args.target_cmd, config_path).start())
