#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Sandbox HMAC-SHA-256 工具輸出完整性驗證（獨立於正式 hmac_integrity.py）。
共享金鑰僅透過環境變數注入，不寫死於程式碼。
"""

from __future__ import annotations

import hashlib
import hmac
import os
import time
import uuid
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Optional

TIMESTAMP_TOLERANCE_SECONDS = 300
NONCE_TTL_SECONDS = 300


@dataclass
class VerifyResult:
    ok: bool
    reason: str
    key_id: Optional[str] = None
    content_sha256: Optional[str] = None


class ReplayCache:
    """短期 nonce 快取，防止重放攻擊。"""

    def __init__(self, ttl_seconds: int = NONCE_TTL_SECONDS):
        self.ttl_seconds = ttl_seconds
        self._nonces: dict[str, float] = {}

    def _cleanup(self) -> None:
        now = time.time()
        for k in [k for k, v in self._nonces.items() if now - v > self.ttl_seconds]:
            del self._nonces[k]

    def record(self, nonce: str) -> bool:
        self._cleanup()
        now = time.time()
        if nonce in self._nonces:
            return False
        self._nonces[nonce] = now
        return True


def load_hmac_key(key_id: str) -> Optional[bytes]:
    """從環境變數讀取共享金鑰：MCP_HMAC_KEY_<KEY_ID> > MCP_HMAC_SECRET > MCP_HMAC_KEY。"""
    env_var_direct = f"MCP_HMAC_KEY_{key_id.upper()}"
    for var in (env_var_direct, "MCP_HMAC_SECRET", "MCP_HMAC_KEY"):
        value = os.environ.get(var)
        if value:
            return value.encode("utf-8")
    return None


def build_hmac_input(content_text: str, key_id: str, timestamp: str, nonce: str) -> str:
    return (
        f"content={content_text}"
        f"|key_id={key_id}"
        f"|timestamp={timestamp}"
        f"|nonce={nonce}"
    )


def compute_hmac(content_text: str, key_id: str, timestamp: str, nonce: str, key: bytes) -> str:
    msg = build_hmac_input(content_text, key_id, timestamp, nonce).encode("utf-8")
    return hmac.new(key, msg, hashlib.sha256).hexdigest()


def generate_signature(content_text: str, key: bytes, key_id: str = "default") -> dict[str, Any]:
    timestamp = datetime.now(timezone.utc).isoformat()
    nonce = uuid.uuid4().hex
    hmac_value = compute_hmac(content_text, key_id, timestamp, nonce, key)
    return {
        "algorithm": "HMAC-SHA-256",
        "key_id": key_id,
        "timestamp": timestamp,
        "nonce": nonce,
        "hmac_sha256": hmac_value,
    }


def verify_signature(content_text, integrity, key, replay_cache=None) -> VerifyResult:
    key_id = integrity.get("key_id")
    timestamp = integrity.get("timestamp")
    nonce = integrity.get("nonce")
    hmac_value = integrity.get("hmac_sha256")
    if not key_id:
        return VerifyResult(False, "missing key_id")
    if not timestamp:
        return VerifyResult(False, "missing timestamp", key_id=key_id)
    if not nonce:
        return VerifyResult(False, "missing nonce", key_id=key_id)
    if not hmac_value:
        return VerifyResult(False, "missing hmac_sha256", key_id=key_id)
    try:
        ts = datetime.fromisoformat(timestamp.replace("Z", "+00:00"))
    except Exception:
        return VerifyResult(False, "invalid timestamp format", key_id=key_id)
    now = datetime.now(timezone.utc)
    if abs((now - ts).total_seconds()) > TIMESTAMP_TOLERANCE_SECONDS:
        return VerifyResult(False, "timestamp expired", key_id=key_id)
    cache = replay_cache or ReplayCache()
    if not cache.record(nonce):
        return VerifyResult(False, "nonce replay detected", key_id=key_id)
    expected = compute_hmac(content_text, key_id, timestamp, nonce, key)
    if not hmac.compare_digest(hmac_value, expected):
        return VerifyResult(False, "hmac mismatch", key_id=key_id)
    content_sha256 = hashlib.sha256(content_text.encode("utf-8")).hexdigest()
    return VerifyResult(True, "ok", key_id=key_id, content_sha256=content_sha256)
