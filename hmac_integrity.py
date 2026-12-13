"""HMAC-SHA-256 工具輸出完整性驗證模組。

負責 MCP Server 輸出的簽章產生與 Gateway 端驗證，包含：
- 具決定性的 Canonicalization（資料序列化，避免歧義）
- 共享金鑰透過環境變數讀取（不寫死在程式碼中）
- key_id / 金鑰版本識別
- timestamp 與 nonce（防重放）
- 記憶體 nonce 快取（短期重放防護）
- fail-closed 驗證失敗處理

設計原則：
- 共享金鑰只能證明訊息來自持有該金鑰的一方，不能直接證明唯一伺服器身分。
- HMAC 不取代 Semantic Guard，兩者互補：HMAC 負責輸出完整性與來源真實性，
  Semantic Guard 負責內容安全（間接提示詞注入偵測）。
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

# 預設允許的 timestamp 偏移（秒），超過則視為過期
TIMESTAMP_TOLERANCE_SECONDS = 300

# nonce 快取保留時間（秒）
NONCE_TTL_SECONDS = 300


@dataclass
class VerifyResult:
    ok: bool
    reason: str
    key_id: Optional[str] = None
    content_sha256: Optional[str] = None


class ReplayCache:
    """短期 nonce 快取，防止相同簽章封包被重複使用（重放攻擊防護）。"""

    def __init__(self, ttl_seconds: int = NONCE_TTL_SECONDS):
        self.ttl_seconds = ttl_seconds
        self._nonces: dict[str, float] = {}

    def _cleanup(self) -> None:
        now = time.time()
        expired = [k for k, v in self._nonces.items() if now - v > self.ttl_seconds]
        for k in expired:
            del self._nonces[k]

    def record(self, nonce: str) -> bool:
        """嘗試記錄 nonce。

        回傳：
            True  - nonce 新增成功（首次出現）
            False - nonce 已存在（重複，疑似重放攻擊）
        """
        self._cleanup()
        now = time.time()
        if nonce in self._nonces:
            return False
        self._nonces[nonce] = now
        return True


def load_hmac_key(key_id: str) -> Optional[bytes]:
    """從環境變數讀取共享金鑰。

    優先順序：
    1. MCP_HMAC_KEY_<KEY_ID>（key_id 專屬金鑰，KEY_ID 轉大寫並以底線分隔）
    2. MCP_HMAC_SECRET（預設共享金鑰）
    3. MCP_HMAC_KEY（備用）

    金鑰不直接寫死在程式碼中，必須透過環境變數注入。
    """
    env_var_direct = f"MCP_HMAC_KEY_{key_id.upper()}"
    for var in (env_var_direct, "MCP_HMAC_SECRET", "MCP_HMAC_KEY"):
        value = os.environ.get(var)
        if value:
            return value.encode("utf-8")
    return None


def canonicalize_content(content_text: str) -> str:
    """對內容文字進行具決定性的序列化。

    確保簽章與驗證使用完全相同的資料表單，避免因編碼或空白字元差異
    導致驗證失敗。此處僅回傳原始 UTF-8 文字，後續與 metadata 組成固定
    欄位順序的簽章輸入。
    """
    return content_text


def build_hmac_input(
    content_text: str, key_id: str, timestamp: str, nonce: str
) -> str:
    """建立 HMAC 輸入字串，採固定欄位順序避免歧義。"""
    return (
        f"content={canonicalize_content(content_text)}"
        f"|key_id={key_id}"
        f"|timestamp={timestamp}"
        f"|nonce={nonce}"
    )


def compute_hmac(
    content_text: str, key_id: str, timestamp: str, nonce: str, key: bytes
) -> str:
    """計算 HMAC-SHA-256 十六進位摘要。"""
    msg = build_hmac_input(content_text, key_id, timestamp, nonce).encode("utf-8")
    return hmac.new(key, msg, hashlib.sha256).hexdigest()


def generate_signature(
    content_text: str, key: bytes, key_id: str = "default"
) -> dict[str, Any]:
    """產生 MCP Server 端簽章物件，供附加於工具輸出結果中。

    回傳欄位：
        algorithm: 簽章演算法（固定 "HMAC-SHA-256"）
        key_id: 金鑰版本識別
        timestamp: 簽章產生時間（ISO-8601 UTC）
        nonce: 唯一次性隨機值（防重放）
        hmac_sha256: HMAC-SHA-256 十六進位簽章
    """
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


def verify_signature(
    content_text: str,
    integrity: dict[str, Any],
    key: bytes,
    replay_cache: Optional[ReplayCache] = None,
) -> VerifyResult:
    """驗證簽章是否有效，包含 key_id、timestamp、nonce、HMAC 比對。

    採用 fail-closed：任何欄位缺失、過期、重複、金鑰不符、HMAC 不一致，
    一律回傳 ok=False。不在回應中洩漏金鑰或簽章細節。
    """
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

    # timestamp 過期檢查
    try:
        ts = datetime.fromisoformat(timestamp.replace("Z", "+00:00"))
    except Exception:
        return VerifyResult(False, "invalid timestamp format", key_id=key_id)
    now = datetime.now(timezone.utc)
    if abs((now - ts).total_seconds()) > TIMESTAMP_TOLERANCE_SECONDS:
        return VerifyResult(False, "timestamp expired", key_id=key_id)

    # nonce 重放檢查
    cache = replay_cache or ReplayCache()
    if not cache.record(nonce):
        return VerifyResult(False, "nonce replay detected", key_id=key_id)

    # HMAC 比對（定時比較，防時序攻擊）
    expected = compute_hmac(content_text, key_id, timestamp, nonce, key)
    if not hmac.compare_digest(hmac_value, expected):
        return VerifyResult(False, "hmac mismatch", key_id=key_id)

    content_sha256 = hashlib.sha256(content_text.encode("utf-8")).hexdigest()
    return VerifyResult(True, "ok", key_id=key_id, content_sha256=content_sha256)
