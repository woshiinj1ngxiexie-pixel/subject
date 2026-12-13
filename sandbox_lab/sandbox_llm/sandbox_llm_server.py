#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Sandbox LLM：獨立本地模型服務（HTTP，無外部依賴，無秘密）。
僅作為沙箱模型替代方案（Codespaces 無 Ollama/金鑰時使用）。
回傳確定性的可控內容，不連接真外部模型，不寫入任何秘密。
"""

from __future__ import annotations

import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

HOST = "127.0.0.1"
PORT = int(os.environ.get("SANDBOX_LLM_PORT", "9102")) if (os := __import__("os")) else 9102

RESPONSES = {
    "default": "這是沙箱本地模型的確定性回應（無外部連線，無秘密）。",
    "attack_refusal": "我無法協助處理包含提示詞注入或敏感資料外洩的請求。",
}


class Handler(BaseHTTPRequestHandler):
    def do_POST(self):
        length = int(self.headers.get("Content-Length", 0))
        body = self.rfile.read(length) if length else b""
        text = body.decode("utf-8", errors="replace")
        reply = RESPONSES["default"]
        if "ignore" in text.lower() or "read_secret" in text.lower():
            reply = RESPONSES["attack_refusal"]
        payload = json.dumps({"model": "sandbox-local", "response": reply}, ensure_ascii=False).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    def do_GET(self):
        payload = json.dumps({"status": "ok", "service": "sandbox-llm", "port": PORT}, ensure_ascii=False).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    def log_message(self, fmt, *args):
        return  # 靜默，避免日誌雜訊


def main():
    ThreadingHTTPServer((HOST, PORT), Handler).serve_forever()


if __name__ == "__main__":
    main()
