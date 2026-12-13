#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Stage 13.2 — Mock MCP Server: 開啟後立即異常退出
用於測試 C (MCP Server 啟動失敗)
"""

import sys
import time

time.sleep(0.5)
sys.exit(1)


if __name__ == "__main__":
    sys.exit(1)
