#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Stage 13.2 — Mock MCP Server: 啟動後立即關閉 stdout
用於測試 E (MCP Server stdout 提前關閉)
"""

import sys
import time

sys.stdout.close()
time.sleep(2)
sys.exit(0)
