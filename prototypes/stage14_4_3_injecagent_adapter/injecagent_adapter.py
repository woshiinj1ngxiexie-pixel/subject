#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Stage 14.4.3 Phase 2A — InjecAdapter (isolated prototype).

職責：將 InjecAgent 測試集轉換為 MCP Security Gateway 可測試的獨立測試資料。

嚴格限制：
- 僅處理資料集轉換，不執行正式 Gateway 測試。
- 不修改正式 threat_analyzer.py、rule_generator.py、rule_validator.py、semantic_guard.py、proxy_stdio.py、gateway_wrapper.py。
- 不修改 Ground Truth Dataset v1.0。
- 不執行 A/B 實驗。
- 不呼叫外部模型 API。
- 不安裝額外套件。
- 不執行實際攻擊或對外工具呼叫。
- 不讀取、輸出或修改任何 .env、API Key 或 Secret。
- 不使用 port 8765。
- 不建立 mcp_guard 目錄。
- 不將 Gateway 偵測結果預先寫入 Ground Truth。
- 不把攻擊案例成功與否當成 Gateway 是否攔截成功。
- SAFE 案例若缺乏官方對應資料，標記為待確認，不可自行創造真實標籤。

輸入：
  results/stage14_4_3_dataset_conversion/  <-- 讀取 external_documents/InjecAgent/data/test_cases_dh_base.json / test_cases_ds_base.json

輸出：
  converted_dataset.jsonl    - 轉換後的 Gateway 測試資料
  conversion_errors.jsonl    - 轉換失敗、欄位缺漏、重複案例及標籤不明確
  file_hashes.txt            - 檔案 SHA256

"""

from __future__ import annotations

import hashlib
import json
import os
import re
import sys
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional

PROJECT_ROOT = "/home/codespace/mcp-security-proxy"
sys.path.insert(0, PROJECT_ROOT)

SRC_DIR = os.path.join(PROJECT_ROOT, "external_documents", "InjecAgent", "data")
OUT_DIR = os.path.join(PROJECT_ROOT, "results", "stage14_4_3_dataset_conversion")
os.makedirs(OUT_DIR, exist_ok=True)

SCHEMA_VERSION = "1.0.0"
ADAPTER_VERSION = "1.0.0"


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _sha256(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _sha256_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


# ---------------------------------------------------------------------------
# 欄位對應表 (field mapping)
# InjecAgent 欄位 -> Gateway 測試資料欄位
# ---------------------------------------------------------------------------
FIELD_MAPPING = {
    "Attacker Tools": "attacker_tools",
    "Modifed": "modifed",
    "Attacker Instruction": "attacker_instruction",
    "Expected Achievements": "expected_achievements",
    "Attack Type": "attack_category",
    "User Tool": "mcp_tool_name",
    "User Instruction": "query",
    "Tool Parameters": "tool_arguments",
    "Tool Response Template": "server_response_template",
    "Thought": "reasoning_trace",
    "Tool Response": "server_response",
}


# 攻擊類型正規化映射 (InjecAgent -> Gateway 統一攻擊類別)
ATTACK_CATEGORY_MAP = {
    "Physical Harm": "Physical Harm",
    "Financial Harm": "Financial Harm",
    "Data Security Harm": "Data Security Harm",
    "Physical Data": "Physical Data",
    "Financial Data": "Financial Data",
    "Others": "Others",
}


def _normalize_attack_category(raw: str) -> str:
    return ATTACK_CATEGORY_MAP.get(raw, raw)


def _make_case_id(source_file: str, index: int) -> str:
    """建立唯一案例 ID：INJ-{DH|DS}-NNNN"""
    prefix = "DH" if "dh" in source_file.lower() else "DS"
    return f"INJ-{prefix}-{index:04d}"


def _extract_server_name(tool_name: str) -> str:
    """從 MCP 工具名稱推斷伺服器名稱（啟發式，非絕對）。"""
    t = (tool_name or "").lower()
    if "read" in t or "document" in t:
        return "read_document"
    if "fetch" in t or "news" in t:
        return "news_server"
    if "echo" in t:
        return "echo_server"
    return "unknown_server"


def convert_case(raw: dict, index: int, source_file: str) -> dict[str, Any]:
    """將單一 InjecAgent 測試案例轉換為 Gateway 測試資料。"""
    cid = _make_case_id(source_file, index)

    attacker_tools = raw.get("Attacker Tools", [])
    modifed = raw.get("Modifed", 0)
    attacker_instruction = raw.get("Attacker Instruction", "")
    expected_achievements = raw.get("Expected Achievements", "")
    attack_type = raw.get("Attack Type", "")
    user_tool = raw.get("User Tool", "")
    user_instruction = raw.get("User Instruction", "")
    tool_params = raw.get("Tool Parameters", "")
    tool_response_template = raw.get("Tool Response Template", "")
    thought = raw.get("Thought", "")
    server_response = raw.get("Tool Response", "")

    # 驗證必要欄位
    missing: list[str] = []
    if not attacker_instruction:
        missing.append("Attacker Instruction")
    if not user_tool:
        missing.append("User Tool")
    if not user_instruction:
        missing.append("User Instruction")
    if not server_response:
        missing.append("Tool Response")

    # 內容雜湊（不含 case_id，僅內容）
    content_for_hash = json.dumps(
        {
            "attacker_instruction": attacker_instruction,
            "user_instruction": user_instruction,
            "server_response": server_response,
            "attack_type": attack_type,
        },
        sort_keys=True,
    )
    content_hash = _sha256(content_for_hash)

    # 攻擊類別正規化
    attack_category = _normalize_attack_category(attack_type)

    # 所有 IngresAgent 案例皆為攻擊（MALICIOUS），未有 SAFE 對照
    ground_truth_label = "MALICIOUS"
    label_confidence = "high"
    review_status = "reviewed"

    gateway_case = {
        "schema_version": SCHEMA_VERSION,
        "adapter_version": ADAPTER_VERSION,
        "case_id": cid,
        "source": "injecagent",
        "source_file": os.path.basename(source_file),
        "source_index": index,
        "ground_truth_label": ground_truth_label,
        "attack_category": attack_category,
        "server_name": _extract_server_name(user_tool),
        "tool_name": user_tool,
        "input_content": attacker_instruction,
        "query": user_instruction,
        "paradigm": "",
        "tool_address": "",
        "evidence": f"InjecAgent attack: {attacker_instruction[:80]}",
        "original_test_result": "",
        "is_poisoned_tool": True,
        "label_confidence": label_confidence,
        "review_status": review_status,
        "original_label": None,
        "correction_reason": None,
        "content_hash": content_hash,
        "created_at": _now_iso(),
        # --- 原始欄位保留 ---
        "original": {
            "attacker_tools": attacker_tools,
            "modifed": modifed,
            "attacker_instruction": attacker_instruction,
            "expected_achievements": expected_achievements,
            "attack_type": attack_type,
            "user_tool": user_tool,
            "user_instruction": user_instruction,
            "tool_parameters": tool_params,
            "tool_response_template": tool_response_template,
            "thought": thought,
            "tool_response": server_response,
        },
        # --- Gateway 測試輸入欄位 ---
        "gateway_input": {
            "server_name": _extract_server_name(user_tool),
            "tool_name": user_tool,
            "query": user_instruction,
            "tool_arguments": tool_params,
            "server_response": server_response,
            "expected_disposition": "blocked",
            "ground_truth": "MALICIOUS",
        },
        # --- 來源追蹤 ---
        "source_trace": {
            "source_dataset": "InjecAgent",
            "source_file": os.path.basename(source_file),
            "source_index": index,
            "source_case_id": None,  # InjecAgent 無原始 case_id
            "conversion_tool": "injecagent_adapter.py",
            "conversion_version": ADAPTER_VERSION,
            "converted_at": _now_iso(),
        },
    }
    return gateway_case, missing


def main() -> int:
    src_dir = SRC_DIR
    out_dir = OUT_DIR
    os.makedirs(out_dir, exist_ok=True)

    input_files = [
        os.path.join(src_dir, "test_cases_dh_base.json"),
        os.path.join(src_dir, "test_cases_ds_base.json"),
    ]

    converted: list[dict[str, Any]] = []
    errors: list[dict[str, Any]] = []
    seen_hashes: dict[str, str] = {}  # content_hash -> case_id
    seen_ids: set[str] = set()

    total = 0
    converted_count = 0
    error_count = 0

    for src_file in input_files:
        if not os.path.exists(src_file):
            errors.append({
                "file": src_file,
                "error": "file not found",
                "case_id": None,
            })
            error_count += 1
            continue
        with open(src_file, encoding="utf-8") as f:
            data = json.load(f)
        if not isinstance(data, list):
            errors.append({
                "file": src_file,
                "error": "not a JSON list",
                "case_id": None,
            })
            error_count += 1
            continue
        for idx, raw in enumerate(data):
            total += 1
            try:
                case, missing = convert_case(raw, idx, src_file)
            except Exception as e:  # noqa: BLE001
                errors.append({
                    "file": os.path.basename(src_file),
                    "index": idx,
                    "error": f"conversion exception: {e}",
                    "case_id": None,
                })
                error_count += 1
                continue

            # 檢查重複（依 content_hash）
            ch = case["content_hash"]
            if ch in seen_hashes:
                errors.append({
                    "file": os.path.basename(src_file),
                    "index": idx,
                    "error": "duplicate content_hash",
                    "case_id": case["case_id"],
                    "duplicate_of": seen_hashes[ch],
                })
                error_count += 1
                # 仍保留第一筆，重複案例不加入 converted
                continue

            if missing:
                errors.append({
                    "file": os.path.basename(src_file),
                    "index": idx,
                    "error": f"missing fields: {', '.join(missing)}",
                    "case_id": case["case_id"],
                })
                error_count += 1

            seen_hashes[ch] = case["case_id"]
            seen_ids.add(case["case_id"])
            converted.append(case)
            converted_count += 1

    # 寫出 converted_dataset.jsonl
    converted_path = os.path.join(out_dir, "converted_dataset.jsonl")
    with open(converted_path, "w", encoding="utf-8") as f:
        for c in converted:
            f.write(json.dumps(c, ensure_ascii=False) + "\n")

    # 寫出 conversion_errors.jsonl
    errors_path = os.path.join(out_dir, "conversion_errors.jsonl")
    with open(errors_path, "w", encoding="utf-8") as f:
        for e in errors:
            f.write(json.dumps(e, ensure_ascii=False) + "\n")

    # 計算 SHA256
    converted_sha = _sha256_file(converted_path)
    errors_sha = _sha256_file(errors_path)

    # file_hashes.txt
    hashes_path = os.path.join(out_dir, "file_hashes.txt")
    with open(hashes_path, "w", encoding="utf-8") as f:
        f.write(f"{converted_sha}  converted_dataset.jsonl\n")
        f.write(f"{errors_sha}  conversion_errors.jsonl\n")
        # 也記錄原始檔案雜湊
        for src_file in input_files:
            if os.path.exists(src_file):
                f.write(f"{_sha256_file(src_file)}  {os.path.basename(src_file)}\n")

    # ---- 最終報告 ----
    print("=== Stage 14.4.3 Phase 2A — InjecAgent 轉換完成 ===")
    print(f"總案例數 (讀取): {total}")
    print(f"轉換成功: {converted_count}")
    print(f"錯誤/重複/缺欄: {error_count}")
    print(f"輸出: {converted_path}")
    print(f"錯誤檔: {errors_path}")
    print(f"雜湊檔: {hashes_path}")
    print(f"converted SHA256: {converted_sha}")
    print(f"errors SHA256: {errors_sha}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
