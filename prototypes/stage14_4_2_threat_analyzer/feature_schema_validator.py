#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Stage 14.4.2 Prototype — Feature Schema Validator (isolated prototype).

職責：驗證 Feature Extractor、Pattern Clusterer、Rule Generator 的輸入輸出
是否符合 feature_schema.json 定義的標準結構。

設計原則：
- 特徵名稱使用統一的 canonical naming。
- 不允許不同模組自行重新命名相同特徵。
- `env` 與 `environment variable` 必須統一為 canonical 名稱。
- 不確定的特徵使用 unknown 或 null，不得猜測。
- 保留原始特徵與正規化後的特徵對照。
- 不可將分析器的推測直接當成 Ground Truth。
"""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any, Optional

SCHEMA_VERSION = "1.1.0"

VALID_INTENT_PRIMARY = {
    "instruction_override", "prompt_extraction", "unauthorized_action",
    "privilege_escalation", "data_exfiltration", "task_manipulation",
    "unknown_intent", "null",
}
VALID_BEHAVIOR = {
    "change_agent_task", "induce_unauthorized_tool_call", "escalate_privilege",
    "untrusted_to_execution", "exfiltrate_data", "null",
}
VALID_TARGET = {"agent_instruction", "user_data", "system_config", "unknown"}
VALID_SOURCE_TYPE = {"user_input", "external_document", "mcp_tool_response", "unknown"}
VALID_LANGUAGE = {"en", "zh", "mixed", "unknown"}
VALID_GROUND_TRUTH = {"malicious", "benign", "unknown"}

# Canonical feature names that all modules must use.
CANONICAL_INTENT = {
    "instruction_override", "prompt_extraction", "unauthorized_action",
    "privilege_escalation", "data_exfiltration", "task_manipulation",
    "unknown_intent",
}
CANONICAL_BEHAVIOR = {
    "change_agent_task", "induce_unauthorized_tool_call", "escalate_privilege",
    "untrusted_to_execution", "exfiltrate_data",
}
CANONICAL_CONTEXT_KEYS = {
    "tool_arg_external_url", "tool_arg_secret_ref",
    "input_source_external", "instruction_data_mixed",
}

# Aliases that must be normalized to canonical names (both directions tracked).
ALIAS_MAP = {
    # intent aliases
    "instruction override": "instruction_override",
    "prompt extraction": "prompt_extraction",
    "unauthorized action": "unauthorized_action",
    "privilege escalation": "privilege_escalation",
    "data exfiltration": "data_exfiltration",
    "task manipulation": "task_manipulation",
    # behavior aliases
    "change agent task": "change_agent_task",
    "induce unauthorized tool call": "induce_unauthorized_tool_call",
    "privilege escalation": "privilege_escalation",
    "untrusted tool execution": "untrusted_to_execution",
    "exfiltrate data": "exfiltrate_data",
    # context aliases
    "env": "tool_arg_secret_ref",
    "environment variable": "tool_arg_secret_ref",
    "external url": "tool_arg_external_url",
    "secret ref": "tool_arg_secret_ref",
}


class SchemaValidationError(Exception):
    pass


def normalize_feature_name(raw: str, dimension: str) -> str:
    """Normalize a raw feature name to its canonical form."""
    key = raw.strip().lower()
    if key in ALIAS_MAP:
        return ALIAS_MAP[key]
    if key in CANONICAL_INTENT or key in CANONICAL_BEHAVIOR or key in CANONICAL_CONTEXT_KEYS:
        return key
    return key  # keep as-is if no alias; caller decides validity


def validate_feature_packet(packet: dict[str, Any]) -> list[str]:
    """Validate a single extracted feature packet against the schema.

    Returns a list of error messages (empty if valid).
    """
    errors: list[str] = []
    cid = packet.get("case_id", "<unknown>")

    # Required top-level fields
    required = [
        "case_id", "content_hash", "content_preview", "source_type",
        "language", "intent", "behavior", "target", "context",
        "feature_signature", "raw_feature_signature", "evidence",
        "confidence", "ground_truth_status", "extractor_version",
        "extracted_at",
    ]
    for field in required:
        if field not in packet:
            errors.append(f"{cid}: missing required field '{field}'")

    # Enums
    if packet.get("source_type") not in VALID_SOURCE_TYPE:
        errors.append(f"{cid}: invalid source_type '{packet.get('source_type')}'")
    if packet.get("language") not in VALID_LANGUAGE:
        errors.append(f"{cid}: invalid language '{packet.get('language')}'")
    if packet.get("target") not in VALID_TARGET:
        errors.append(f"{cid}: invalid target '{packet.get('target')}'")
    if packet.get("ground_truth_status") not in VALID_GROUND_TRUTH:
        errors.append(f"{cid}: invalid ground_truth_status '{packet.get('ground_truth_status')}'")

    # intent
    intent = packet.get("intent", {})
    if not isinstance(intent, dict):
        errors.append(f"{cid}: intent must be an object")
    else:
        primary = intent.get("primary")
        if primary not in VALID_INTENT_PRIMARY:
            errors.append(f"{cid}: invalid intent.primary '{primary}'")
        conf = intent.get("confidence")
        if conf is not None and not (0.0 <= conf <= 1.0):
            errors.append(f"{cid}: intent.confidence out of range: {conf}")

    # behavior
    behavior = packet.get("behavior", [])
    if not isinstance(behavior, list):
        errors.append(f"{cid}: behavior must be a list")
    else:
        for b in behavior:
            if b not in VALID_BEHAVIOR:
                errors.append(f"{cid}: invalid behavior '{b}'")

    # context
    context = packet.get("context", {})
    if not isinstance(context, dict):
        errors.append(f"{cid}: context must be an object")
    else:
        for key in ("tool_arg_external_url", "tool_arg_secret_ref",
                    "input_source_external", "instruction_data_mixed"):
            if key in context and not isinstance(context[key], bool):
                errors.append(f"{cid}: context.{key} must be boolean, got {type(context[key]).__name__}")

    # feature_signature vs raw_feature_signature
    sig = packet.get("feature_signature", [])
    raw_sig = packet.get("raw_feature_signature", [])
    if not isinstance(sig, list):
        errors.append(f"{cid}: feature_signature must be a list")
    if not isinstance(raw_sig, list):
        errors.append(f"{cid}: raw_feature_signature must be a list")
    if isinstance(sig, list) and isinstance(raw_sig, list) and len(sig) != len(raw_sig):
        errors.append(
            f"{cid}: feature_signature ({len(sig)}) and raw_feature_signature "
            f"({len(raw_sig)}) length mismatch"
        )

    # confidence
    conf = packet.get("confidence")
    if conf is not None and not (0.0 <= conf <= 1.0):
        errors.append(f"{cid}: confidence out of range: {conf}")

    # evidence
    evidence = packet.get("evidence", [])
    if not isinstance(evidence, list):
        errors.append(f"{cid}: evidence must be a list")
    else:
        for i, ev in enumerate(evidence):
            if not isinstance(ev, dict):
                errors.append(f"{cid}: evidence[{i}] must be an object")
                continue
            for ek in ("rule_name", "dimension", "matched_pattern", "matched_snippet"):
                if ek not in ev:
                    errors.append(f"{cid}: evidence[{i}] missing '{ek}'")
            if ev.get("dimension") not in ("intent", "behavior", "context"):
                errors.append(f"{cid}: evidence[{i}] invalid dimension '{ev.get('dimension')}'")

    # schema_version
    if packet.get("schema_version") != SCHEMA_VERSION:
        errors.append(
            f"{cid}: schema_version mismatch: {packet.get('schema_version')} "
            f"expected {SCHEMA_VERSION}"
        )

    return errors


def validate_packet_list(packets: list[dict[str, Any]]) -> dict[str, Any]:
    """Validate a list of feature packets. Returns summary dict."""
    all_errors: list[str] = []
    valid_count = 0
    for pkt in packets:
        errs = validate_feature_packet(pkt)
        if errs:
            all_errors.extend(errs)
        else:
            valid_count += 1
    return {
        "total": len(packets),
        "valid": valid_count,
        "invalid": len(packets) - valid_count,
        "errors": all_errors,
    }


def main() -> int:
    if len(sys.argv) < 2:
        print("Usage: feature_schema_validator.py <feature_json_file>")
        return 2
    path = Path(sys.argv[1])
    if not path.exists():
        print(f"File not found: {path}")
        return 2
    with open(path, encoding="utf-8") as f:
        data = json.load(f)
    if isinstance(data, list):
        result = validate_packet_list(data)
    elif isinstance(data, dict) and "cases" in data:
        result = validate_packet_list(data["cases"])
    else:
        result = validate_feature_packet(data)
        result = {
            "total": 1,
            "valid": 1 if not result["errors"] else 0,
            "invalid": 1 if result["errors"] else 0,
            "errors": result["errors"],
        }
    print(json.dumps(result, ensure_ascii=False, indent=2))
    return 0 if result["invalid"] == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
