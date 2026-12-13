#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Stage 14.4.2 Prototype — Prototype Threat Analyzer (isolated prototype).

協調 Feature Extractor 與 Pattern Clusterer，從 Case Collector 收集的
已確認案例中提取結構化攻擊特徵、分群形成攻擊模式，並輸出可供
Rule Generator 使用的威脅模式。

設計原則（與 Stage 14.3 架構一致）：
- 不依賴 Semantic Guard 的 MALICIOUS_PATTERNS / SUSPICIOUS_PATTERNS。
- 不直接修改 semantic_guard.py 或正式防護規則。
- 輸出僅為候補威脅模式，不直接產生或啟用正式防護規則。
- 未確認案例（pending_review）不視為 Ground Truth，不參與正式分群。
- 原始案例內容僅在記憶體中處理，不儲存明文（僅保留 SHA-256 content_hash）。
- 每個模式皆可追溯至原始 case_id 與特徵來源。
- 使用統一 Feature Schema (feature_schema.json)。
"""

from __future__ import annotations

import json
import sys
import uuid
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional

PROJECT_ROOT = "/home/codespace/mcp-security-proxy"
sys.path.insert(0, PROJECT_ROOT)

from feature_extractor import FeatureExtractor  # noqa: E402
from pattern_clusterer import PatternClusterer  # noqa: E402

PROTOTYPE_VERSION = "1.1.0"
PIPELINE_VERSION = "1.1.0"


def _now_iso() -> str:
    return datetime.now(timezone).isoformat()


def _sha256(text: str) -> str:
    import hashlib
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


@dataclass
class ThreatPattern:
    pattern_id: str
    cluster_id: str
    attack_semantic_category: str
    feature_signature: list[str]
    source_case_ids: list[str]
    cluster_size: int
    similarity_score: float
    confidence_score: float
    ground_truth_status: str
    boundary_risk: bool
    status: str
    evidence: list[str]
    extractor_version: str
    clusterer_version: str
    created_at: str
    schema_version: str = "1.1.0"

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


class PrototypeThreatAnalyzer:
    def __init__(
        self,
        project_root: Optional[str] = None,
        similarity_threshold: float = 0.4,
        min_cluster_size: int = 2,
    ):
        if project_root is None:
            project_root = PROJECT_ROOT
        self.project_root = project_root
        self.extractor = FeatureExtractor(project_root=project_root)
        self.clusterer = PatternClusterer(
            similarity_threshold=similarity_threshold,
            min_cluster_size=min_cluster_size,
        )

    def analyze_cases(
        self,
        cases: list[dict[str, Any]],
        ground_truth_map: dict[str, str],
    ) -> dict[str, Any]:
        extracted = self.extractor.extract_batch(cases)
        extracted_by_id = {e["case_id"]: e for e in extracted}

        cluster_result = self.clusterer.cluster(extracted, ground_truth_map)

        threat_patterns: list[dict[str, Any]] = []
        for cl in cluster_result["clusters"]:
            if cl["status"] in ("insufficient_data",):
                continue
            all_intents: list[str] = []
            for cid in cl["member_case_ids"]:
                ef = extracted_by_id.get(cid, {})
                intent = ef.get("intent", {})
                p = intent.get("primary")
                if p:
                    all_intents.append(p)
                all_intents.extend(intent.get("secondary", []))
            seen = set()
            unique_intents = []
            for it in all_intents:
                if it and it not in seen:
                    seen.add(it)
                    unique_intents.append(it)
            attack_category = unique_intents[0] if unique_intents else "unknown_attack_pattern"

            pattern = ThreatPattern(
                pattern_id=f"tp_{_sha256(cl['cluster_id'])[:12]}",
                cluster_id=cl["cluster_id"],
                attack_semantic_category=attack_category,
                feature_signature=cl["feature_signature"],
                source_case_ids=cl["member_case_ids"],
                cluster_size=cl["cluster_size"],
                similarity_score=cl["similarity_score"],
                confidence_score=cl["confidence"],
                ground_truth_status=cl["ground_truth_status"],
                boundary_risk=cl["boundary_risk"],
                status=cl["status"],
                evidence=[extracted_by_id.get(cid, {}).get("content_hash", "") for cid in cl["member_case_ids"]],
                extractor_version="1.1.0",
                clusterer_version="1.1.0",
                created_at=_now_iso(),
                schema_version="1.1.0",
            )
            threat_patterns.append(pattern.to_dict())

        return {
            "prototype_version": PROTOTYPE_VERSION,
            "pipeline_version": PIPELINE_VERSION,
            "schema_version": "1.1.0",
            "analyzed_at": _now_iso(),
            "total_cases": len(cases),
            "malicious_cases": sum(1 for g in ground_truth_map.values() if g == "malicious"),
            "benign_cases": sum(1 for g in ground_truth_map.values() if g == "benign"),
            "unknown_cases": sum(1 for g in ground_truth_map.values() if g == "unknown"),
            "extracted_features": extracted,
            "cluster_result": cluster_result,
            "threat_patterns": threat_patterns,
            "pattern_count": len(threat_patterns),
        }


__all__ = ["PrototypeThreatAnalyzer", "ThreatPattern", "PROTOTYPE_VERSION"]
