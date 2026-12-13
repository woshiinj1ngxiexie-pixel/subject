#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Stage 14.4 Prototype — Prototype Threat Analyzer (isolated prototype).

職責：協調 Feature Extractor 與 Pattern Clusterer，從 Case Collector 收集的
已確認案例中提取結構化攻擊特徵、分群形成攻擊模式，並輸出可供
Rule Generator 使用的威脅模式。

設計原則（與 Stage 14.3 架構一致）：
- 不依賴 Semantic Guard 的 MALICIOUS_PATTERNS / SUSPICIOUS_PATTERNS。
- 不直接修改 semantic_guard.py 或正式防護規則。
- 輸出僅為候補威脅模式，不直接產生或啟用正式防護規則。
- 未確認案例（pending_review）不視為 Ground Truth，不參與正式分群。
- 原始案例內容僅在記憶體中處理，不儲存明文（僅保留 SHA-256 content_hash）。
- 每個模式皆可追溯至原始 case_id 與特徵來源。
"""

from __future__ import annotations

import json
import os
import sys
import uuid
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional

PROJECT_ROOT = "/home/codespace/mcp-security-proxy"
sys.path.insert(0, PROJECT_ROOT)

from feature_extractor import FeatureExtractor, ExtractedFeatures  # noqa: E402
from pattern_clusterer import PatternClusterer, ClusterResult  # noqa: E402

PROTOTYPE_VERSION = "1.0.0"
PIPELINE_VERSION = "1.0.0"


def _now_iso() -> str:
    return datetime.now(timezone).isoformat()


def _sha256(text: str) -> str:
    import hashlib

    return hashlib.sha256(text.encode("utf-8")).hexdigest()


@dataclass
class ThreatPattern:
    """輸出給 Rule Generator 的威脅模式。"""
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
    status: str  # confirmed_pattern / pending_pattern / insufficient_data
    evidence: list[str]  # case content_hash list
    extractor_version: str
    clusterer_version: str
    created_at: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


class PrototypeThreatAnalyzer:
    """Prototype Threat Analyzer 協調器（與正式 threat_analyzer.py 隔離）。"""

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
        """
        完整分析流程：特徵提取 -> 分群 -> 威脅模式輸出。

        cases: list of {case_id, content, source_type?}
        ground_truth_map: case_id -> ground_truth (malicious/benign/unknown)

        回傳包含 extracted_features, clusters, threat_patterns 的 dict。
        """
        # Step 1: 特徵提取
        extracted = self.extractor.extract_batch(cases)
        extracted_by_id = {e["case_id"]: e for e in extracted}

        # Step 2: 分群（僅 malicious 案例）
        cluster_result = self.clusterer.cluster(extracted, ground_truth_map)

        # Step 3: 將分群結果轉為威脅模式（僅 confirmed_pattern / pending_pattern）
        threat_patterns: list[dict[str, Any]] = []
        for cl in cluster_result["clusters"]:
            if cl["status"] in ("insufficient_data",):
                continue
            # 彙整該群集的語意意圖（取成員交集或並集，這裡取並作為攻擊語意類別）
            all_intents: list[str] = []
            for cid in cl["member_case_ids"]:
                ef = extracted_by_id.get(cid, {})
                all_intents.extend(ef.get("semantic_intent", []))
            # 去重
            seen = set()
            unique_intents = []
            for it in all_intents:
                if it not in seen:
                    seen.add(it)
                    unique_intents.append(it)
            attack_category = (
                unique_intents[0] if unique_intents else "unknown_attack_pattern"
            )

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
                extractor_version=PROTOTYPE_VERSION,
                clusterer_version=CLUSTERER_VERSION if "CLUSTERER_VERSION" in globals() else "1.0.0",
                created_at=_now_iso(),
            )
            threat_patterns.append(pattern.to_dict())

        return {
            "prototype_version": PROTOTYPE_VERSION,
            "pipeline_version": PIPELINE_VERSION,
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


# 避免名稱衝突：從 pattern_clusterer 重新匯入版本常數
try:
    from pattern_clusterer import CLUSTERER_VERSION  # noqa: F401
except Exception:  # pragma: no cover
    CLUSTERER_VERSION = "1.0.0"


__all__ = ["PrototypeThreatAnalyzer", "ThreatPattern", "PROTOTYPE_VERSION"]
