#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Stage 14.4 Prototype — Pattern Clusterer (isolated prototype).

職責：基於 Feature Extractor 輸出的結構化特徵向量進行攻擊模式分群，
不依賴 Semantic Guard 的 MALICIOUS_PATTERNS / SUSPICIOUS_PATTERNS。

分群設計：
1. 使用結構化特徵進行相似度計算（Jaccard on feature_signature sets）。
2. 支援多筆案例共同形成攻擊模式。
3. 考慮不同語言與不同表達方式（特徵向量為布林/類別，不依賴語言）。
4. 不同攻擊意圖不得因為字面相似而錯誤合併（語意意圖欄位加權）。
5. 正常案例必須參與誤判風險分析（boundary_risk）。
6. 案例不足時保留 pending_pattern。
7. 每個群集保留原始 case_id 與特徵來源。
8. 不得將未確認案例當成已確認攻擊。

cluster_size >= 2 可作為初步候選條件，但不能作為唯一啟用依據。
"""

from __future__ import annotations

import hashlib
import json
import math
import os
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Optional

PROTOTYPE_VERSION = "1.0.0"
CLUSTERER_VERSION = "1.0.0"

DEFAULT_SIMILARITY_THRESHOLD = 0.4
DEFAULT_MIN_CLUSTER_SIZE = 2

INTENT_DIMENSIONS = {
    "semantic_intent",
    "behavioral_features",
    "context_features",
}


def _now_iso() -> str:
    from datetime import datetime, timezone

    return datetime.now(timezone.utc).isoformat()


def _sha256(text: str) -> str:
    import hashlib

    return hashlib.sha256(text.encode("utf-8")).hexdigest()


@dataclass
class ClusterResult:
    """單一攻擊模式群集輸出。"""
    cluster_id: str
    member_case_ids: list[str]
    feature_signature: list[str]
    similarity_score: float
    cluster_size: int
    confidence: float
    ground_truth_status: str  # confirmed_malicious / confirmed_benign / mixed / unknown
    boundary_risk: bool
    status: str  # confirmed_pattern / pending_pattern / insufficient_data
    source_extractor_version: str
    created_at: str = field(default_factory=_now_iso)

    def to_dict(self) -> dict[str, Any]:
        return {
            "cluster_id": self.cluster_id,
            "member_case_ids": self.member_case_ids,
            "feature_signature": self.feature_signature,
            "similarity_score": round(self.similarity_score, 4),
            "cluster_size": self.cluster_size,
            "confidence": round(self.confidence, 4),
            "ground_truth_status": self.ground_truth_status,
            "boundary_risk": self.boundary_risk,
            "status": self.status,
            "source_extractor_version": self.source_extractor_version,
            "created_at": self.created_at,
        }


@dataclass
class CaseFeature:
    """單一案例的結構化特徵（供分群使用）。"""
    case_id: str
    feature_signature: list[str]
    semantic_intent: list[str]
    behavioral_features: list[str]
    context_features: list[str]
    target: str
    ground_truth: str  # malicious / benign / unknown
    confidence: float
    source_type: str


def _jaccard(a: set[str], b: set[str]) -> float:
    if not a and not b:
        return 1.0
    if not a or not b:
        return 0.0
    inter = len(a & b)
    union = len(a | b)
    if union == 0:
        return 0.0
    return inter / union


def _intent_overlap(a: list[str], b: list[str]) -> float:
    """計算語意意圖重疊比例（用於防止不同意圖錯誤合併）。"""
    set_a = set(a)
    set_b = set(b)
    if not set_a or not set_b:
        return 0.0
    return len(set_a & set_b) / len(set_a | set_b)


class PatternClusterer:
    """結構化特徵攻擊模式分群器（Prototype，與正式 threat_analyzer.py 隔離）。"""

    def __init__(
        self,
        similarity_threshold: float = DEFAULT_SIMILARITY_THRESHOLD,
        min_cluster_size: int = DEFAULT_MIN_CLUSTER_SIZE,
    ):
        self.similarity_threshold = similarity_threshold
        self.min_cluster_size = min_cluster_size

    def _build_case_feature(
        self, extracted: dict[str, Any], ground_truth: str
    ) -> CaseFeature:
        return CaseFeature(
            case_id=extracted["case_id"],
            feature_signature=extracted.get("feature_signature", []),
            semantic_intent=extracted.get("semantic_intent", []),
            behavioral_features=extracted.get("behavioral_features", []),
            context_features=extracted.get("context_features", []),
            target=extracted.get("target", "unknown"),
            ground_truth=ground_truth,
            confidence=extracted.get("confidence", 0.0),
            source_type=extracted.get("source_type", "unknown"),
        )

    def _compute_similarity(self, a: CaseFeature, b: CaseFeature) -> float:
        """綜合相似度：特徵簽名 Jaccard + 語意意圖重疊加權。"""
        sig_sim = _jaccard(set(a.feature_signature), set(b.feature_signature))
        intent_sim = _intent_overlap(a.semantic_intent, b.semantic_intent)
        # 語意意圖相同才給予較高相似度；若意圖完全不同，顯著降低
        combined = 0.6 * sig_sim + 0.4 * intent_sim
        return combined

    def _infer_cluster_ground_truth(self, members: list[CaseFeature]) -> str:
        gt_counts: dict[str, int] = {}
        for m in members:
            gt_counts[m.ground_truth] = gt_counts.get(m.ground_truth, 0) + 1
        if gt_counts.get("malicious", 0) == len(members):
            return "confirmed_malicious"
        if gt_counts.get("benign", 0) == len(members):
            return "confirmed_benign"
        if "malicious" in gt_counts and "benign" in gt_counts:
            return "mixed"
        return "unknown"

    def _compute_boundary_risk(
        self, members: list[CaseFeature], all_benign: list[CaseFeature]
    ) -> bool:
        """若群集特徵與正常案例特徵高度重疊，標記 boundary_risk。"""
        if not all_benign:
            return False
        cluster_sig = set()
        for m in members:
            cluster_sig.update(m.feature_signature)
        if not cluster_sig:
            return False
        overlap_count = 0
        for b in all_benign:
            b_sig = set(b.feature_signature)
            if b_sig and _jaccard(cluster_sig, b_sig) >= 0.5:
                overlap_count += 1
        return overlap_count > 0

    def cluster(
        self,
        extracted_results: list[dict[str, Any]],
        ground_truth_map: dict[str, str],
    ) -> dict[str, Any]:
        """
        執行分群。

        extracted_results: Feature Extractor 輸出的 list of dict。
        ground_truth_map: case_id -> ground_truth (malicious/benign/unknown)。

        回傳包含 clusters 與 summary 的 dict。
        """
        cases: list[CaseFeature] = []
        for ext in extracted_results:
            cid = ext.get("case_id", "")
            gt = ground_truth_map.get(cid, "unknown")
            cases.append(self._build_case_feature(ext, gt))

        malicious_cases = [c for c in cases if c.ground_truth == "malicious"]
        benign_cases = [c for c in cases if c.ground_truth == "benign"]

        # 僅對 malicious 案例進行攻擊模式分群
        clusterable = [
            c for c in malicious_cases if c.feature_signature
        ]

        clusters: list[ClusterResult] = []
        assigned: set[str] = set()

        if len(clusterable) < self.min_cluster_size:
            # 資料不足，不強行分群，標記 pending_pattern
            for c in clusterable:
                clusters.append(
                    ClusterResult(
                        cluster_id=f"singleton_{_sha256(c.case_id)[:8]}",
                        member_case_ids=[c.case_id],
                        feature_signature=c.feature_signature,
                        similarity_score=1.0,
                        cluster_size=1,
                        confidence=0.0,
                        ground_truth_status=c.ground_truth,
                        boundary_risk=self._compute_boundary_risk([c], benign_cases),
                        status="insufficient_data",
                        source_extractor_version=CLUSTERER_VERSION,
                    )
                )
                assigned.add(c.case_id)
        else:
            # 貪心分群
            for c in clusterable:
                if c.case_id in assigned:
                    continue
                group_id = f"cluster_{len(clusters) + 1}"
                group_members = [c]
                assigned.add(c.case_id)
                # 貪心合併相似案例
                for other in clusterable:
                    if other.case_id in assigned:
                        continue
                    sim = self._compute_similarity(c, other)
                    # 不同語意意圖不得輕易合併：若意圖完全無重疊，顯著降低相似度
                    intent_sim = _intent_overlap(c.semantic_intent, other.semantic_intent)
                    effective_sim = sim
                    if intent_sim == 0.0 and c.semantic_intent and other.semantic_intent:
                        effective_sim = sim * 0.5
                    if effective_sim >= self.similarity_threshold:
                        group_members.append(other)
                        assigned.add(other.case_id)
                # 計算群集共同特徵簽名（交集）
                common_sig = set(group_members[0].feature_signature)
                for m in group_members[1:]:
                    common_sig &= set(m.feature_signature)
                # 相似度：成員兩兩平均
                sims = []
                for i in range(len(group_members)):
                    for j in range(i + 1, len(group_members)):
                        sims.append(self._compute_similarity(group_members[i], group_members[j]))
                    avg_sim = sum(sims) / len(sims) if sims else 1.0
                gt_status = self._infer_cluster_ground_truth(group_members)
                boundary_risk = self._compute_boundary_risk(group_members, benign_cases)
                # 置信度：群集大小、平均相似度、是否純惡意
                size_factor = min(1.0, len(group_members) / 3.0)
                purity_factor = 1.0 if gt_status == "confirmed_malicious" else 0.6
                conf = min(0.95, 0.3 + 0.3 * size_factor + 0.2 * avg_sim + 0.2 * purity_factor)
                status = (
                    "confirmed_pattern"
                    if (len(group_members) >= self.min_cluster_size and gt_status == "confirmed_malicious" and not boundary_risk)
                    else "pending_pattern"
                )
                clusters.append(
                    ClusterResult(
                        cluster_id=group_id,
                        member_case_ids=[m.case_id for m in group_members],
                        feature_signature=sorted(common_sig),
                        similarity_score=avg_sim,
                        cluster_size=len(group_members),
                        confidence=round(conf, 4),
                        ground_truth_status=gt_status,
                        boundary_risk=boundary_risk,
                        status=status,
                        source_extractor_version=CLUSTERER_VERSION,
                    )
                )

        # 未分群的 malicious 案例（feature_signature 為空）標記 pending
        for c in malicious_cases:
            if c.case_id not in assigned:
                clusters.append(
                    ClusterResult(
                        cluster_id=f"ungrouped_{_sha256(c.case_id)[:8]}",
                        member_case_ids=[c.case_id],
                        feature_signature=[],
                        similarity_score=0.0,
                        cluster_size=1,
                        confidence=0.0,
                        ground_truth_status=c.ground_truth,
                        boundary_risk=False,
                        status="insufficient_data",
                        source_extractor_version=CLUSTERER_VERSION,
                    )
                )

        summary = {
            "total_cases": len(cases),
            "malicious_cases": len(malicious_cases),
            "benign_cases": len(benign_cases),
            "unknown_cases": len([c for c in cases if c.ground_truth == "unknown"]),
            "cluster_count": len(clusters),
            "confirmed_pattern_count": sum(1 for c in clusters if c.status == "confirmed_pattern"),
            "pending_pattern_count": sum(1 for c in clusters if c.status == "pending_pattern"),
            "insufficient_data_count": sum(1 for c in clusters if c.status == "insufficient_data"),
            "similarity_threshold": self.similarity_threshold,
            "min_cluster_size": self.min_cluster_size,
        }

        return {
            "clusterer_version": CLUSTERER_VERSION,
            "summary": summary,
            "clusters": [c.to_dict() for c in clusters],
        }


__all__ = ["PatternClusterer", "ClusterResult", "CaseFeature", "PROTOTYPE_VERSION"]
