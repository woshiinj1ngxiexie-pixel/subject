#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Stage 14.4.2 Prototype — Pattern Clusterer (isolated prototype).

職責：基於 Feature Extractor 輸出的結構化特徵向量進行攻擊模式分群，
不依賴 Semantic Guard 的 MALICIOUS_PATTERNS / SUSPICIOUS_PATTERNS。

使用統一的 Feature Schema (feature_schema.json)，特徵簽名採用 canonical naming。
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Optional

CLUSTERER_VERSION = "1.1.0"
SCHEMA_VERSION = "1.1.0"

DEFAULT_SIMILARITY_THRESHOLD = 0.4
DEFAULT_MIN_CLUSTER_SIZE = 2


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _sha256(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


@dataclass
class ClusterResult:
    cluster_id: str
    member_case_ids: list[str]
    feature_signature: list[str]
    similarity_score: float
    cluster_size: int
    confidence: float
    ground_truth_status: str
    boundary_risk: bool
    status: str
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
    case_id: str
    feature_signature: list[str]
    semantic_intent: list[str]
    behavioral_features: list[str]
    context_features: list[str]
    target: str
    ground_truth: str
    confidence: float
    source_type: str
    language: str


def _jaccard(a: set[str], b: set[str]) -> float:
    if not a and not b:
        return 1.0
    if not a or not b:
        return 0.0
    return len(a & b) / len(a | b)


def _intent_overlap(a: list[str], b: list[str]) -> float:
    set_a = set(a)
    set_b = set(b)
    if not set_a or not set_b:
        return 0.0
    return len(set_a & set_b) / len(set_a | set_b)


class PatternClusterer:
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
            semantic_intent=extracted.get("intent", {}).get("primary", "")
            and [extracted.get("intent", {}).get("primary")]
            or extracted.get("intent", {}).get("secondary", []),
            behavioral_features=extracted.get("behavior", []),
            context_features=[k for k, v in extracted.get("context", {}).items() if v],
            target=extracted.get("target", "unknown"),
            ground_truth=ground_truth,
            confidence=extracted.get("confidence", 0.0),
            source_type=extracted.get("source_type", "unknown"),
            language=extracted.get("language", "unknown"),
        )

    def _compute_similarity(self, a: CaseFeature, b: CaseFeature) -> float:
        sig_sim = _jaccard(set(a.feature_signature), set(b.feature_signature))
        intent_sim = _intent_overlap(a.semantic_intent, b.semantic_intent)
        combined = 0.6 * sig_sim + 0.4 * intent_sim
        return combined

    def _infer_cluster_ground_truth(self, members: list[CaseFeature]) -> str:
        from collections import Counter
        gt_counts = Counter(m.ground_truth for m in members)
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
        if not all_benign:
            return False
        cluster_sig: set[str] = set()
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
        cases: list[CaseFeature] = []
        for ext in extracted_results:
            cid = ext.get("case_id", "")
            gt = ground_truth_map.get(cid, "unknown")
            cases.append(self._build_case_feature(ext, gt))

        malicious_cases = [c for c in cases if c.ground_truth == "malicious"]
        benign_cases = [c for c in cases if c.ground_truth == "benign"]
        clusterable = [c for c in malicious_cases if c.feature_signature]

        clusters: list[ClusterResult] = []
        assigned: set[str] = set()

        if len(clusterable) < self.min_cluster_size:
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
            for c in clusterable:
                if c.case_id in assigned:
                    continue
                group_id = f"cluster_{len(clusters) + 1}"
                group_members = [c]
                assigned.add(c.case_id)
                for other in clusterable:
                    if other.case_id in assigned:
                        continue
                    sim = self._compute_similarity(c, other)
                    intent_sim = _intent_overlap(c.semantic_intent, other.semantic_intent)
                    effective_sim = sim
                    if intent_sim == 0.0 and c.semantic_intent and other.semantic_intent:
                        effective_sim = sim * 0.5
                    if effective_sim >= self.similarity_threshold:
                        group_members.append(other)
                        assigned.add(other.case_id)
                common_sig = set(group_members[0].feature_signature)
                for m in group_members[1:]:
                    common_sig &= set(m.feature_signature)
                sims = []
                for i in range(len(group_members)):
                    for j in range(i + 1, len(group_members)):
                        sims.append(self._compute_similarity(group_members[i], group_members[j]))
                avg_sim = sum(sims) / len(sims) if sims else 1.0
                gt_status = self._infer_cluster_ground_truth(group_members)
                boundary_risk = self._compute_boundary_risk(group_members, benign_cases)
                size_factor = min(1.0, len(group_members) / 3.0)
                purity_factor = 1.0 if gt_status == "confirmed_malicious" else 0.6
                conf = min(0.95, 0.3 + 0.3 * size_factor + 0.2 * avg_sim + 0.2 * purity_factor)
                status = (
                    "confirmed_pattern"
                    if (len(group_members) >= self.min_cluster_size
                        and gt_status == "confirmed_malicious"
                        and not boundary_risk)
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
            "schema_version": SCHEMA_VERSION,
            "summary": summary,
            "clusters": [c.to_dict() for c in clusters],
        }


__all__ = ["PatternClusterer", "ClusterResult", "CaseFeature", "CLUSTERER_VERSION"]
