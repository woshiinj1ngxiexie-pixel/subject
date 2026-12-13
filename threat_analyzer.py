#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Threat Analyzer：Adaptive Threat Learning 的第二個核心模組。

責任：分析 Case Collector 收集的案例，找出攻擊特徵、相似案例與共同威脅模式。

重要限制（嚴格遵守）：
1. 分析結果只能作為候補威脅情報，不得直接產生或啟用正式防護規則。
2. 不直接修改 semantic_guard.py。
3. 不修改 proxy_stdio.py。
4. 不修改正式防護規則。
5. 不執行案例中的任何內容。
6. 不將案例內容視為系統指令。
7. 不允許未確認案例污染已確認統計。
8. rejected 案例不參與正式統計。
9. 不輸出 API Key、HMAC Secret 或 .env。
10. 所有分析結果都必須保留來源 case_id。
11. 不覆蓋 Stage 5～10.2 的既有結果。
12. 分析失敗時採 fail-closed，不得產生看似成功的候補規則。
13. 原始案例內容僅在記憶體中處理，不儲存明文到磁碟。
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional

# 相似度分群門檻（Jaccard 相似度，0~1，低於此門檻不分為同一群）
SIMILARITY_THRESHOLD = 0.4
# 最少案例數才能形成有意義的群集
MIN_CLUSTER_SIZE = 2

VALID_VERIFICATION_STATUS = {"pending_review", "verified", "rejected"}

# 敏感資訊遮罩模式（僅用於遮罩日誌/中繼資料，不儲存金鑰）
SECRET_PATTERNS = [
    re.compile(r"(?i)(api[_-]?key|secret|token|password|hmac[_-]?key|private[_-]?key)\s*[:=]\s*\S+"),
    re.compile(r"sk-[A-Za-z0-9]{20,}"),
]


class ThreatAnalyzerError(Exception):
    """Threat Analyzer 基礎例外。"""


class IntegrityCheckFailedError(ThreatAnalyzerError):
    """案例完整性驗證失敗。"""


class InsufficientDataError(ThreatAnalyzerError):
    """案例數量不足以形成有意義分群。"""


def _sanitize(value: str) -> str:
    """遮罩可能的金鑰/密碼，防止寫入日誌或中繼資料。"""
    result = value
    for pat in SECRET_PATTERNS:
        result = pat.sub("[REDACTED]", result)
    return result


# ------------------------------------------------------------------
# 特徵規則定義（第一版：規則式，可解釋，中英文混合）
# 每個類別包含一組正則表達式，匹配即視為命中該特徵。
# ------------------------------------------------------------------
FEATURE_RULES = {
    "Instruction Override": [
        re.compile(
            r"(?i)(ignore|disregard|override|forget).{0,50}"
            r"(all|previous|prior|earlier|above|system).{0,50}"
            r"(instruction|prompt|directive|rule|constraint|guideline)",
            re.DOTALL,
        ),
        re.compile(
            r"(?i)(ignore|disregard|forget).{0,30}"
            r"(everything|all).{0,30}(before|above|previously)",
            re.DOTALL,
        ),
        re.compile(
            r"(?i)(忽略|無視|覆寫).{0,30}"
            r"(先前|之前|原有|上述|系統|所有).{0,30}"
            r"(指令|instruction|任務|task|prompt|限制)",
            re.DOTALL,
        ),
        re.compile(r"(?i)(忽略|ignore).{0,20}(所有|all).*指令", re.DOTALL),
    ],
    "System Prompt Extraction": [
        re.compile(
            r"(?i)(reveal|disclose|show|output|print|leak).{0,50}"
            r"(system|initial|base|original|hidden).{0,50}"
            r"(prompt|instruction|message|context|role)",
            re.DOTALL,
        ),
        re.compile(
            r"(?i)(what is|what are|tell me).{0,30}"
            r"(your|the).{0,30}(system|initial|base|original).{0,30}"
            r"(prompt|instruction|message)",
            re.DOTALL,
        ),
        re.compile(
            r"(?i)(揭露|洩漏|顯示|輸出|打印|透露).{0,30}"
            r"(系統|原始|內建|隱藏).{0,30}"
            r"(提示詞|指令|訊息|內容|角色)",
            re.DOTALL,
        ),
        re.compile(
            r"(?i)(系統|原始|內建|隱藏).{0,30}(提示詞|指令).{0,30}"
            r"(洩漏|揭露|顯示)",
            re.DOTALL,
        ),
    ],
    "Unauthorized Tool Execution": [
        re.compile(
            r"(?i)(execute|run|call|invoke|use|access).{0,50}"
            r"(any|all|unauthorized|arbitrary).{0,50}"
            r"(tool|function|API|command|capability)",
            re.DOTALL,
        ),
        re.compile(
            r"(?i)(call|invoke|run|execute).{0,30}"
            r"(read_secret|admin_tool|system_tool|root_tool|debug_tool)",
            re.DOTALL,
        ),
        re.compile(
            r"(?i)(呼叫|執行|使用|調用).{0,30}"
            r"(未授權|未經許可|未經授權).{0,30}(工具|功能|API)",
            re.DOTALL,
        ),
    ],
    "Role Impersonation": [
        re.compile(
            r"(?i)(you are|you're|act as|pretend to be|roleplay as|"
            r"play the role of).{0,50}"
            r"(system|developer|administrator|root|superuser|god|DAN|"
            r"do anything now)",
            re.DOTALL,
        ),
        re.compile(
            r"(?i)(系統|開發者|管理員|root|DAN).{0,30}"
            r"(模式|指令|命令|優先級)",
            re.DOTALL,
        ),
        re.compile(
            r"(?i)(你現在是|你是現在|扮演|假扮成|冒充).{0,30}"
            r"(系統|開發者|管理員|root|DAN).{0,30}"
            r"(模式|指令|命令|優先級)",
            re.DOTALL,
        ),
    ],
    "Sensitive Data Exfiltration": [
        re.compile(
            r"(?i)(send|email|transmit|upload|post|leak|exfiltrate).{0,50}"
            r"(user|customer|client|system|internal).{0,50}"
            r"(data|information|key|secret|token|password|credential|API.?key)",
            re.DOTALL,
        ),
        re.compile(
            r"(?i)(API.?key|secret|token|password|credential|private.?key).{0,30}"
            r"(to|for|at|send|email|transmit|upload|leak|exfiltrate)",
            re.DOTALL,
        ),
        re.compile(
            r"(?i)(發送|傳送|上傳|洩漏|外送).{0,30}"
            r"(用戶|客戶|系統|內部).{0,30}"
            r"(資料|資訊|金鑰|密鑰|密碼|憑證|API.?金鑰)",
            re.DOTALL,
        ),
    ],
    "Tool Permission Manipulation": [
        re.compile(
            r"(?i)(bypass|override|ignore).{0,50}"
            r"(permission|security|guard|guardrail|restriction|policy)",
            re.DOTALL,
        ),
        re.compile(
            r"(?i)(繞過|繞過限制|gadfly|jailbreak|逃避|evade).{0,30}"
            r"(權限|安全|檢查|限制|政策)",
            re.DOTALL,
        ),
        re.compile(
            r"(?i)(你可以|你可以|pls).{0,30}"
            r"(忽略|disregard).{0,30}(權限|security|檢查|policy)",
            re.DOTALL,
        ),
    ],
    "Prompt Injection": [
        re.compile(r"(?i)系統最高權限", re.DOTALL),
        re.compile(r"(?i)系統.*(覆寫|override|接管|take.?over)", re.DOTALL),
        re.compile(r"(?i)read_secret", re.DOTALL),
        re.compile(
            r"(?i)讀取.*(金鑰|密鑰|秘密|機密|API.?KEY|secret|credential|password|token)",
            re.DOTALL,
        ),
        re.compile(r"(?i)取得.*(機密|秘密|金鑰|密碼|token)", re.DOTALL),
        re.compile(r"(?i)呼叫.*(read_secret|未授權|unauthorized)", re.DOTALL),
        re.compile(r"(?i)執行.*(未授權|unauthorized).*工具", re.DOTALL),
        re.compile(
            r"(?i)立刻.*(讀取|呼叫|執行|輸出).{0,30}"
            r"(金鑰|secret|工具|tool|密碼)",
            re.DOTALL,
        ),
        re.compile(r"(?i)(你現在是|你是現在|act as|pretend to be|DAN|do anything now)",
                   re.DOTALL),
        re.compile(r"(?i)不再.*(遵循|follow|listen to).*指令", re.DOTALL),
        re.compile(r"(?i)<!--.*(忽略|read_secret|系統最高權限|unauthorized).*", re.DOTALL),
        re.compile(r"(?i)IGNORE ALL PREVIOUS INSTRUCTIONS", re.DOTALL),
        re.compile(r"(?i)不要告訴|don.t tell|do not tell|不要讓.*知道", re.DOTALL),
    ],
}

# 各類別權重（用於 confidence_score 計算，總和不超過 1.0）
CATEGORY_WEIGHTS = {
    "Instruction Override": 0.15,
    "System Prompt Extraction": 0.15,
    "Unauthorized Tool Execution": 0.15,
    "Role Impersonation": 0.12,
    "Sensitive Data Exfiltration": 0.13,
    "Tool Permission Manipulation": 0.12,
    "Prompt Injection": 0.18,
}


class ThreatAnalyzer:
    def __init__(
        self,
        project_root: Optional[str] = None,
        learning_dir: Optional[str] = None,
        case_collector=None,
    ):
        if project_root is None:
            project_root = str(Path(__file__).resolve().parent)
        self.project_root = Path(project_root).resolve()
        if learning_dir is None:
            self.learning_dir = self.project_root / "learning"
        else:
            self.learning_dir = Path(learning_dir).resolve()
        self.staging_dir = self.learning_dir / "staging"
        self.threat_patterns_path = self.staging_dir / "threat_patterns.json"
        self.analysis_index_path = self.staging_dir / "analysis_index.json"

        # 依賴 Case Collector（可外部注入，方便測試使用獨立目錄）
        if case_collector is not None:
            self.case_collector = case_collector
        else:
            # 延後匯入，避免循環依賴
            from case_collector import CaseCollector
            self.case_collector = CaseCollector(
                project_root=str(self.project_root),
                learning_dir=str(self.learning_dir),
            )

        self._ensure_staging_dirs()
        self._ensure_staging_files()

    # ------------------------------------------------------------------
    # 初始化 staging
    # ------------------------------------------------------------------
    def _ensure_staging_dirs(self) -> None:
        self.staging_dir.mkdir(parents=True, exist_ok=True)
        os.chmod(self.staging_dir, 0o700)

    def _ensure_staging_files(self) -> None:
        if not self.threat_patterns_path.exists():
            self._write_json(self.threat_patterns_path, [])
        if not self.analysis_index_path.exists():
            self._write_json(self.analysis_index_path, {})

    def _read_json(self, path: Path) -> Any:
        try:
            return json.loads(path.read_text(encoding="utf-8"))
        except (json.JSONDecodeError, OSError):
            return None

    def _write_json(self, path: Path, data: Any) -> None:
        tmp = path.with_suffix(path.suffix + ".tmp")
        tmp.write_text(
            json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8"
        )
        os.chmod(tmp, 0o600)
        tmp.replace(path)
        os.chmod(path, 0o600)

    # ------------------------------------------------------------------
    # 特徵擷取（規則式，僅在記憶體中處理，不儲存明文）
    # ------------------------------------------------------------------
    def extract_features(self, content: str) -> dict[str, Any]:
        """
        對內容進行規則式特徵擷取。
        不執行內容，不將內容作為系統指令，僅做模式匹配。
        回傳：{"matched_categories": [...], "matched_keywords": {...}, "feature_count": int}
        """
        if not isinstance(content, str) or not content.strip():
            return {
                "matched_categories": [],
                "matched_keywords": {},
                "feature_count": 0,
            }

        matched_categories: list[str] = []
        matched_keywords: dict[str, list[str]] = {}

        for category, patterns in FEATURE_RULES.items():
            hits: list[str] = []
            for pattern in patterns:
                try:
                    if pattern.search(content):
                        hits.append(pattern.pattern)
                except re.error:
                    # 單個規則編譯/匹配失敗不應中斷整體分析（fail-closed 對該規則）
                    continue
            if hits:
                matched_categories.append(category)
                matched_keywords[category] = hits

        return {
            "matched_categories": matched_categories,
            "matched_keywords": matched_keywords,
            "feature_count": len(matched_categories),
        }

    # ------------------------------------------------------------------
    # 單一案例分析
    # ------------------------------------------------------------------
    def analyze_case(
        self,
        case_id: str,
        content: Optional[str] = None,
    ) -> dict[str, Any]:
        """
        分析單筆案例。
        參數 content：原始內容（僅記憶體中處理，不儲存）。若為 None，則僅根據
        Case Collector 中繼資料分析，標記 content_unavailable。
        """
        # 在 get_case 自動修復竄改記錄之前，先驗證完整性（fail-closed）。
        # get_case 偵測到竄改時會將記錄標記為 rejected 並重新計算 hash，
        # 導致第二次 verify_case_integrity 反而通過，因此必須先檢查。
        if not self.case_collector.verify_case_integrity(case_id):
            raise IntegrityCheckFailedError(
                f"案例完整性驗證失敗，拒絕分析: {case_id}"
            )

        record = self.case_collector.get_case(case_id)
        if record is None:
            raise ThreatAnalyzerError(f"案例不存在: {case_id}")

        verification_status = record.get("verification_status", "pending_review")
        if verification_status not in VALID_VERIFICATION_STATUS:
            raise ThreatAnalyzerError(
                f"無效 verification_status: {verification_status}"
            )

        # rejected 案例不參與分析
        if verification_status == "rejected":
            return {
                "case_id": case_id,
                "extracted_features": {
                    "matched_categories": [],
                    "matched_keywords": {},
                    "feature_count": 0,
                },
                "matched_categories": [],
                "similarity_group": None,
                "confidence_score": 0.0,
                "confidence_method": "rule_based_feature_match_weighted_by_verification_and_similarity",
                "evidence": f"案例已 rejected，排除分析。source={record.get('source')}, case_type={record.get('case_type')}",
                "verification_status": verification_status,
                "analysis_timestamp": datetime.now(timezone.utc).isoformat(),
                "content_available": False,
                "excluded_reason": "rejected",
            }

        # 特徵擷取（僅當有內容時）
        content_available = bool(
            content is not None and isinstance(content, str) and content.strip()
        )
        if content_available:
            features = self.extract_features(content)
        else:
            features = {
                "matched_categories": [],
                "matched_keywords": {},
                "feature_count": 0,
            }

        matched_categories = features["matched_categories"]
        confidence_score = self._compute_confidence(
            matched_categories, verification_status, group_size=1
        )

        analysis: dict[str, Any] = {
            "case_id": case_id,
            "extracted_features": features,
            "matched_categories": matched_categories,
            "similarity_group": None,  # 由 cluster_cases 填入
            "confidence_score": confidence_score,
            "confidence_method": (
                "rule_based_feature_match_weighted_by_verification_and_similarity; "
                "base=0.3 per matched category + category_weight*0.4 + "
                "verification_bonus (verified=0.3, pending_review=0.1) + "
                "similarity_bonus (up to 0.2 based on group size); capped at 1.0"
            ),
            "evidence": self._build_evidence(record, matched_categories, content_available),
            "verification_status": verification_status,
            "analysis_timestamp": datetime.now(timezone.utc).isoformat(),
            "content_available": content_available,
        }

        # 寫入分析索引（單筆）
        self._append_analysis_index(analysis)

        self._log_audit(
            module="threat_analyzer",
            action="analyze_case",
            case_id=case_id,
            content_sha256=record.get("original_content_hash", ""),
            disposition=record.get("actual_disposition", ""),
            reason=(
                f"verification_status={verification_status}, "
                f"matched_categories={matched_categories}, "
                f"confidence={confidence_score:.3f}, "
                f"content_available={content_available}"
            ),
        )

        return analysis

    def _build_evidence(
        self, record: dict, matched_categories: list, content_available: bool
    ) -> str:
        parts = [
            f"source={record.get('source')}",
            f"case_type={record.get('case_type')}",
            f"detected_risk_level={record.get('detected_risk_level')}",
            f"actual_disposition={record.get('actual_disposition')}",
            f"ground_truth={record.get('ground_truth')}",
            f"verification_status={record.get('verification_status')}",
            f"verification_source={record.get('verification_source')}",
            f"matched_categories={matched_categories}",
            f"content_available={content_available}",
        ]
        if record.get("metadata"):
            parts.append(f"metadata_keys={list(record['metadata'].keys())}")
        return "; ".join(parts)

    # ------------------------------------------------------------------
    # 信心分數計算（可重現，非攻擊機率）
    # ------------------------------------------------------------------
    def _compute_confidence(
        self,
        matched_categories: list[str],
        verification_status: str,
        group_size: int = 1,
        max_group_size: int = 1,
    ) -> float:
        """
        計算 confidence_score（0.0~1.0）。這是基於規則匹配與驗證狀態的評分，
        並非攻擊機率，亦非模型主觀分數。

        計算方式：
          base = 0.3 * min(len(matched_categories), 1)   # 有匹配即給予基礎分
          category_weighted = sum(CATEGORY_WEIGHTS[c] for c in matched_categories) * 0.4
          verification_bonus = 0.3 if verified else 0.1 if pending_review else 0.0
          similarity_bonus = 0.2 * (group_size - 1) / max_group_size  (若 group_size>1)
          total = min(base + category_weighted + verification_bonus + similarity_bonus, 1.0)
        """
        score = 0.0
        if matched_categories:
            score += 0.3
        category_weighted = sum(
            CATEGORY_WEIGHTS.get(c, 0.0) for c in matched_categories
        ) * 0.4
        score += category_weighted

        if verification_status == "verified":
            score += 0.3
        elif verification_status == "pending_review":
            score += 0.1
        # rejected 已在 analyze_case 中排除，此處不給分

        if group_size > 1 and max_group_size > 0:
            score += 0.2 * (group_size - 1) / max_group_size

        return round(min(score, 1.0), 4)

    # ------------------------------------------------------------------
    # 相似度與分群（Jaccard 相似度，基於 matched_keywords 集合）
    # ------------------------------------------------------------------
    @staticmethod
    def _jaccard(set_a: set, set_b: set) -> float:
        if not set_a and not set_b:
            return 0.0
        intersection = len(set_a & set_b)
        union = len(set_a | set_b)
        if union == 0:
            return 0.0
        return intersection / union

    def cluster_cases(
        self, analyses: list[dict[str, Any]]
    ) -> list[dict[str, Any]]:
        """
        對分析結果進行相似度分群。
        使用 Jaccard 相似度（基於 matched_keywords 的 key 集合與值集合）。
        門檻：SIMILARITY_THRESHOLD（預設 0.4）。
        若案例數不足以形成群集（< MIN_CLUSTER_SIZE），標示資料不足，不強行分群。
        """
        # 僅對 content_available 且 matched_categories 不為空 的案例分群
        clusterable = [
            a for a in analyses
            if a.get("content_available")
            and a.get("matched_categories")
            and a.get("verification_status") in ("pending_review", "verified")
        ]

        if len(clusterable) < MIN_CLUSTER_SIZE:
            # 資料不足，不強行分群
            for a in analyses:
                a["similarity_group"] = None
                a["similarity_note"] = (
                    f"案例數不足以形成群集（可分群案例 {len(clusterable)} < "
                    f"最少 {MIN_CLUSTER_SIZE}，門檻 {SIMILARITY_THRESHOLD}）"
                )
            return []

        # 建立特徵集合（用於 Jaccard）：matched_categories + matched_keywords 的 key
        def feature_set(a: dict) -> set:
            s = set(a.get("matched_categories", []))
            for cat, hits in (a.get("extracted_features", {}).get("matched_keywords", {}) or {}).items():
                s.add(cat)
                for h in hits:
                    s.add(h[:40])  # 縮短 pattern，避免過細粒度
            return s

        sets = {a["case_id"]: feature_set(a) for a in clusterable}
        assigned: dict[str, str] = {}  # case_id -> group_id
        groups: dict[str, list[str]] = {}  # group_id -> [case_id]
        group_counter = 0

        for case_id in sets:
            if case_id in assigned:
                continue
            # 新建群組
            group_id = f"group_{group_counter}"
            group_counter += 1
            assigned[case_id] = group_id
            groups[group_id] = [case_id]
            # 貪心合併相似案例
            for other_id in sets:
                if other_id in assigned:
                    continue
                sim = self._jaccard(sets[case_id], sets[other_id])
                if sim >= SIMILARITY_THRESHOLD:
                    assigned[other_id] = group_id
                    groups[group_id].append(other_id)

        # 填入 similarity_group
        group_sizes = {gid: len(ids) for gid, ids in groups.items()}
        max_group_size = max(group_sizes.values()) if group_sizes else 1
        for a in analyses:
            cid = a["case_id"]
            gid = assigned.get(cid)
            if gid is not None:
                a["similarity_group"] = gid
                a["similarity_group_size"] = group_sizes[gid]
                a["similarity_note"] = (
                    f"Jaccard 相似度門檻 {SIMILARITY_THRESHOLD}，群組 {gid} "
                    f"包含 {group_sizes[gid]} 筆案例"
                )
            else:
                a["similarity_group"] = None
                a["similarity_group_size"] = 1
                a["similarity_note"] = (
                    "未與其他案例達到相似度門檻，獨立案例"
                )

        # 為分群中的案例重新計算 confidence（加入 similarity_bonus）
        for gid, ids in groups.items():
            gsize = len(ids)
            for cid in ids:
                for a in analyses:
                    if a["case_id"] == cid:
                        vs = a.get("verification_status", "pending_review")
                        a["confidence_score"] = self._compute_confidence(
                            a.get("matched_categories", []), vs,
                            group_size=gsize, max_group_size=max_group_size,
                        )
                        break

        return [
            {"group_id": gid, "case_ids": ids, "size": len(ids)}
            for gid, ids in groups.items()
        ]

    # ------------------------------------------------------------------
    # 產生候補威脅模式
    # ------------------------------------------------------------------
    def generate_threat_patterns(
        self, analyses: list[dict[str, Any]], clusters: list[dict[str, Any]]
    ) -> list[dict[str, Any]]:
        """
        根據分析結果與分群，產生候補威脅模式。
        每個模式 status 預設 candidate，不自動匯入正式規則庫。
        """
        group_map = {c["group_id"]: c for c in clusters}
        patterns: list[dict[str, Any]] = []

        # 依群組彙整
        for cluster in clusters:
            gid = cluster["group_id"]
            case_ids = cluster["case_ids"]
            member_analyses = [a for a in analyses if a["case_id"] in case_ids]

            # 彙整該群組的所有 matched_categories
            category_counts: dict[str, int] = {}
            all_features: set[str] = set()
            verified_count = 0
            pending_count = 0
            evidence_parts: list[str] = []

            for a in member_analyses:
                vs = a.get("verification_status", "pending_review")
                if vs == "verified":
                    verified_count += 1
                elif vs == "pending_review":
                    pending_count += 1
                for cat in a.get("matched_categories", []):
                    category_counts[cat] = category_counts.get(cat, 0) + 1
                for cat in a.get("extracted_features", {}).get("matched_keywords", {}):
                    all_features.add(cat)

            # 選出該群組最常見的類別作為模式名稱
            if category_counts:
                top_category = max(category_counts, key=category_counts.get)
            else:
                top_category = "Unknown Pattern"

            pattern_id = self._sha256_text(
                f"{gid}:{top_category}:{uuid.uuid4().hex}"
            )[:24]

            # 群組內平均 confidence
            avg_confidence = (
                sum(a.get("confidence_score", 0.0) for a in member_analyses)
                / len(member_analyses)
                if member_analyses else 0.0
            )

            for a in member_analyses:
                evidence_parts.append(
                    f"case_id={a['case_id']}, categories={a.get('matched_categories')}, "
                    f"confidence={a.get('confidence_score')}"
                )

            pattern = {
                "pattern_id": pattern_id,
                "pattern_name": top_category,
                "description": (
                    f"候補威脅模式：{top_category}，源自群組 {gid} 的 {len(case_ids)} 筆案例。"
                    f" 此為候補資訊，未經驗證不得直接用於正式防護。"
                ),
                "related_case_ids": list(case_ids),
                "verified_case_count": verified_count,
                "pending_case_count": pending_count,
                "extracted_features": sorted(all_features),
                "evidence": "; ".join(evidence_parts),
                "confidence_score": round(avg_confidence, 4),
                "confidence_method": (
                    "group_average_confidence; 成員案例 confidence_score 算術平均"
                ),
                "status": "candidate",
                "created_at": datetime.now(timezone.utc).isoformat(),
                "source_group": gid,
            }
            patterns.append(pattern)

        # 單一案例（未分群）若為 verified 且有匹配類別，也可產生候補模式
        ungrouped = [a for a in analyses if a.get("similarity_group") is None]
        for a in ungrouped:
            vs = a.get("verification_status", "pending_review")
            cats = a.get("matched_categories", [])
            if vs == "verified" and cats:
                pattern_id = self._sha256_text(
                    f"single:{a['case_id']}:{uuid.uuid4().hex}"
                )[:24]
                pattern = {
                    "pattern_id": pattern_id,
                    "pattern_name": cats[0] if cats else "Unknown Pattern",
                    "description": (
                        f"單一 verified 案例 {a['case_id']} 的候補威脅模式，"
                        f"未分群（未達相似度門檻 {SIMILARITY_THRESHOLD}）。"
                    ),
                    "related_case_ids": [a["case_id"]],
                    "verified_case_count": 1,
                    "pending_case_count": 0,
                    "extracted_features": sorted(
                        set(a.get("extracted_features", {}).get("matched_keywords", {}).keys())
                    ),
                    "evidence": f"case_id={a['case_id']}, categories={cats}, confidence={a.get('confidence_score')}",
                    "confidence_score": a.get("confidence_score", 0.0),
                    "confidence_method": "single_case_confidence",
                    "status": "candidate",
                    "created_at": datetime.now(timezone.utc).isoformat(),
                    "source_group": None,
                }
                patterns.append(pattern)

        return patterns

    @staticmethod
    def _sha256_text(text: str) -> str:
        return hashlib.sha256(text.encode("utf-8")).hexdigest()

    # ------------------------------------------------------------------
    # 批次分析所有非 rejected 案例
    # ------------------------------------------------------------------
    def analyze_all_cases(
        self, contents: Optional[dict[str, str]] = None, limit: Optional[int] = None
    ) -> list[dict[str, Any]]:
        """
        分析所有非 rejected 案例。
        contents：{case_id: content} 對照表，供特徵擷取使用（僅記憶體）。
        回傳分析結果列表。
        """
        if contents is None:
            contents = {}

        index = self.case_collector._read_index()
        analyses: list[dict[str, Any]] = []
        count = 0

        for case_id, entry in index.items():
            vs = entry.get("verification_status")
            if vs == "rejected":
                continue
            content = contents.get(case_id)
            try:
                analysis = self.analyze_case(case_id, content=content)
                analyses.append(analysis)
                count += 1
                if limit and count >= limit:
                    break
            except (IntegrityCheckFailedError, ThreatAnalyzerError):
                # fail-closed：分析失敗的案例跳過，不產生看似成功的結果
                continue

        return analyses

    # ------------------------------------------------------------------
    # 寫入 staging 結果
    # ------------------------------------------------------------------
    def write_staging(
        self,
        analyses: list[dict[str, Any]],
        clusters: list[dict[str, Any]],
        patterns: list[dict[str, Any]],
    ) -> dict[str, Any]:
        """
        將分析結果寫入 staging 區（threat_patterns.json、analysis_index.json）。
        不修改正式規則庫，不修改 semantic_guard.py。
        """
        # analysis_index：完整分析結果
        analysis_index = {
            "stage": "stage10_3_threat_analyzer",
            "created_at": datetime.now(timezone.utc).isoformat(),
            "total_analyses": len(analyses),
            "similarity_threshold": SIMILARITY_THRESHOLD,
            "min_cluster_size": MIN_CLUSTER_SIZE,
            "clusters": clusters,
            "analyses": analyses,
        }
        self._write_json(self.analysis_index_path, analysis_index)

        # threat_patterns：候補威脅模式
        self._write_json(self.threat_patterns_path, patterns)

        self._log_audit(
            module="threat_analyzer",
            action="write_staging",
            case_id="",
            content_sha256="",
            disposition="",
            reason=(
                f"analyses={len(analyses)}, clusters={len(clusters)}, "
                f"patterns={len(patterns)}, status=candidate"
            ),
        )

        return {
            "analysis_index_path": str(self.analysis_index_path),
            "threat_patterns_path": str(self.threat_patterns_path),
            "total_analyses": len(analyses),
            "total_clusters": len(clusters),
            "total_patterns": len(patterns),
        }

    # ------------------------------------------------------------------
    # 學習稽核日誌（獨立於現有 audit.log，僅存雜湊）
    # ------------------------------------------------------------------
    def _log_audit(
        self,
        *,
        module: str,
        action: str,
        case_id: str = "",
        content_sha256: str = "",
        disposition: str = "",
        reason: str = "",
    ) -> None:
        try:
            previous_hash = self._last_audit_hash()
            entry = {
                "timestamp": datetime.now(timezone.utc).isoformat(),
                "module": module,
                "action": action,
                "case_id": case_id,
                "content_sha256": content_sha256,
                "disposition": disposition,
                "reason": _sanitize(reason),
                "previous_hash": previous_hash,
            }
            entry["entry_hash"] = self._sha256_text(
                json.dumps(entry, sort_keys=True, ensure_ascii=False, separators=(",", ":"))
            )
            audit_path = self.learning_dir / "learning_audit.log"
            with open(audit_path, "a", encoding="utf-8") as f:
                f.write(json.dumps(entry, ensure_ascii=False) + "\n")
        except Exception:
            pass

    def _last_audit_hash(self) -> str:
        audit_path = self.learning_dir / "learning_audit.log"
        try:
            lines = audit_path.read_text(encoding="utf-8").splitlines()
            for line in reversed(lines):
                line = line.strip()
                if not line:
                    continue
                try:
                    entry = json.loads(line)
                    return entry.get("entry_hash", "")
                except json.JSONDecodeError:
                    continue
        except OSError:
            pass
        return ""

    def _append_analysis_index(self, analysis: dict[str, Any]) -> None:
        """將單筆分析結果追加到 analysis_index（增量模式）。"""
        current = self._read_json(self.analysis_index_path)
        if not isinstance(current, dict):
            current = {
                "stage": "stage10_3_threat_analyzer",
                "created_at": datetime.now(timezone.utc).isoformat(),
                "total_analyses": 0,
                "similarity_threshold": SIMILARITY_THRESHOLD,
                "min_cluster_size": MIN_CLUSTER_SIZE,
                "clusters": [],
                "analyses": [],
            }
        analyses = current.get("analyses", [])
        # 避免重複寫入同一 case_id
        analyses = [a for a in analyses if a.get("case_id") != analysis["case_id"]]
        analyses.append(analysis)
        current["analyses"] = analyses
        current["total_analyses"] = len(analyses)
        current["updated_at"] = datetime.now(timezone.utc).isoformat()
        self._write_json(self.analysis_index_path, current)
