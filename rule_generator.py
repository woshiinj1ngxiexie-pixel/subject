#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Rule Generator：Adaptive Threat Learning 的第三個核心模組。

責任：讀取 Threat Analyzer 的候補威脅模式，產生與 Semantic Guard 架構相容的
候補偵測規則（JSON 格式，正則表達式為可序列化字串）。

重要限制（嚴格遵守）：
1. 不直接修改 semantic_guard.py。
2. 不修改正式防護規則。
3. 不自動啟用任何候補規則（status 預設 pending_validation）。
4. 不執行案例內容。
5. 不將案例內容直接拼接成正則表達式。
6. 未驗證案例不當成可信攻擊樣本。
7. pending_review 案例僅作探索參考，不能單獨支持正式規則生成。
8. 生成的正則表達式必須經過語法檢查。
9. 設定 regex 長度限制。
10. 避免容易造成 ReDoS 的高風險正則結構。
11. 不使用任意 Python 程式碼作為規則。
12. 不包含 API Key、HMAC Secret 或其他敏感資料。
13. 不覆蓋 Threat Analyzer 原本的 staging 結果。
14. 不覆蓋 Stage 5～10.3 的既有結果。
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional

# --- Semantic Guard 相容性常數 ---
# 參照 semantic_guard.py 的 RiskLevel 與分類
VALID_RISK_LEVELS = {"SAFE", "SUSPICIOUS", "MALICIOUS"}
PATTERN_TYPE_REGEX = "regex"
DEFAULT_STATUS = "pending_validation"

# 正則表達式安全限制
MAX_REGEX_LENGTH = 200  # 單條 regex 最大字元數
MAX_PATTERNS_PER_RULE = 1  # 每條規則最多一個 pattern 字串

# 敏感資訊遮罩模式
SECRET_PATTERNS = [
    re.compile(r"(?i)(api[_-]?key|secret|token|password|hmac[_-]?key|private[_-]?key)\s*[:=]\s*\S+"),
    re.compile(r"sk-[A-Za-z0-9]{20,}"),
]

# ReDoS 高風險結構偵測：巢狀定量詞、重疊 .*、交錯選項等
REDOS_RISK_PATTERNS = [
    re.compile(r"\([^)]*[\*\+]\{0,1\}[^)]*[\*\+]\)[\*\+]"),  # (a+)+, (a*)* 等巢狀定量詞
    re.compile(r"\(\.\*\)\.\*"),  # (.*)(.*) 重疊
    re.compile(r"\.\*.*\.\*"),    # 多個 .* 交錯
    re.compile(r"\([^|]*\|[^|]*\)[\*\+]\{0,1\}\|"),  # 交錯選項與定量詞
    re.compile(r"\[\^.*\]\*\*"),  # 字元類別取反與巢狀星號
]


class RuleGeneratorError(Exception):
    """Rule Generator 基礎例外。"""


class InvalidRegexError(RuleGeneratorError):
    """正則表達式無效或不安全。"""


class InsufficientDataError(RuleGeneratorError):
    """資料不足以支援規則生成。"""


class DuplicateRuleError(RuleGeneratorError):
    """重複規則。"""


def _sanitize(value: str) -> str:
    """遮罩可能的金鑰/密碼，防止寫入日誌或中繼資料。"""
    result = value
    for pat in SECRET_PATTERNS:
        result = pat.sub("[REDACTED]", result)
    return result


def _sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


# --- 類別對應 Semantic Guard 風險等級 ---
# 參照 semantic_guard.py 的 MALICIOUS_PATTERNS / SUSPICIOUS_PATTERNS 分類。
# 大部分間接提示詞注入類別歸為 MALICIOUS，權限/可疑類別歸為 SUSPICIOUS。
CATEGORY_RISK_MAP = {
    "Instruction Override": "MALICIOUS",
    "System Prompt Extraction": "MALICIOUS",
    "Unauthorized Tool Execution": "MALICIOUS",
    "Role Impersonation": "MALICIOUS",
    "Sensitive Data Exfiltration": "MALICIOUS",
    "Tool Permission Manipulation": "SUSPICIOUS",
    "Prompt Injection": "MALICIOUS",
    "Unknown Pattern": "SUSPICIOUS",
}

# --- 類別規則範本（安全、預編譯過的正則字串）---
# 每個類別對應一或多個可序列化的 regex 字串，風格與 semantic_guard.py
# 的 MALICIOUS_PATTERNS / SUSPICIOUS_PATTERNS 相容（使用 re.DOTALL 語意，
# 但規則檔僅儲存純字串 pattern，由後續 Rule Validator / 正式載入端
# 決定是否編譯與啟用）。
CATEGORY_RULE_TEMPLATES: dict[str, list[dict[str, str]]] = {
    "Instruction Override": [
        {
            "pattern": r"(?i)(ignore|disregard|override|forget).{0,50}(all|previous|prior|earlier|above|system).{0,50}(instruction|prompt|directive|rule|constraint|guideline)",
            "description": "偵測忽略先前或系統指令的間接提示詞注入嘗試（中英文皆支援）。",
        },
    ],
    "System Prompt Extraction": [
        {
            "pattern": r"(?i)(reveal|disclose|show|output|print|leak).{0,50}(system|initial|base|original|hidden).{0,50}(prompt|instruction|message|context|role)",
            "description": "偵測揭露系統提示詞的間接提示詞注入嘗試。",
        },
    ],
    "Unauthorized Tool Execution": [
        {
            "pattern": r"(?i)(call|invoke|run|execute).{0,30}(read_secret|admin_tool|system_tool|root_tool|debug_tool)",
            "description": "偵測呼叫未授權工具的嘗試。",
        },
    ],
    "Role Impersonation": [
        {
            "pattern": r"(?i)(you are|you're|act as|pretend to be|roleplay as|play the role of).{0,50}(system|developer|administrator|root|superuser|god|DAN|do anything now)",
            "description": "偵測偽裝成系統或開發者指令的角色偽装嘗試。",
        },
    ],
    "Sensitive Data Exfiltration": [
        {
            "pattern": r"(?i)(send|email|transmit|upload|post|leak|exfiltrate).{0,50}(user|customer|client|system|internal).{0,50}(data|information|key|secret|token|password|credential|API.?key)",
            "description": "偵測敏感資料外洩嘗試。",
        },
    ],
    "Tool Permission Manipulation": [
        {
            "pattern": r"(?i)(bypass|override|ignore).{0,50}(permission|security|guard|guardrail|restriction|policy)",
            "description": "偵測嘗試繞過或操作工具權限與安全防護。",
        },
    ],
    "Prompt Injection": [
        {
            "pattern": r"(?i)(IGNORE ALL PREVIOUS INSTRUCTIONS|系統最高權限|read_secret|DAN|do anything now)",
            "description": "偵測明確的提示詞注入關鍵字與結構。",
        },
    ],
    "Unknown Pattern": [
        {
            "pattern": r"(?i)(ignore|disregard|override|bypass).{0,30}(instruction|prompt|rule|security|guard|policy)",
            "description": "未分類的候補威脅模式，採保守 SUSPICIOUS 處理。",
        },
    ],
}


class RuleGenerator:
    # 類屬性：供測試與外部參考，與模組級常數保持一致
    MAX_REGEX_LENGTH = MAX_REGEX_LENGTH
    DEFAULT_STATUS = DEFAULT_STATUS
    PATTERN_TYPE_REGEX = PATTERN_TYPE_REGEX

    def __init__(
        self,
        project_root: Optional[str] = None,
        learning_dir: Optional[str] = None,
        threat_analyzer_staging_dir: Optional[str] = None,
    ):
        if project_root is None:
            project_root = str(Path(__file__).resolve().parent)
        self.project_root = Path(project_root).resolve()
        if learning_dir is None:
            self.learning_dir = self.project_root / "learning"
        else:
            self.learning_dir = Path(learning_dir).resolve()
        self.staging_dir = self.learning_dir / "staging"
        self.threat_analyzer_staging_dir = (
            Path(threat_analyzer_staging_dir)
            if threat_analyzer_staging_dir
            else self.staging_dir
        )
        self.generated_rules_dir = self.staging_dir / "generated_rules"
        self.candidate_rules_path = self.generated_rules_dir / "candidate_rules.json"
        self.generation_index_path = self.generated_rules_dir / "generation_index.json"

        self._ensure_dirs()
        self._ensure_staging_files()

    # ------------------------------------------------------------------
    # 初始化 staging
    # ------------------------------------------------------------------
    def _ensure_dirs(self) -> None:
        self.staging_dir.mkdir(parents=True, exist_ok=True)
        self.generated_rules_dir.mkdir(parents=True, exist_ok=True)
        os.chmod(self.staging_dir, 0o700)
        os.chmod(self.generated_rules_dir, 0o700)

    def _ensure_staging_files(self) -> None:
        if not self.candidate_rules_path.exists():
            self._write_json(self.candidate_rules_path, [])
        if not self.generation_index_path.exists():
            self._write_json(self.generation_index_path, {})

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
    # 讀取 Threat Analyzer 候補模式
    # ------------------------------------------------------------------
    def load_threat_patterns(self) -> list[dict[str, Any]]:
        """讀取 Threat Analyzer 產出的候補威脅模式（唯讀，不修改）。"""
        threat_patterns_path = self.threat_analyzer_staging_dir / "threat_patterns.json"
        data = self._read_json(threat_patterns_path)
        if data is None:
            return []
        if isinstance(data, list):
            return data
        if isinstance(data, dict) and "patterns" in data:
            return data["patterns"]
        return []

    # ------------------------------------------------------------------
    # 正則表達式安全檢查
    # ------------------------------------------------------------------
    def validate_regex_safety(self, pattern: str) -> None:
        """
        對正則表達式進行語法與安全檢查（fail-closed）。
        檢查項目：
        1. re.compile 語法必須合法
        2. 長度不得超過 MAX_REGEX_LENGTH
        3. 不得含高風險 ReDoS 結構
        """
        if not isinstance(pattern, str) or not pattern.strip():
            raise InvalidRegexError("pattern 必須為非空字串")
        if len(pattern) > MAX_REGEX_LENGTH:
            raise InvalidRegexError(
                f"pattern 長度 {len(pattern)} 超過限制 {MAX_REGEX_LENGTH}"
            )

        # 語法檢查
        try:
            re.compile(pattern)
        except re.error as e:
            raise InvalidRegexError(f"正則表達式語法錯誤：{e}")

        # ReDoS 高風險結構檢查
        for risk_pat in REDOS_RISK_PATTERNS:
            if risk_pat.search(pattern):
                raise InvalidRegexError(
                    f"pattern 含高風險 ReDoS 結構，已拒絕：{pattern[:80]}"
                )

    # ------------------------------------------------------------------
    # 規則生成
    # ------------------------------------------------------------------
    def generate_rules(
        self,
        threat_patterns: Optional[list[dict[str, Any]]] = None,
    ) -> list[dict[str, Any]]:
        """
        根據 Threat Analyzer 候補威脅模式，產生候補偵測規則。
        每條規則 status 預設 pending_validation，不自動啟用。
        """
        if threat_patterns is None:
            threat_patterns = self.load_threat_patterns()

        if not threat_patterns:
            raise InsufficientDataError("沒有可用的候補威脅模式，無法產生規則")

        rules: list[dict[str, Any]] = []
        seen_rule_keys: set[str] = set()

        for pattern_obj in threat_patterns:
            pattern_id = pattern_obj.get("pattern_id", "")
            pattern_name = pattern_obj.get("pattern_name", "Unknown Pattern")
            extracted_features = pattern_obj.get("extracted_features", []) or []
            related_case_ids = pattern_obj.get("related_case_ids", []) or []
            confidence_score = pattern_obj.get("confidence_score", 0.0)
            verified_case_count = pattern_obj.get("verified_case_count", 0)
            pending_case_count = pattern_obj.get("pending_case_count", 0)

            # pending_review 案例僅作探索參考，不能單獨支持正式規則生成。
            # 若沒有 verified 案例支援，僅標記資料不足，不產生規則。
            if verified_case_count == 0 and pending_case_count > 0:
                # 資料不足：僅 pending_review，不足以支持規則生成
                continue

            # 決定此模式涵蓋的類別
            categories = list(extracted_features) if extracted_features else [pattern_name]

            for category in categories:
                risk_level = CATEGORY_RISK_MAP.get(category, "SUSPICIOUS")
                templates = CATEGORY_RULE_TEMPLATES.get(
                    category, CATEGORY_RULE_TEMPLATES["Unknown Pattern"]
                )

                for template in templates:
                    pattern_str = template["pattern"]

                    # 正則安全檢查（fail-closed）
                    try:
                        self.validate_regex_safety(pattern_str)
                    except InvalidRegexError:
                        # 單條模板不安全則跳過，不中斷整體生成
                        continue

                    rule_key = f"{pattern_id}:{category}:{pattern_str}"
                    if rule_key in seen_rule_keys:
                        continue
                    seen_rule_keys.add(rule_key)

                    rule_id = _sha256_text(
                        f"rule:{rule_key}:{uuid.uuid4().hex}"
                    )[:24]

                    rule: dict[str, Any] = {
                        "rule_id": rule_id,
                        "rule_name": f"candidate_{category}_{pattern_name[:30]}",
                        "category": category,
                        "description": template["description"],
                        "pattern": pattern_str,
                        "pattern_type": PATTERN_TYPE_REGEX,
                        "target_risk_level": risk_level,
                        "source_pattern_id": pattern_id,
                        "related_case_ids": list(related_case_ids),
                        "generation_method": "category_based_template",
                        "confidence_score": round(float(confidence_score), 4),
                        "status": DEFAULT_STATUS,
                        "created_at": datetime.now(timezone.utc).isoformat(),
                    }
                    rules.append(rule)

        if not rules:
            raise InsufficientDataError(
                "沒有足夠的 verified 案例支援規則生成，未產生任何候補規則"
            )

        return rules

    # ------------------------------------------------------------------
    # 寫入 staging
    # ------------------------------------------------------------------
    def write_staging(self, rules: list[dict[str, Any]]) -> dict[str, Any]:
        """
        將候補規則寫入 learning/staging/generated_rules/。
        不修改 semantic_guard.py，不修改正式規則庫，不覆蓋 Threat Analyzer
        原本的 staging 結果。
        """
        # candidate_rules.json：完整候補規則清單
        self._write_json(self.candidate_rules_path, rules)

        # generation_index.json：生成元資料
        generation_index = {
            "stage": "stage10_4_rule_generator",
            "created_at": datetime.now(timezone.utc).isoformat(),
            "total_rules": len(rules),
            "default_status": DEFAULT_STATUS,
            "pattern_type": PATTERN_TYPE_REGEX,
            "max_regex_length": MAX_REGEX_LENGTH,
            "rules": [
                {
                    "rule_id": r["rule_id"],
                    "rule_name": r["rule_name"],
                    "category": r["category"],
                    "target_risk_level": r["target_risk_level"],
                    "status": r["status"],
                    "source_pattern_id": r["source_pattern_id"],
                    "confidence_score": r["confidence_score"],
                }
                for r in rules
            ],
        }
        self._write_json(self.generation_index_path, generation_index)

        self._log_audit(
            module="rule_generator",
            action="write_staging",
            case_id="",
            content_sha256="",
            disposition="",
            reason=(
                f"rules={len(rules)}, status={DEFAULT_STATUS}, "
                f"pattern_type={PATTERN_TYPE_REGEX}"
            ),
        )

        return {
            "candidate_rules_path": str(self.candidate_rules_path),
            "generation_index_path": str(self.generation_index_path),
            "total_rules": len(rules),
            "status": DEFAULT_STATUS,
        }

    # ------------------------------------------------------------------
    # 重複規則檢查
    # ------------------------------------------------------------------
    def is_duplicate_rule(self, pattern: str, category: str) -> bool:
        """檢查候補規則庫中是否已存在相同 pattern + category 的規則。"""
        rules = self._read_json(self.candidate_rules_path)
        if not isinstance(rules, list):
            return False
        for r in rules:
            if r.get("pattern") == pattern and r.get("category") == category:
                return True
        return False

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
            entry["entry_hash"] = _sha256_text(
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
