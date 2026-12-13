#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Adaptive Threat Learning Pipeline — 全模組整合入口。

串接 Stage 10.2～10.8 的八個核心模組：

    Case Collector
        → Threat Analyzer
        → Rule Generator
        → Rule Validator
        → Human Approval
        → Adaptive Rules Database
        → Learning Audit Logger

重要限制（嚴格遵守）：
1. 不允許自動核准規則。
2. 不允許自動啟用規則。
3. 不允許跳過 Rule Validator。
4. 不修改 semantic_guard.py。
5. 不修改 proxy_stdio.py。
6. 不直接寫入正式 Gateway。
7. 不將 pending_review 案例當作可信 Ground Truth。
8. 不將 insufficient_data 視為 passed。
9. 不覆蓋 Stage 5～10.8 的結果。
10. 每個重要操作都必須產生 Learning Audit Event。
11. 模組失敗時必須正確停止，不可跳過安全閘門。

Pipeline 僅作為協調層，所有具體邏輯委派給既有模組，不重複實作。
"""

from __future__ import annotations

import json
import os
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional

PROJECT_ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(PROJECT_ROOT))

from case_collector import CaseCollector
from threat_analyzer import ThreatAnalyzer
from rule_generator import RuleGenerator
from rule_validator import RuleValidator
from human_approval import HumanApproval
from adaptive_rules_db import AdaptiveRulesDB
from learning_audit_logger import LearningAuditLogger

# --- Pipeline 階段 ---
STAGE_COLLECT = "collect"
STAGE_ANALYZE = "analyze"
STAGE_GENERATE = "generate"
STAGE_VALIDATE = "validate"
STAGE_APPROVE = "approve"
STAGE_REGISTER = "register"
STAGE_ACTIVATE = "activate"

VALID_STAGES = {
    STAGE_COLLECT,
    STAGE_ANALYZE,
    STAGE_GENERATE,
    STAGE_VALIDATE,
    STAGE_APPROVE,
    STAGE_REGISTER,
    STAGE_ACTIVATE,
}

# --- 預設路徑 ---
DEFAULT_LEARNING_DIR = PROJECT_ROOT / "learning"
DEFAULT_AUDIT_LOG = PROJECT_ROOT / "learning" / "learning_audit.log"


class AdaptiveLearningPipeline:
    """
    Adaptive Threat Learning 全模組整合入口。

    提供統一的管理入口，協調七個核心模組的執行流程。
    每個步驟委派給既有模組，不重複實作既有功能。
    每個重要操作都透過 Learning Audit Logger 記錄。
    """

    def __init__(
        self,
        project_root: Optional[str] = None,
        learning_dir: Optional[str] = None,
        audit_log_path: Optional[str] = None,
    ):
        if project_root is None:
            project_root = str(PROJECT_ROOT)
        self.project_root = Path(project_root).resolve()
        if learning_dir is None:
            self.learning_dir = self.project_root / "learning"
        else:
            self.learning_dir = Path(learning_dir).resolve()
        if audit_log_path is None:
            self.audit_log_path = self.learning_dir / "learning_audit.log"
        else:
            self.audit_log_path = Path(audit_log_path).resolve()

        # 初始化七個模組
        self.case_collector = CaseCollector(
            project_root=str(self.project_root),
            learning_dir=str(self.learning_dir),
        )
        self.threat_analyzer = ThreatAnalyzer(
            project_root=str(self.project_root),
            learning_dir=str(self.learning_dir),
            case_collector=self.case_collector,
        )
        self.rule_generator = RuleGenerator(
            project_root=str(self.project_root),
            learning_dir=str(self.learning_dir),
            threat_analyzer_staging_dir=str(self.learning_dir / "staging"),
        )
        self.rule_validator = RuleValidator(
            project_root=str(self.project_root),
            learning_dir=str(self.learning_dir),
        )
        self.human_approval = HumanApproval(
            project_root=str(self.project_root),
            learning_dir=str(self.learning_dir),
        )
        self.adaptive_rules_db = AdaptiveRulesDB(
            project_root=str(self.project_root),
            learning_dir=str(self.learning_dir),
        )
        self.audit_logger = LearningAuditLogger(
            project_root=str(self.project_root),
            learning_dir=str(self.learning_dir),
            audit_log_path=str(self.audit_log_path),
        )

        # Pipeline 狀態
        self._pipeline_state: dict[str, Any] = {
            "current_stage": None,
            "stages_completed": [],
            "case_ids": [],
            "threat_patterns_count": 0,
            "candidate_rules_count": 0,
            "validation_status": None,
            "approval_records": [],
            "registered_rules": [],
            "active_rules": [],
            "errors": [],
        }

    # ------------------------------------------------------------------
    # 公開介面：collect_case
    # ------------------------------------------------------------------
    def collect_case(
        self,
        *,
        source: str,
        case_type: str,
        content: str,
        content_reference: str,
        detected_risk_level: str,
        actual_disposition: str,
        ground_truth: str = "unknown",
        verification_source: str = "system",
        metadata: Optional[dict] = None,
        verification_status: str = "pending_review",
    ) -> dict[str, Any]:
        """
        收集案例（委派 Case Collector），記錄 CASE_COLLECTED Audit Event。
        """
        record = self.case_collector.collect_case(
            source=source,
            case_type=case_type,
            content=content,
            content_reference=content_reference,
            detected_risk_level=detected_risk_level,
            actual_disposition=actual_disposition,
            ground_truth=ground_truth,
            verification_source=verification_source,
            metadata=metadata,
            verification_status=verification_status,
        )

        self.audit_logger.log_event(
            event_type="CASE_COLLECTED",
            actor=verification_source,
            action="collect_case",
            result="success",
            reason=f"case_type={case_type}, source={source}, ground_truth={ground_truth}",
            case_id=record["case_id"],
            content_hash=record.get("original_content_hash", ""),
        )

        self._pipeline_state["case_ids"].append(record["case_id"])
        self._pipeline_state["current_stage"] = STAGE_COLLECT
        if STAGE_COLLECT not in self._pipeline_state["stages_completed"]:
            self._pipeline_state["stages_completed"].append(STAGE_COLLECT)

        return {
            "case_id": record["case_id"],
            "status": record["verification_status"],
            "original_content_hash": record["original_content_hash"],
            "message": "案例已收集，狀態為 pending_review，需經人工驗證後方可進入 Threat Analyzer 確認統計",
        }

    # ------------------------------------------------------------------
    # 公開介面：analyze_cases
    # ------------------------------------------------------------------
    def analyze_cases(
        self,
        contents: Optional[dict[str, str]] = None,
        limit: Optional[int] = None,
    ) -> dict[str, Any]:
        """
        分析所有案例（委派 Threat Analyzer），記錄 THREAT_ANALYZED / PATTERN_GENERATED Audit Event。
        contents：{case_id: content} 對照表，供特徵擷取使用（僅記憶體）。
        """
        # 分析所有非 rejected 案例
        analyses = self.threat_analyzer.analyze_all_cases(
            contents=contents, limit=limit
        )

        # 相似度分群
        clusters = self.threat_analyzer.cluster_cases(analyses)

        # 產生候補威脅模式
        patterns = self.threat_analyzer.generate_threat_patterns(
            analyses, clusters
        )

        # 寫入 staging
        staging_result = self.threat_analyzer.write_staging(
            analyses, clusters, patterns
        )

        # 記錄 Audit Event
        for analysis in analyses:
            self.audit_logger.log_event(
                event_type="THREAT_ANALYZED",
                actor="system",
                action="analyze_case",
                result="success",
                reason=f"matched_categories={analysis.get('matched_categories')}, confidence={analysis.get('confidence_score')}",
                case_id=analysis.get("case_id", ""),
                rule_id=None,
            )

        if patterns:
            self.audit_logger.log_event(
                event_type="PATTERN_GENERATED",
                actor="system",
                action="generate_threat_patterns",
                result="success",
                reason=f"patterns={len(patterns)}, clusters={len(clusters)}",
                rule_id=None,
            )

        self._pipeline_state["current_stage"] = STAGE_ANALYZE
        if STAGE_ANALYZE not in self._pipeline_state["stages_completed"]:
            self._pipeline_state["stages_completed"].append(STAGE_ANALYZE)
        self._pipeline_state["threat_patterns_count"] = len(patterns)

        return {
            "analyses_count": len(analyses),
            "clusters_count": len(clusters),
            "patterns_count": len(patterns),
            "patterns": patterns,
            "staging_result": staging_result,
            "message": "威脅分析完成，候補模式已寫入 staging，僅供參考，不自動進入規則庫",
        }

    # ------------------------------------------------------------------
    # 公開介面：generate_candidate_rules
    # ------------------------------------------------------------------
    def generate_candidate_rules(self) -> dict[str, Any]:
        """
        產生候補規則（委派 Rule Generator），記錄 RULE_GENERATED Audit Event。
        """
        threat_patterns = self.rule_generator.load_threat_patterns()

        if not threat_patterns:
            raise ValueError(
                "沒有可用的候補威脅模式，無法產生規則。請先執行 analyze_cases()。"
            )

        rules = self.rule_generator.generate_rules(threat_patterns)
        staging_result = self.rule_generator.write_staging(rules)

        # 記錄 Audit Event
        for rule in rules:
            self.audit_logger.log_event(
                event_type="RULE_GENERATED",
                actor="system",
                action="generate_rule",
                result="success",
                reason=f"category={rule.get('category')}, target_risk_level={rule.get('target_risk_level')}, confidence={rule.get('confidence_score')}",
                rule_id=rule.get("rule_id", ""),
                pattern_id=rule.get("source_pattern_id", ""),
            )

        self._pipeline_state["current_stage"] = STAGE_GENERATE
        if STAGE_GENERATE not in self._pipeline_state["stages_completed"]:
            self._pipeline_state["stages_completed"].append(STAGE_GENERATE)
        self._pipeline_state["candidate_rules_count"] = len(rules)

        return {
            "rules_count": len(rules),
            "rules": rules,
            "staging_result": staging_result,
            "message": "候補規則已產生，狀態為 pending_validation，需經 Rule Validator 驗證",
        }

    # ------------------------------------------------------------------
    # 公開介面：validate_candidate_rules
    # ------------------------------------------------------------------
    def validate_candidate_rules(
        self, candidate_rules_path: Optional[str] = None
    ) -> dict[str, Any]:
        """
        驗證候補規則（委派 Rule Validator），記錄 RULE_VALIDATED / RULE_VALIDATION_FAILED Audit Event。
        """
        self.rule_validator.load_candidate_rules(candidate_rules_path)
        validation_result = self.rule_validator.validate(
            candidate_rules_path=candidate_rules_path
        )
        report_paths = self.rule_validator.write_reports(
            str(
                self.project_root
                / "results"
                / "stage11_integration"
                / "validator_reports"
            )
        )

        overall_status = validation_result.get("overall_status", "")

        # 記錄 Audit Event
        for rule in self.rule_validator.candidate_rules:
            if overall_status == "passed":
                event_type = "RULE_VALIDATED"
                disposition = "validated"
            else:
                event_type = "RULE_VALIDATION_FAILED"
                disposition = "failed"

            self.audit_logger.log_event(
                event_type=event_type,
                actor="system",
                action="validate_rule",
                result=disposition,
                reason=f"overall_status={overall_status}, detection_rate={validation_result.get('candidate_metrics', {}).get('detection_rate_str')}",
                rule_id=rule.get("rule_id", ""),
                validation_report_id=validation_result.get(
                    "start_time", ""
                ),
            )

        self._pipeline_state["current_stage"] = STAGE_VALIDATE
        if STAGE_VALIDATE not in self._pipeline_state["stages_completed"]:
            self._pipeline_state["stages_completed"].append(STAGE_VALIDATE)
        self._pipeline_state["validation_status"] = overall_status

        return {
            "overall_status": overall_status,
            "candidate_rules_count": validation_result.get(
                "candidate_rules_count", 0
            ),
            "baseline_metrics": validation_result.get("baseline_metrics", {}),
            "candidate_metrics": validation_result.get("candidate_metrics", {}),
            "comparison": validation_result.get("comparison", {}),
            "pass_checks": validation_result.get("pass_checks", {}),
            "report_paths": report_paths,
            "message": f"驗證狀態：{overall_status}，僅 passed 規則可進入 Human Approval",
        }

    # ------------------------------------------------------------------
    # 公開介面：submit_for_approval
    # ------------------------------------------------------------------
    def submit_for_approval(
        self,
        rule_id: str,
        reviewer: str,
        reason: str,
        decision: str = "approve",
        validation_report: Optional[dict] = None,
    ) -> dict[str, Any]:
        """
        人工核准或拒絕規則（委派 Human Approval），記錄 RULE_APPROVED / RULE_REJECTED Audit Event。
        decision: "approve" 或 "reject"。
        """
        if decision not in ("approve", "reject"):
            raise ValueError("decision 必須為 'approve' 或 'reject'")

        if not reviewer or not isinstance(reviewer, str):
            raise ValueError("reviewer 不可為空")
        if not reason or not isinstance(reason, str):
            raise ValueError("reason 不可為空")

        # 取得驗證報告（從 pipeline 狀態或參數）
        if validation_report is None:
            validation_report = self._pipeline_state.get(
                "last_validation_report", {}
            )

        if decision == "approve":
            record = self.human_approval.approve(
                rule_id=rule_id,
                reviewer=reviewer,
                reason=reason,
                validation_report=validation_report,
            )
            event_type = "RULE_APPROVED"
            disposition = "approved"
        else:
            record = self.human_approval.reject(
                rule_id=rule_id,
                reviewer=reviewer,
                reason=reason,
                validation_report=validation_report,
            )
            event_type = "RULE_REJECTED"
            disposition = "rejected"

        # 記錄 Audit Event
        self.audit_logger.log_event(
            event_type=event_type,
            actor=reviewer,
            action=f"human_{decision}",
            result=disposition,
            reason=reason,
            rule_id=rule_id,
            approval_id=record.get("approval_id", ""),
            validation_report_id=validation_report.get(
                "start_time", ""
            ) if validation_report else "",
        )

        self._pipeline_state["current_stage"] = STAGE_APPROVE
        if STAGE_APPROVE not in self._pipeline_state["stages_completed"]:
            self._pipeline_state["stages_completed"].append(STAGE_APPROVE)
        self._pipeline_state["approval_records"].append(record)

        return {
            "approval_id": record.get("approval_id", ""),
            "rule_id": rule_id,
            "decision": decision,
            "status": record.get("new_status", ""),
            "message": f"規則已{decision}，狀態為 {record.get('new_status', '')}",
        }

    # ------------------------------------------------------------------
    # 公開介面：register_approved_rules
    # ------------------------------------------------------------------
    def register_approved_rule(
        self,
        rule_id: str,
        operator: str,
        reason: str,
        rule: Optional[dict] = None,
        validation_report: Optional[dict] = None,
        approval_record: Optional[dict] = None,
    ) -> dict[str, Any]:
        """
        將已核准規則註冊到 Adaptive Rules Database（委派 Adaptive Rules DB），記錄 RULE_REGISTERED Audit Event。
        僅 approved 規則可註冊，不自動 active。
        """
        if not operator or not isinstance(operator, str):
            raise ValueError("operator 不可為空")
        if not reason or not isinstance(reason, str):
            raise ValueError("reason 不可為空")

        # 取得規則與驗證報告
        if rule is None:
            # 從 human_approval 記錄中尋找
            rule_status = self.human_approval.get_rule_status(rule_id)
            if rule_status is None:
                raise ValueError(f"規則不存在：{rule_id}")
            if rule_status.get("status") != "approved":
                raise ValueError(
                    f"規則 {rule_id} 狀態為 {rule_status.get('status')}，僅 approved 規則可註冊"
                )
            # 重建規則 dict（僅中繼資料，實際規則內容需調用者提供）
            rule = {
                "rule_id": rule_id,
                "rule_name": rule_status.get("rule_name", ""),
                "category": rule_status.get("category", ""),
                "pattern": rule_status.get("pattern", ""),
                "pattern_type": "regex",
                "target_risk_level": rule_status.get(
                    "target_risk_level", ""
                ),
                "source_pattern_id": rule_status.get(
                    "source_pattern_id", ""
                ),
                "related_case_ids": [],
            }

        if validation_report is None:
            validation_report = self._pipeline_state.get(
                "last_validation_report", {}
            )

        if approval_record is None:
            # 從 human_approval 記錄中尋找
            approval_records = self.human_approval.list_approval_records()
            approval_record = next(
                (
                    r
                    for r in approval_records
                    if r.get("rule_id") == rule_id
                    and r.get("decision") == "approved"
                ),
                None,
            )
            if approval_record is None:
                raise ValueError(
                    f"找不到規則 {rule_id} 的核准紀錄，無法註冊"
                )

        result = self.adaptive_rules_db.register_from_human_approval(
            human_approval_record=approval_record,
            rule=rule,
            validation_report=validation_report,
            operator=operator,
            reason=reason,
        )

        # 記錄 Audit Event
        self.audit_logger.log_event(
            event_type="RULE_REGISTERED",
            actor=operator,
            action="register_rule",
            result="success",
            reason=f"rule_version={result.get('rule_version')}, status={result.get('status')}",
            rule_id=rule_id,
            rule_version=result.get("rule_version", ""),
            approval_id=approval_record.get("approval_id", ""),
            validation_report_id=validation_report.get(
                "start_time", ""
            ) if validation_report else "",
        )

        self._pipeline_state["current_stage"] = STAGE_REGISTER
        if STAGE_REGISTER not in self._pipeline_state["stages_completed"]:
            self._pipeline_state["stages_completed"].append(STAGE_REGISTER)
        self._pipeline_state["registered_rules"].append(result)

        return {
            "rule_id": rule_id,
            "rule_version": result.get("rule_version", ""),
            "status": result.get("status", ""),
            "message": "規則已註冊為 approved，尚未 active。需呼叫 activate_rule() 部署。",
        }

    # ------------------------------------------------------------------
    # 公開介面：activate_rule
    # ------------------------------------------------------------------
    def activate_rule(
        self,
        rule_id: str,
        operator: str,
        reason: str,
    ) -> dict[str, Any]:
        """
        將 approved 規則部署為 active（委派 Adaptive Rules DB）。
        僅管理者明確執行，不自動部署。
        """
        result = self.adaptive_rules_db.activate_rule(
            rule_id=rule_id,
            operator=operator,
            reason=reason,
        )

        # 記錄 Audit Event
        self.audit_logger.log_event(
            event_type="RULE_ACTIVATED",
            actor=operator,
            action="activate_rule",
            result="success",
            reason=f"rule_version={result.get('rule_version')}, reason={reason}",
            rule_id=rule_id,
            rule_version=result.get("rule_version", ""),
        )

        self._pipeline_state["current_stage"] = STAGE_ACTIVATE
        if STAGE_ACTIVATE not in self._pipeline_state["stages_completed"]:
            self._pipeline_state["stages_completed"].append(STAGE_ACTIVATE)
        self._pipeline_state["active_rules"].append(
            {
                "rule_id": rule_id,
                "rule_version": result.get("rule_version", ""),
            }
        )

        return {
            "rule_id": rule_id,
            "rule_version": result.get("rule_version", ""),
            "status": result.get("status", ""),
            "message": "規則已部署為 active。",
        }

    # ------------------------------------------------------------------
    # 公開介面：disable_rule
    # ------------------------------------------------------------------
    def disable_rule(
        self,
        rule_id: str,
        operator: str,
        reason: str,
    ) -> dict[str, Any]:
        """停用 active 規則。"""
        result = self.adaptive_rules_db.disable_rule(
            rule_id=rule_id,
            operator=operator,
            reason=reason,
        )

        self.audit_logger.log_event(
            event_type="RULE_DISABLED",
            actor=operator,
            action="disable_rule",
            result="success",
            reason=f"rule_version={result.get('rule_version')}, reason={reason}",
            rule_id=rule_id,
            rule_version=result.get("rule_version", ""),
        )

        return result

    # ------------------------------------------------------------------
    # 公開介面：rollback_rule
    # ------------------------------------------------------------------
    def rollback_rule(
        self,
        rule_id: str,
        target_version: str,
        operator: str,
        reason: str,
    ) -> dict[str, Any]:
        """回滾到指定版本。"""
        result = self.adaptive_rules_db.rollback_rule(
            rule_id=rule_id,
            target_version=target_version,
            operator=operator,
            reason=reason,
        )

        self.audit_logger.log_event(
            event_type="RULE_ROLLED_BACK",
            actor=operator,
            action="rollback_rule",
            result="success",
            reason=f"from={result.get('rolled_back_from')}, to={result.get('rolled_back_to')}, reason={reason}",
            rule_id=rule_id,
            rule_version=result.get("rule_version", ""),
        )

        return result

    # ------------------------------------------------------------------
    # 公開介面：get_pipeline_status
    # ------------------------------------------------------------------
    def get_pipeline_status(self) -> dict[str, Any]:
        """取得 Pipeline 當前狀態。"""
        return {
            "current_stage": self._pipeline_state["current_stage"],
            "stages_completed": self._pipeline_state["stages_completed"],
            "case_ids": self._pipeline_state["case_ids"],
            "case_count": len(self._pipeline_state["case_ids"]),
            "threat_patterns_count": self._pipeline_state[
                "threat_patterns_count"
            ],
            "candidate_rules_count": self._pipeline_state[
                "candidate_rules_count"
            ],
            "validation_status": self._pipeline_state[
                "validation_status"
            ],
            "approval_records_count": len(
                self._pipeline_state["approval_records"]
            ),
            "registered_rules_count": len(
                self._pipeline_state["registered_rules"]
            ),
            "active_rules_count": len(
                self._pipeline_state["active_rules"]
            ),
            "errors": self._pipeline_state["errors"],
            "audit_log_path": str(self.audit_log_path),
        }

    # ------------------------------------------------------------------
    # 公開介面：verify_pipeline_integrity
    # ------------------------------------------------------------------
    def verify_pipeline_integrity(self) -> dict[str, Any]:
        """驗證所有模組的 Hash Chain 與資料庫完整性。"""
        results: dict[str, Any] = {
            "valid": True,
            "modules": {},
            "errors": [],
            "reason": "",
        }

        # 驗證 Learning Audit Logger Hash Chain
        try:
            audit_chain = self.audit_logger.verify_chain()
            results["modules"]["learning_audit_logger"] = audit_chain
            if not audit_chain.get("valid", False):
                results["valid"] = False
                results["errors"].append(
                    f"learning_audit_logger: {audit_chain.get('reason')}"
                )
        except Exception as e:
            results["valid"] = False
            results["errors"].append(
                f"learning_audit_logger: 驗證失敗：{e}"
            )
            results["modules"]["learning_audit_logger"] = {
                "valid": False,
                "reason": str(e),
            }

        # 驗證 Adaptive Rules Database 完整性
        try:
            db_integrity = self.adaptive_rules_db.verify_database_integrity()
            results["modules"]["adaptive_rules_db"] = db_integrity
            if not db_integrity.get("valid", False):
                results["valid"] = False
                results["errors"].append(
                    f"adaptive_rules_db: {db_integrity.get('reason')}"
                )
        except Exception as e:
            results["valid"] = False
            results["errors"].append(
                f"adaptive_rules_db: 驗證失敗：{e}"
            )
            results["modules"]["adaptive_rules_db"] = {
                "valid": False,
                "reason": str(e),
            }

        # 驗證 Case Collector 各案例完整性
        case_integrity_errors = []
        for case_id in self._pipeline_state["case_ids"]:
            if not self.case_collector.verify_case_integrity(case_id):
                case_integrity_errors.append(case_id)
        if case_integrity_errors:
            results["valid"] = False
            results["errors"].append(
                f"case_collector: 案例完整性失敗：{case_integrity_errors}"
            )
        results["modules"]["case_collector"] = {
            "valid": len(case_integrity_errors) == 0,
            "checked_cases": len(self._pipeline_state["case_ids"]),
            "failed_cases": case_integrity_errors,
        }

        if results["valid"]:
            results["reason"] = "Pipeline 完整性驗證通過，未偵測到竄改"
        else:
            results["reason"] = "Pipeline 完整性驗證失敗，偵測到竄改或錯誤"

        return results

    # ------------------------------------------------------------------
    # 內部：設定最後驗證報告（供 submit_for_approval 使用）
    # ------------------------------------------------------------------
    def set_validation_report(self, validation_report: dict) -> None:
        """設定最後的驗證報告，供 submit_for_approval 使用。"""
        self._pipeline_state["last_validation_report"] = validation_report

    # ------------------------------------------------------------------
    # 公開介面：export_full_report
    # ------------------------------------------------------------------
    def export_full_report(self) -> dict[str, Any]:
        """匯出完整 Pipeline 報告。"""
        return {
            "stage": "stage11_integration",
            "exported_at": datetime.now(timezone.utc).isoformat(),
            "pipeline_status": self.get_pipeline_status(),
            "pipeline_integrity": self.verify_pipeline_integrity(),
            "audit_report": self.audit_logger.export_audit_report(),
        }
