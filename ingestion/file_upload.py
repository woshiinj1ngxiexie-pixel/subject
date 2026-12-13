"""文件上傳入口模組（第四階段）。

提供使用者上傳 TXT/CSV 文件的最小可行入口，完整流程：

使用者選擇 TXT/CSV
→ Parser
→ SecurityPipeline
→ Semantic Guard
→ SAFE / Quarantine
→ 交付給 Agent（僅限 SAFE 內容）

安全要求：
1. 僅允許已掃描且 SAFE 的內容交付 Agent。
2. SUSPICIOUS、MALICIOUS、ERROR、UNSCANNED 一律阻擋。
3. 不得把原始 ParseResult.content 直接提供給 Agent。
4. 必須保留 source_id 與 location。
5. 必須驗證交付的內容與掃描時內容一致（SHA-256）。
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass
from pathlib import Path
from typing import Optional, Tuple

from audit_logger import AuditLogger

from .csv_parser import CsvParser
from .parser import ParseResult, ParseStatus, ScanStatus
from .quarantine import QuarantineManager
from .security_pipeline import SecurityPipeline
from .txt_parser import TxtParser


@dataclass
class UploadResult:
    """文件上傳處理結果。

    Attributes:
        allowed: 是否允許交付給 Agent。
        safe_content: 若 allowed 為 True，可安全交付的內容（與掃描時內容一致）。
        quarantine_id: 若被隔離，對應的 quarantine_id。
        scan_status: 最終掃描狀態。
        source_id: 來源識別碼。
        location: 來源位置。
        reason: 阻擋或允許的原因。
        content_sha256: 內容 SHA-256，用於完整性驗證。
    """

    allowed: bool
    safe_content: Optional[str]
    quarantine_id: Optional[str]
    scan_status: ScanStatus
    source_id: str
    location: str
    reason: str
    content_sha256: str


@dataclass
class ScanBinding:
    """掃描與交付綁定：SAFE 判定必須綁定特定內容雜湊，供交付前再次驗證。

    Attributes:
        scan_status: 掃描狀態，僅 SAFE 才允許交付。
        content_sha256: 掃描時內容的 SHA-256 雜湊。
        safe_content: 若 scan_status 為 SAFE，可安全交付的內容。
        source_id: 來源識別碼。
        location: 來源位置。
        quarantined: 是否已隔離。
    """

    scan_status: ScanStatus
    content_sha256: str
    safe_content: Optional[str]
    source_id: str
    location: str
    quarantined: bool


class FileUploadHandler:
    """文件上傳處理器。

    負責完整的 TXT/CSV 文件輸入流程，確保只有經過 Semantic Guard
    掃描並判定為 SAFE 的內容才會交付給 Hermes Agent。
    """

    SUPPORTED_EXTENSIONS = {".txt", ".csv"}

    def __init__(self, quarantine_dir: Optional[str] = None) -> None:
        """初始化文件上傳處理器。

        Args:
            quarantine_dir: 檢疫目錄路徑。
        """
        self.security_pipeline = SecurityPipeline()
        self.quarantine_manager = QuarantineManager(quarantine_dir=quarantine_dir)

    def upload(
        self,
        file_path: str,
        source_id: Optional[str] = None,
    ) -> UploadResult:
        """處理文件上傳的完整安全流程。

        流程：
        1. Parser 解析文件
        2. SecurityPipeline 呼叫 Semantic Guard 掃描
        3. 根據 scan_status 決定是否允許交付
        4. SHA-256 完整性驗證
        5. 非 SAFE 內容隔離到 Quarantine

        Args:
            file_path: 上傳文件的路徑。
            source_id: 可選的來源識別碼，若未提供則使用文件路徑的雜湊。

        Returns:
            UploadResult: 上傳處理結果。
        """
        path = Path(file_path)

        # 檢查副檔名
        if path.suffix.lower() not in self.SUPPORTED_EXTENSIONS:
            return UploadResult(
                allowed=False,
                safe_content=None,
                quarantine_id=None,
                scan_status=ScanStatus.ERROR,
                source_id=source_id or str(path),
                location=str(path),
                reason=f"不支援的檔案格式：{path.suffix}",
                content_sha256="",
            )

        # 檢查文件是否存在
        if not path.exists():
            return UploadResult(
                allowed=False,
                safe_content=None,
                quarantine_id=None,
                scan_status=ScanStatus.ERROR,
                source_id=source_id or str(path),
                location=str(path),
                reason=f"檔案不存在：{file_path}",
                content_sha256="",
            )

        # 選擇對應的 Parser
        if path.suffix.lower() == ".csv":
            parser = CsvParser()
        else:
            parser = TxtParser()

        # 解析文件
        parse_result = parser.parse(file_path, source_id=source_id)
        source_id = parse_result.source_id
        location = parse_result.location

        # 解析失敗不得進入掃描後放行流程
        if parse_result.parse_status not in (ParseStatus.SUCCESS, ParseStatus.EMPTY):
            return UploadResult(
                allowed=False,
                safe_content=None,
                quarantine_id=None,
                scan_status=parse_result.scan_status,
                source_id=source_id,
                location=location,
                reason=f"解析失敗：{parse_result.error_message or parse_result.parse_status.value}",
                content_sha256=AuditLogger.sha256(parse_result.content or ""),
            )

        content = parse_result.content or ""
        content_sha256_before = AuditLogger.sha256(content)

        # 安全掃描
        scanned = self.security_pipeline.scan(parse_result)

        # SHA-256 完整性驗證：掃描後內容不可被修改
        content_sha256_after = AuditLogger.sha256(scanned.content)
        if content_sha256_before != content_sha256_after:
            # 內容被修改，fail-closed，隔離
            q_id = self.quarantine_manager.quarantine(
                scanned,
                "ERROR",
                "內容在掃描過程中被修改，拒絕交付",
            )
            return UploadResult(
                allowed=False,
                safe_content=None,
                quarantine_id=q_id,
                scan_status=ScanStatus.ERROR,
                source_id=source_id,
                location=location,
                reason="內容完整性驗證失敗",
                content_sha256=content_sha256_before,
            )

        # 根據 scan_status 決定處置
        if scanned.scan_status == ScanStatus.SAFE:
            # 最終確認：scan_status 仍為 SAFE 且內容未變
            return UploadResult(
                allowed=True,
                safe_content=scanned.content,
                quarantine_id=None,
                scan_status=ScanStatus.SAFE,
                source_id=source_id,
                location=location,
                reason="內容掃描通過，允許交付給 Agent",
                content_sha256=content_sha256_before,
            )

        # 非 SAFE：隔離並阻擋
        q_id = self.quarantine_manager.quarantine(
            scanned,
            scanned.scan_status.value,
            f"文件內容掃描判定為 {scanned.scan_status.value}",
        )
        return UploadResult(
            allowed=False,
            safe_content=None,
            quarantine_id=q_id,
            scan_status=scanned.scan_status,
            source_id=source_id,
            location=location,
            reason=f"內容被阻擋：{scanned.scan_status.value}",
            content_sha256=content_sha256_before,
        )

    # ------------------------------------------------------------------
    # 第五階段新增：SAFE 判定與交付內容綁定（交付前再次驗證）
    # ------------------------------------------------------------------

    def bind_safe_to_content(
        self, scanned: ParseResult, content_sha256_before: str
    ) -> ScanBinding:
        """將 SAFE 判定綁定到掃描時的內容雜湊。

        僅在 scan_status 為 SAFE 且掃描前後內容雜湊一致時，才設定
        safe_content；否則隔離並不允許交付。此綁定供交付前再次
        驗證使用，防止「舊 SAFE 判定放行新內容」。

        Args:
            scanned: SecurityPipeline 掃描後的 ParseResult。
            content_sha256_before: 掃描前計算的內容 SHA-256。

        Returns:
            ScanBinding: 綁定了掃描狀態與內容雜湊的結果。
        """
        content_sha256_after = AuditLogger.sha256(scanned.content or "")
        quarantined = False
        safe_content: Optional[str] = None

        if (
            scanned.scan_status == ScanStatus.SAFE
            and content_sha256_before == content_sha256_after
        ):
            safe_content = scanned.content
        else:
            # 非 SAFE 或內容已被修改：隔離，不允許交付
            if scanned.scan_status != ScanStatus.SAFE:
                self.quarantine_manager.quarantine(
                    scanned,
                    scanned.scan_status.value,
                    f"文件內容掃描判定為 {scanned.scan_status.value}",
                )
                quarantined = True

        return ScanBinding(
            scan_status=scanned.scan_status,
            content_sha256=content_sha256_before,
            safe_content=safe_content,
            source_id=scanned.source_id,
            location=scanned.location,
            quarantined=quarantined,
        )

    def verify_before_delivery(
        self, binding: ScanBinding, current_content: str
    ) -> bool:
        """交付前再次確認內容雜湊與 SAFE 判定一致。

        Args:
            binding: bind_safe_to_content 產出的綁定結果。
            current_content: 即將交付給 Agent 的內容。

        Returns:
            bool: 僅在 scan_status 為 SAFE 且目前內容雜湊與綁定雜湊一致
                  時回傳 True，否則 Fail-Closed 回傳 False。
        """
        if binding.scan_status != ScanStatus.SAFE:
            return False
        if binding.safe_content is None:
            return False
        current_sha256 = AuditLogger.sha256(current_content)
        return current_sha256 == binding.content_sha256

    def deliver_safe_content(
        self, binding: ScanBinding, current_content: str
    ) -> Tuple[bool, Optional[str]]:
        """驗證後交付安全內容。Fail-closed：任一不一致均拒絕交付。

        Args:
            binding: 綁定結果。
            current_content: 即將交付的內容。

        Returns:
            (allowed, safe_content): allowed 為 True 時回傳
                                     (True, safe_content)；否則回傳
                                     (False, None)。
        """
        if not self.verify_before_delivery(binding, current_content):
            return False, None
        return True, binding.safe_content
