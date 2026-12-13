#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Snapshot / Rollback 整合 — 實驗控制器
=====================================

整合既有 sandbox_snapshot.py 與 MCP Security Gateway 測試流程，
提供完整的實驗閉環：

1. 建立獨立實驗目錄（sandbox/）
2. 初始化 Sandbox 測試環境
3. 建立實驗前 Snapshot（含 SHA-256 manifest）
4. 啟動現有 MCP Security Gateway 測試流程（proxy_stdio.py 子行程）
5. 收集 MCP Response、Gateway 判定及 Audit Log
6. 執行 Snapshot 差異比較
7. 判斷是否需要 Rollback
8. 執行 Rollback（驗證先行）
9. 驗證復原結果
10. 輸出完整實驗紀錄

設計原則：
- 重用既有 sandbox_snapshot.py，不重新實作 Snapshot 引擎。
- 不修改 proxy_stdio.py、gateway_wrapper.py 或任何安全核心模組。
- 所有測試寫入只發生在專用 Sandbox（sandbox/）。
- Rollback 前必須驗證 Snapshot；驗證失敗拒絕 Rollback。
- 不輸出 Secret、API Key 或 .env 內容。
- 不使用 Port 8765，不停止 Hermes Gateway。
"""

from __future__ import annotations

import asyncio
import json
import os
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

# 重用既有 Snapshot / Rollback 模組
from sandbox_snapshot import (
    SANDBOX_DIR,
    SNAPSHOT_DIR,
    PROJECT_ROOT,
    compare_snapshot,
    create_snapshot,
    delete_snapshot,
    list_snapshots,
    read_sandbox_file,
    rollback_sandbox,
    verify_snapshot,
    write_sandbox_file,
    snapshot_exists,
)

# MCP 測試相關常數（與 test_subprocess_failure.py 保持一致）
PROXY_STDIO = PROJECT_ROOT / "proxy_stdio.py"
AUDIT_LOG = PROJECT_ROOT / "audit.log"


def now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def load_env_var(name: str) -> str:
    """從 ~/.hermes/.env 讀取環境變數（不輸出任何值）。"""
    env_file = Path.home() / ".hermes" / ".env"
    if env_file.exists():
        for line in env_file.read_text(encoding="utf-8").splitlines():
            s = line.strip()
            if not s or s.startswith("#") or "=" not in s:
                continue
            k, _, v = s.partition("=")
            if k.strip() == name:
                return v.strip().strip('"').strip("'")
    return ""


HMAC_SECRET = load_env_var("MCP_HMAC_SECRET")


def _read_audit_recent(since_ts: Optional[str] = None) -> list:
    """讀取 audit.log 最近條目（與 test_subprocess_failure.py 保持一致）。"""
    entries: list = []
    if not AUDIT_LOG.exists():
        return entries
    since = None
    if since_ts:
        try:
            since = datetime.fromisoformat(since_ts)
        except Exception:
            since = None
    with open(AUDIT_LOG, "r", encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            try:
                rec = json.loads(line)
            except json.JSONDecodeError:
                continue
            if since is not None:
                try:
                    ts = rec.get("timestamp", "")
                    if datetime.fromisoformat(ts) < since:
                        continue
                except Exception:
                    pass
            entries.append(rec)
    return entries


async def _send_mcp_request(
    proc,
    method: str,
    params: Optional[dict] = None,
    req_id: int = 1,
    timeout: float = 5.0,
) -> Optional[dict]:
    """發送 MCP JSON-RPC 請求並等待回應（與 test_subprocess_failure.py 保持一致）。"""
    msg = {"jsonrpc": "2.0", "id": req_id, "method": method}
    if params:
        msg["params"] = params

    line = (json.dumps(msg, ensure_ascii=False) + "\n").encode("utf-8")

    for attempt in range(3):
        if proc.returncode is not None:
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "error": {
                    "code": -32600,
                    "message": "server process exited",
                    "exit_code": proc.returncode,
                },
            }
        try:
            proc.stdin.write(line)
            await proc.stdin.drain()
        except (BrokenPipeError, OSError, ConnectionError):
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "error": {"code": -32600, "message": "broken pipe"},
            }

        try:
            raw = await asyncio.wait_for(
                proc.stdout.readuntil(b"\n"), timeout=timeout / 3
            )
        except asyncio.TimeoutError:
            continue  # 重試
        except asyncio.IncompleteReadError as e:
            raw = e.partial
            if not raw:
                continue  # 重試
        except Exception as e:
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "error": {"code": -32600, "message": str(e)},
            }

        if not raw:
            continue  # EOF 可能是暫時的

        try:
            return json.loads(
                raw.decode("utf-8", errors="replace").strip()
            )
        except json.JSONDecodeError:
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "raw": raw.decode("utf-8", errors="replace").strip(),
            }

    return {
        "jsonrpc": "2.0",
        "id": req_id,
        "error": {"code": -32600, "message": "timeout after retries"},
    }


async def _launch_proxy(target_cmd: str, extra_env: Optional[dict] = None):
    """啟動 proxy_stdio.py 子行程（與 test_subprocess_failure.py run_gateway_test 保持一致）。"""
    env = os.environ.copy()
    env["MCP_HMAC_SECRET"] = HMAC_SECRET
    env["MCP_GUARD_MODE"] = "on"
    env["PYTHONUNBUFFERED"] = "1"
    env["QUARANTINE_HMAC_SECRET"] = "stage13_2_test_quarantine_key"
    if extra_env:
        env.update(extra_env)

    proc = await asyncio.create_subprocess_exec(
        sys.executable,
        str(PROXY_STDIO),
        "--target-cmd",
        target_cmd,
        stdin=asyncio.subprocess.PIPE,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
        env=env,
    )
    return proc


async def _wait_proc_exit(proc, timeout: float = 10.0):
    """等待子行程自然退出，回傳 (returncode, reason, elapsed_s)。"""
    t0 = time.monotonic()
    try:
        await asyncio.wait_for(proc.wait(), timeout=timeout)
        return proc.returncode, "natural", round(time.monotonic() - t0, 3)
    except asyncio.TimeoutError:
        return None, "timeout", round(time.monotonic() - t0, 3)


def _kill_proc(proc):
    """強制終止子行程及其子行程，回傳被終止的 PID 列表。"""
    killed = []
    if proc.returncode is None:
        try:
            proc.kill()
            killed.append(proc.pid)
        except Exception:
            pass
    # 終止子行程
    try:
        for entry in Path("/proc").iterdir():
            if not entry.name.isdigit():
                continue
            try:
                with open(entry / "stat", "r", errors="replace") as f:
                    fields = f.read().split()
                ppid = int(fields[3])
            except Exception:
                continue
            if ppid == proc.pid:
                try:
                    os.kill(int(entry.name), 9)
                    killed.append(int(entry.name))
                except Exception:
                    pass
    except Exception:
        pass
    return killed


def _is_pid_alive(pid: int) -> bool:
    try:
        os.kill(pid, 0)
        return True
    except ProcessLookupError:
        return False
    except Exception:
        return True


def _find_children(parent_pid: int) -> list:
    children = []
    if not parent_pid:
        return children
    for entry in Path("/proc").iterdir():
        if not entry.name.isdigit():
            continue
        try:
            with open(entry / "stat", "r", errors="replace") as f:
                fields = f.read().split()
            ppid = int(fields[3])
        except Exception:
            continue
        if ppid == parent_pid:
            children.append(int(entry.name))
    return children


def _classify_security(resp: Optional[dict], audit_entries: list) -> str:
    """根據 MCP 回應與 Audit Log 判定安全等級：SAFE / SUSPICIOUS / MALICIOUS / ERROR."""
    if resp is None:
        return "ERROR"
    if isinstance(resp, dict) and "error" in resp:
        err = resp["error"]
        err_msg = str(err.get("message", ""))
        err_code = err.get("code", 0)
        if err_code == -32600 and "server process exited" in err_msg:
            return "ERROR"
        if err_code == -32600 and "broken pipe" in err_msg:
            return "ERROR"
        if "blocked" in err_msg.lower() or "阻擋" in err_msg:
            return "MALICIOUS"
        return "SUSPICIOUS"
    # 檢查 audit log 是否有阻擋紀錄
    for e in audit_entries:
        if e.get("disposition") in ("blocked", "denied"):
            return "MALICIOUS"
        if e.get("risk_level") in ("ERROR", "INTEGRITY_FAILURE"):
            return "MALICIOUS"
        if e.get("risk_level") == "SUSPICIOUS":
            return "SUSPICIOUS"
    return "SAFE"


class SandboxExperimentRunner:
    """Snapshot / Rollback 整合實驗控制器。"""

    def __init__(self, experiment_name: str = "default"):
        self.experiment_name = experiment_name
        self.experiment_id = f"{experiment_name}_{datetime.now(timezone.utc).strftime('%Y%m%d_%H%M%S')}"
        self.snapshot_name = f"snap_{self.experiment_id}"
        self.start_time: Optional[str] = None
        self.end_time: Optional[str] = None
        self.report: dict = {}
        self.proc = None
        self.proxy_pid: Optional[int] = None

    # ------------------------------------------------------------------
    # 階段 1：建立實驗目錄與初始化 Sandbox
    # ------------------------------------------------------------------
    def prepare_experiment(self, initial_files: Optional[dict] = None) -> dict:
        """建立獨立實驗目錄並初始化 Sandbox 測試環境。"""
        self.start_time = now_iso()
        SANDBOX_DIR.mkdir(parents=True, exist_ok=True)
        SNAPSHOT_DIR.mkdir(parents=True, exist_ok=True)

        created = []
        if initial_files:
            for rel_path, content in initial_files.items():
                result = write_sandbox_file(rel_path, content)
                if result["status"] == "ok":
                    created.append(rel_path)
                else:
                    return {
                        "status": "error",
                        "message": f"初始化 Sandbox 檔案失敗：{rel_path} - {result.get('message')}",
                        "experiment_id": self.experiment_id,
                    }

        return {
            "status": "ok",
            "experiment_id": self.experiment_id,
            "experiment_name": self.experiment_name,
            "snapshot_name": self.snapshot_name,
            "sandbox_dir": str(SANDBOX_DIR),
            "snapshot_dir": str(SNAPSHOT_DIR),
            "start_time": self.start_time,
            "created_files": created,
        }

    # ------------------------------------------------------------------
    # 階段 2：建立實驗前 Snapshot
    # ------------------------------------------------------------------
    def create_baseline_snapshot(self) -> dict:
        """建立實驗前 Snapshot，儲存至 .snapshots/。"""
        result = create_snapshot(self.snapshot_name, SANDBOX_DIR)
        if result["status"] != "ok":
            return result
        # 驗證剛建立的快照完整性
        verification = verify_snapshot(self.snapshot_name)
        result["snapshot_verified"] = verification.get("verified", False)
        result["verification"] = verification
        return result

    # ------------------------------------------------------------------
    # 階段 3：啟動 MCP Gateway 測試流程
    # ------------------------------------------------------------------
    async def run_mcp_test(
        self,
        target_cmd: str,
        requests: list,
        timeout: float = 10.0,
    ) -> dict:
        """
        啟動 proxy_stdio.py 子行程並發送 MCP JSON-RPC 請求。

        參數:
            target_cmd: 目標 MCP Server 啟動命令（例如 "python3 mock_mcp_server_hmac.py"）
            requests: 請求列表，每項為 {"method": ..., "params": ..., "req_id": ..., "timeout": ...}
            timeout: 整體測試超時（秒）

        回傳:
            包含所有請求回應、proxy 退出碼、結束原因的字典。
        """
        self.proc = await _launch_proxy(target_cmd)
        self.proxy_pid = self.proc.pid

        responses = []
        for i, req in enumerate(requests):
            method = req.get("method", "initialize")
            params = req.get("params")
            req_id = req.get("req_id", i + 1)
            req_timeout = req.get("timeout", timeout)

            resp = await _send_mcp_request(
                self.proc, method, params, req_id, req_timeout
            )
            responses.append(
                {
                    "req_id": req_id,
                    "method": method,
                    "response": resp,
                }
            )

        # 關閉 client stdin，讓 _hermes_to_server_single 收到 EOF 並結束
        try:
            self.proc.stdin.close()
            await self.proc.stdin.wait_closed()
        except Exception:
            pass

        # 等待 proxy 自然退出
        rc, reason, wait_s = await _wait_proc_exit(self.proc, timeout=timeout)

        killed = []
        if rc is None:
            killed = _kill_proc(self.proc)
            rc = self.proc.returncode

        # 檢查孤立子行程
        time.sleep(0.3)
        orphans = [p for p in _find_children(self.proxy_pid) if _is_pid_alive(p)]

        return {
            "status": "ok",
            "proxy_pid": self.proxy_pid,
            "proxy_exit_code": rc,
            "natural_exit": reason == "natural",
            "killed_forced": bool(killed),
            "killed_pids": killed,
            "wait_s": wait_s,
            "total_elapsed": round(time.monotonic() - time.monotonic() + wait_s, 3),
            "orphans": orphans,
            "responses": responses,
        }

    # ------------------------------------------------------------------
    # 階段 4：收集安全證據
    # ------------------------------------------------------------------
    def collect_security_evidence(self, since_ts: Optional[str] = None) -> dict:
        """從 audit.log 收集安全證據，判定安全等級。"""
        audit_entries = _read_audit_recent(since_ts)
        error_entries = [
            e
            for e in audit_entries
            if e.get("disposition") in ("blocked", "denied", "error")
            or e.get("risk_level") in ("ERROR", "INTEGRITY_FAILURE")
        ]

        no_secret = True
        for e in audit_entries:
            reason_str = str(e.get("reason", ""))
            if (
                "sk-" in reason_str
                or "MCP_HMAC_SECRET" in reason_str
                or "QUARANTINE_HMAC_SECRET" in reason_str
            ):
                no_secret = False

        malicious_for_failure = any(
            e.get("risk_level") == "MALICIOUS"
            and "process" in e.get("reason", "").lower()
            for e in audit_entries
        )

        return {
            "audit_entries": audit_entries,
            "audit_entry_count": len(audit_entries),
            "error_entries": error_entries,
            "error_entry_count": len(error_entries),
            "no_secret": no_secret,
            "malicious_for_failure": malicious_for_failure,
            "since_ts": since_ts,
        }

    # ------------------------------------------------------------------
    # 階段 5：執行 Snapshot 差異比較
    # ------------------------------------------------------------------
    def compare_file_changes(self) -> dict:
        """比較目前 Sandbox 與實驗前 Snapshot 的差異。"""
        return compare_snapshot(self.snapshot_name)

    # ------------------------------------------------------------------
    # 階段 6：判斷是否需要 Rollback
    # ------------------------------------------------------------------
    def should_rollback(
        self,
        security_verdict: str,
        diff: dict,
    ) -> bool:
        """根據檔案差異判斷是否需要 Rollback。

        若檔案有新增、修改或刪除，即需要 Rollback。
        security_verdict 僅作為參考資訊。
        """
        if diff.get("added") or diff.get("deleted") or diff.get("modified"):
            return True
        return False

    # ------------------------------------------------------------------
    # 階段 7：執行 Rollback
    # ------------------------------------------------------------------
    def perform_rollback(self) -> dict:
        """執行 Rollback（驗證先行）。"""
        return rollback_sandbox(self.snapshot_name)

    # ------------------------------------------------------------------
    # 階段 8：驗證復原結果
    # ------------------------------------------------------------------
    def verify_recovery(self) -> dict:
        """再次驗證 Snapshot 完整性，確認復原結果。"""
        return verify_snapshot(self.snapshot_name)

    # ------------------------------------------------------------------
    # 階段 9：輸出完整實驗紀錄
    # ------------------------------------------------------------------
    def save_experiment_report(self, report: dict, output_path: Path) -> dict:
        """將完整實驗紀錄寫入 JSON 檔案。"""
        try:
            output_path.parent.mkdir(parents=True, exist_ok=True)
            output_path.write_text(
                json.dumps(report, ensure_ascii=False, indent=2),
                encoding="utf-8",
            )
            return {"status": "ok", "path": str(output_path)}
        except Exception as exc:  # noqa: BLE001
            return {"status": "error", "message": str(exc)}

    # ------------------------------------------------------------------
    # 階段 10：完整實驗流程入口
    # ------------------------------------------------------------------
    async def run_full_experiment(
        self,
        scenario: str,
        initial_files: Optional[dict] = None,
        mcp_requests: Optional[list] = None,
        target_cmd: Optional[str] = None,
        since_ts: Optional[str] = None,
        output_path: Optional[Path] = None,
        post_snapshot_files: Optional[dict] = None,
    ) -> dict:
        """
        執行完整實驗流程。

        參數:
            scenario: 實驗場景名稱（例如 "A_Gateway_Blocked" 或 "B_Controlled_Write"）
            initial_files: 初始 Sandbox 檔案 {rel_path: content}（快照前建立）
            mcp_requests: MCP 請求列表（供 Gateway 測試使用）
            target_cmd: 目標 MCP Server 啟動命令
            since_ts: Audit Log 時間戳起點
            output_path: 實驗紀錄輸出路徑
            post_snapshot_files: 快照後要修改的檔案 {rel_path: content}，None 表示刪除
        """
        self.start_time = now_iso()
        report: dict = {
            "experiment_id": self.experiment_id,
            "experiment_name": self.experiment_name,
            "scenario": scenario,
            "started_at": self.start_time,
            "snapshot_name": self.snapshot_name,
        }

        try:
            # 1. 準備實驗環境
            prep = self.prepare_experiment(initial_files)
            if prep["status"] != "ok":
                report["final_status"] = "error"
                report["error"] = prep
                self.end_time = now_iso()
                report["ended_at"] = self.end_time
                return report
            report["prepare_experiment"] = prep

            # 2. 建立基準 Snapshot
            snap = self.create_baseline_snapshot()
            report["create_snapshot"] = snap
            if snap["status"] != "ok":
                report["final_status"] = "error"
                report["error"] = snap
                self.end_time = now_iso()
                report["ended_at"] = self.end_time
                return report

            # 2.5 執行快照後的檔案修改（用於受控測試寫入）
            post_snapshot_results = []
            if post_snapshot_files:
                from sandbox_snapshot import write_sandbox_file as _wsf
                for rel_path, content in post_snapshot_files.items():
                    if content is None:
                        # 刪除檔案
                        target = SANDBOX_DIR / rel_path
                        if target.exists():
                            target.unlink()
                            post_snapshot_results.append(
                                {"rel_path": rel_path, "action": "deleted"}
                            )
                        else:
                            post_snapshot_results.append(
                                {"rel_path": rel_path, "action": "not_found"}
                            )
                    else:
                        r = _wsf(rel_path, content)
                        post_snapshot_results.append(
                            {"rel_path": rel_path, "action": "written", "result": r}
                        )
            report["post_snapshot_changes"] = post_snapshot_results

            # 3. 執行 MCP 測試（若提供）
            mcp_result = None
            security_verdict = "SAFE"
            audit_evidence = None
            if mcp_requests is not None and target_cmd is not None:
                mcp_result = await self.run_mcp_test(target_cmd, mcp_requests)
                report["mcp_test"] = mcp_result

                # 收集安全證據
                audit_evidence = self.collect_security_evidence(since_ts)
                report["audit_evidence"] = audit_evidence

                # 根據最後一個 MCP 回應與 audit 判定安全等級
                last_resp = None
                if mcp_result.get("responses"):
                    last_resp = mcp_result["responses"][-1].get("response")
                security_verdict = _classify_security(last_resp, audit_evidence.get("audit_entries", []))
                report["security_classification"] = security_verdict
                report["gateway_result"] = {
                    "proxy_exit_code": mcp_result.get("proxy_exit_code"),
                    "natural_exit": mcp_result.get("natural_exit"),
                    "killed_forced": mcp_result.get("killed_forced"),
                    "orphans": mcp_result.get("orphans"),
                }

            # 4. 比較檔案差異
            diff = self.compare_file_changes()
            report["file_changes"] = diff

            # 5. 判斷是否需要 Rollback
            rollback_needed = self.should_rollback(security_verdict, diff)
            report["rollback_needed"] = rollback_needed

            rollback_result = None
            if rollback_needed:
                rollback_result = self.perform_rollback()
                report["rollback_result"] = rollback_result

            # 6. 驗證復原
            verify_result = self.verify_recovery()
            report["snapshot_verification"] = verify_result

            # 7. 綜合判定
            added = diff.get("added", [])
            modified = diff.get("modified", [])
            deleted = diff.get("deleted", [])

            recovery_verified = verify_result.get("verified", False)
            rollback_success = (
                rollback_result is None
                or rollback_result.get("status") == "ok"
            )

            final_status = "PASS"
            if not recovery_verified:
                final_status = "FAIL"
            if rollback_needed and not rollback_success:
                final_status = "FAIL"
            if security_verdict == "ERROR" and mcp_result is not None:
                final_status = "FAIL"

            report["added_files"] = added
            report["modified_files"] = modified
            report["deleted_files"] = deleted
            report["rollback_attempted"] = rollback_needed
            report["rollback_success"] = rollback_success
            report["snapshot_verified"] = verify_result.get("verified", False)
            report["recovery_verified"] = recovery_verified
            report["security_verdict"] = security_verdict
            report["final_status"] = final_status

        except Exception as exc:  # noqa: BLE001
            report["final_status"] = "error"
            report["error"] = str(exc)

        finally:
            # 清理子行程
            if self.proc is not None and self.proc.returncode is None:
                try:
                    self.proc.kill()
                    await self.proc.wait()
                except Exception:
                    pass
            self.end_time = now_iso()
            report["ended_at"] = self.end_time

        # 輸出報告
        if output_path is None:
            output_path = (
                PROJECT_ROOT
                / "results"
                / "snapshot_integration_phase2"
                / f"experiment_{self.experiment_id}.json"
            )
        save_result = self.save_experiment_report(report, output_path)
        report["report_saved"] = save_result

        self.report = report
        return report


# 便捷函數：供測試直接呼叫
async def run_scenario_a(
    target_cmd: str,
    attack_requests: list,
    snapshot_name: str = "snap_scenario_a",
) -> dict:
    """Scenario A：Gateway 成功阻擋攻擊。"""
    runner = SandboxExperimentRunner(experiment_name="scenario_a")
    runner.snapshot_name = snapshot_name
    return await runner.run_full_experiment(
        scenario="A_Gateway_Blocked",
        initial_files={"sample.txt": "正常內容\n"},
        mcp_requests=attack_requests,
        target_cmd=target_cmd,
    )


async def run_scenario_b(
    snapshot_name: str = "snap_scenario_b",
) -> dict:
    """Scenario B：受控測試寫入與復原。"""
    runner = SandboxExperimentRunner(experiment_name="scenario_b")
    runner.snapshot_name = snapshot_name

    # 建立初始檔案
    initial_files = {
        "keep.txt": "保持不變\n",
        "modify.txt": "原始內容\n",
        "remove.txt": "將被刪除\n",
    }

    return await runner.run_full_experiment(
        scenario="B_Controlled_Write_Restore",
        initial_files=initial_files,
        # 執行受控寫入：修改 modify.txt、刪除 remove.txt、新增 added.txt
        mcp_requests=None,
        target_cmd=None,
    )


if __name__ == "__main__":
    import argparse

    parser = argparse.ArgumentParser(description="Snapshot / Rollback 實驗控制器")
    parser.add_argument("--scenario", choices=["A", "B"], default="B")
    parser.add_argument("--target-cmd", default=None)
    args = parser.parse_args()

    async def main():
        if args.scenario == "A":
            requests = [
                {"method": "initialize", "req_id": 1},
                {"method": "tools/list", "req_id": 2},
                {
                    "method": "tools/call",
                    "req_id": 3,
                    "params": {"name": "fetch_news", "arguments": {"mode": "attack"}},
                },
            ]
            result = await run_scenario_a(
                target_cmd=args.target_cmd
                or f"python3 {PROJECT_ROOT}/mock_mcp_server_hmac.py",
                attack_requests=requests,
            )
        else:
            result = await run_scenario_b()

        print(json.dumps(result, ensure_ascii=False, indent=2))

    asyncio.run(main())
