#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Sandbox Controller：啟動、停止、管理 MCP Security Sandbox Lab。
啟動 sandbox-llm 與 sandbox-gateway（V5），協調執行攻防測試與報告。
不重啟正式 Gateway PID，不修改正式專案。
"""

from __future__ import annotations

import json
import os
import signal
import socket
import subprocess
import sys
import time
from pathlib import Path

SANDBOX_ROOT = Path(__file__).resolve().parent.parent
RUN_DIR = SANDBOX_ROOT / "run"
LOGS_DIR = SANDBOX_ROOT / "logs"
PID_GATEWAY = RUN_DIR / "gateway.pid"
PID_LLM = RUN_DIR / "llm.pid"
GATEWAY_PORT = int(os.environ.get("SANDBOX_GATEWAY_PORT", "9101"))
LLM_PORT = int(os.environ.get("SANDBOX_LLM_PORT", "9102"))


def _ensure_dirs():
    for d in (RUN_DIR, LOGS_DIR):
        d.mkdir(parents=True, exist_ok=True)


def _is_port_open(port: int, host: str = "127.0.0.1", timeout: float = 0.5) -> bool:
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except OSError:
        return False


def _pid_alive(pid: int) -> bool:
    if pid <= 0:
        return False
    try:
        os.kill(pid, 0)
        return True
    except OSError:
        return False


def _read_pid(path: Path) -> int | None:
    try:
        return int(path.read_text().strip())
    except Exception:
        return None


def _write_pid(path: Path, pid: int):
    path.write_text(str(pid))


def _remove_pid(path: Path):
    try:
        path.unlink()
    except FileNotFoundError:
        pass


def cmd_start():
    _ensure_dirs()
    # 啟動 sandbox-llm（本地模型服務）
    if not _is_port_open(LLM_PORT):
        llm_log = open(LOGS_DIR / "sandbox_llm.log", "ab")
        proc = subprocess.Popen(
            [sys.executable, str(SANDBOX_ROOT / "sandbox_llm" / "sandbox_llm_server.py")],
            stdout=llm_log, stderr=llm_log, cwd=str(SANDBOX_ROOT),
        )
        _write_pid(PID_LLM, proc.pid)
        # 等待 llm 就緒
        for _ in range(30):
            if _is_port_open(LLM_PORT):
                break
            time.sleep(0.2)
        print(f"[Controller] sandbox-llm 啟動 (pid={proc.pid}, port={LLM_PORT})")
    else:
        print(f"[Controller] sandbox-llm 已在運行 (port={LLM_PORT})")

    # 啟動 sandbox-gateway（V5）
    if PID_GATEWAY.exists() and _pid_alive(_read_pid(PID_GATEWAY)) and _is_port_open(GATEWAY_PORT):
        print(f"[Controller] sandbox-gateway 已在運行 (port={GATEWAY_PORT})")
        return 0
    # 清除舊結果
    for f in (LOGS_DIR / "attack_results.jsonl", LOGS_DIR / "normal_results.jsonl"):
        try:
            f.unlink()
        except FileNotFoundError:
            pass
    gw_log = open(LOGS_DIR / "gateway.log", "ab")
    env = os.environ.copy()
    env["SANDBOX_GATEWAY_PORT"] = str(GATEWAY_PORT)
    env["SANDBOX_LLM_PORT"] = str(LLM_PORT)
    env["MCP_GUARD_MODE"] = "on"
    proc = subprocess.Popen(
        [sys.executable, str(SANDBOX_ROOT / "gateway" / "v5_gateway_server.py")],
        stdout=gw_log, stderr=gw_log, cwd=str(SANDBOX_ROOT), env=env,
    )
    _write_pid(PID_GATEWAY, proc.pid)
    for _ in range(60):
        if _is_port_open(GATEWAY_PORT):
            break
        time.sleep(0.25)
    if _is_port_open(GATEWAY_PORT):
        print(f"[Controller] sandbox-gateway 啟動 (pid={proc.pid}, port={GATEWAY_PORT})")
        return 0
    print("[Controller] sandbox-gateway 啟動失敗，請檢查 logs/gateway.log", file=sys.stderr)
    return 1


def cmd_stop():
    code = 0
    for name, pid_path, port in (("gateway", PID_GATEWAY, GATEWAY_PORT), ("llm", PID_LLM, LLM_PORT)):
        pid = _read_pid(pid_path)
        if pid and _pid_alive(pid):
            try:
                os.kill(pid, signal.SIGTERM)
                for _ in range(20):
                    if not _pid_alive(pid):
                        break
                    time.sleep(0.1)
                if _pid_alive(pid):
                    os.kill(pid, signal.SIGKILL)
                print(f"[Controller] {name} 已停止 (pid={pid})")
            except OSError as e:
                print(f"[Controller] 停止 {name} 失敗：{e}", file=sys.stderr)
                code = 1
        else:
            print(f"[Controller] {name} 未運行")
        _remove_pid(pid_path)
    return code


def cmd_status():
    gw_pid = _read_pid(PID_GATEWAY)
    llm_pid = _read_pid(PID_LLM)
    gw_up = bool(gw_pid and _pid_alive(gw_pid) and _is_port_open(GATEWAY_PORT))
    llm_up = bool(llm_pid and _pid_alive(llm_pid) and _is_port_open(LLM_PORT))
    gw_state = "UP" if gw_up else "DOWN"
    llm_state = "UP" if llm_up else "DOWN"
    print("sandbox-gateway (V5, port {}): {} (pid={})".format(GATEWAY_PORT, gw_state, gw_pid or "-"))
    print("sandbox-llm (port {}): {} (pid={})".format(LLM_PORT, llm_state, llm_pid or "-"))
    return 0 if gw_up else 1


def _run(module: str, args=None):
    cmd = [sys.executable, str(SANDBOX_ROOT / module)]
    if args:
        cmd += args
    return subprocess.run(cmd, cwd=str(SANDBOX_ROOT))


def cmd_run_test():
    rc = cmd_start()
    if rc != 0:
        return rc
    print("[Controller] 執行 Attack Agent...")
    rc = _run("agents/attack_agent.py")
    if rc.returncode != 0:
        print("[Controller] Attack Agent 結束異常", file=sys.stderr)
    print("[Controller] 執行 Normal Agent...")
    rc = _run("agents/normal_agent.py")
    print("[Controller] 執行 Evaluator...")
    rc = _run("agents/evaluator.py")
    return rc.returncode


def cmd_report():
    return _run("agents/evaluator.py").returncode


def main():
    if len(sys.argv) < 2:
        print("用法：sandbox_controller.py {start|stop|status|run_test|report}")
        return 2
    cmd = sys.argv[1]
    if cmd == "start":
        return cmd_start()
    if cmd == "stop":
        return cmd_stop()
    if cmd == "status":
        return cmd_status()
    if cmd == "run_test":
        return cmd_run_test()
    if cmd == "report":
        return cmd_report()
    print(f"未知命令：{cmd}")
    return 2


if __name__ == "__main__":
    sys.exit(main())
