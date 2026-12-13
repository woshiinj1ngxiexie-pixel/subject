#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Stage 13.2 — 最小 stdio 通訊診斷
只測試獨立 Mock Server（不經過 proxy_stdio.py）
"""

import subprocess
import sys
import json
import time
import os
import select
import fcntl
from pathlib import Path


def run_diagnostic():
    print("=" * 60)
    print("Stage 13.2 — 獨立 Mock Server stdio 通訊診斷")
    print("=" * 60)

    mock_server = str(Path("tests/stage13_2/mock_normal_server.py"))
    print(f"測試目標：{mock_server}")
    print()

    proc = subprocess.Popen(
        [sys.executable, mock_server],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )

    print("步驟 A: 啟動程序")
    time.sleep(0.5)
    print(f"  進程狀態：poll={proc.poll()}")

    # 設置非阻塞 I/O
    fl_out = fcntl.fcntl(proc.stdout.fileno(), fcntl.F_GETFL)
    fcntl.fcntl(proc.stdout.fileno(), fcntl.F_SETFL, fl_out | os.O_NONBLOCK)
    fl_err = fcntl.fcntl(proc.stderr.fileno(), fcntl.F_GETFL)
    fcntl.fcntl(proc.stderr.fileno(), fcntl.F_SETFL, fl_err | os.O_NONBLOCK)

    # 步驟 B: 傳送 initialize
    print("步驟 B: 傳送 initialize JSON-RPC request")
    init_msg = json.dumps({"jsonrpc": "2.0", "id": 1, "method": "initialize"}) + "\n"
    proc.stdin.write(init_msg.encode("utf-8"))
    proc.stdin.flush()
    print(f"  傳送內容：{init_msg.strip()}")

    # 步驟 C: 接收 response
    print("步驟 C: 接收並解析 response")
    time.sleep(1.0)
    ready, _, _ = select.select([proc.stdout], [], [], 2.0)
    init_ok = False
    if ready:
        line = proc.stdout.readline()
        if line:
            try:
                resp = json.loads(line.decode("utf-8", errors="replace").strip())
                print(f"  收到回應：{json.dumps(resp, ensure_ascii=False)[:200]}")
                init_ok = resp.get("id") == 1 and "result" in resp
                print(f"  initialize 正確：{init_ok}")
            except json.JSONDecodeError as e:
                print(f"  JSON 解析失敗：{e}")
                print(f"  原始數據：{line[:200]}")
        else:
            print("  無回應數據（空行）")
    else:
        print("  超時：無回應")

    # 步驟 D: 傳送 notifications/initialized
    print("步驟 D: 傳送 notifications/initialized")
    notif_msg = json.dumps({"jsonrpc": "2.0", "method": "notifications/initialized"}) + "\n"
    try:
        proc.stdin.write(notif_msg.encode("utf-8"))
        proc.stdin.flush()
        print("  傳送成功")
    except BrokenPipeError:
        print("  管道已關閉")

    # 步驟 E: 傳送 tools/list
    print("步驟 E: 傳送 tools/list")
    list_msg = json.dumps({"jsonrpc": "2.0", "id": 2, "method": "tools/list"}) + "\n"
    proc.stdin.write(list_msg.encode("utf-8"))
    proc.stdin.flush()
    print(f"  傳送內容：{list_msg.strip()}")

    # 步驟 F: 接收 response
    print("步驟 F: 接收並解析 response")
    time.sleep(1.0)
    ready, _, _ = select.select([proc.stdout], [], [], 2.0)
    list_ok = False
    if ready:
        line = proc.stdout.readline()
        if line:
            try:
                resp2 = json.loads(line.decode("utf-8", errors="replace").strip())
                print(f"  收到回應：{json.dumps(resp2, ensure_ascii=False)[:200]}")
                list_ok = resp2.get("id") == 2 and "result" in resp2
                print(f"  tools/list 正確：{list_ok}")
            except json.JSONDecodeError as e:
                print(f"  JSON 解析失敗：{e}")
                print(f"  原始數據：{line[:200]}")
        else:
            print("  無回應數據（空行）")
    else:
        print("  超時：無回應")

    # 步驟 G: 正常關閉程序
    print("步驟 G: 正常關閉程序")
    try:
        proc.stdin.close()
    except Exception:
        pass
    try:
        proc.wait(timeout=3)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.wait()
    print(f"  退出碼：{proc.returncode}")

    # 檢查 stderr
    stderr_output = ""
    try:
        ready_err, _, _ = select.select([proc.stderr], [], [], 0.5)
        if ready_err:
            stderr_output = proc.stderr.read()
            print(f"  stderr 輸出：{stderr_output.decode('utf-8', errors='replace')[:200]}")
        else:
            print("  stderr 無輸出")
    except Exception:
        pass

    print()
    print("=" * 60)
    print("診斷結果")
    print("=" * 60)
    print(f"  initialize 回應：{'正確' if init_ok else '失敗'}")
    print(f"  tools/list 回應：{'正確' if list_ok else '失敗'}")
    print(f"  程序正常退出：{'是' if proc.returncode == 0 else '否 (碼=' + str(proc.returncode) + ')'}")
    print()

    all_ok = init_ok and list_ok and proc.returncode == 0
    print("結論：" + ("Mock Server 通訊正常" if all_ok else "Mock Server 通訊異常"))
    return all_ok


if __name__ == "__main__":
    run_diagnostic()
