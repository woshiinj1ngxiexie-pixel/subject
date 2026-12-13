#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Snapshot / Rollback 模組（含 SHA-256 完整性驗證與快照差異比較）
===================================================================

用於專案內 Sandbox 實驗用檔案的快照與還原。
- 快照儲存於專案根目錄下的 `.snapshots/` 資料夾（Sandbox 外部備份）。
- Sandbox 實驗用檔案置於專案根目錄下的 `sandbox/` 資料夾。
- 每個快照內含 manifest.json，記錄各檔案相對路徑與 SHA-256 雜湊。
- rollback() 必須先執行 verify_snapshot()，驗證失敗時禁止還原。
- 不修改 proxy_stdio.py 或任何正式安全模組。
- 所有操作僅限於專案內，不會觸及 Stage 13.2.3 的 EOF 修復工作與歷史測試資料。
"""

from __future__ import annotations

import hashlib
import json
import shutil
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

PROJECT_ROOT = Path(__file__).resolve().parent
SNAPSHOT_DIR = PROJECT_ROOT / ".snapshots"
SANDBOX_DIR = PROJECT_ROOT / "sandbox"

MANIFEST_NAME = "manifest.json"


def now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def ensure_dirs() -> None:
    """確保 .snapshots 與 sandbox 目錄存在。"""
    SNAPSHOT_DIR.mkdir(parents=True, exist_ok=True)
    SANDBOX_DIR.mkdir(parents=True, exist_ok=True)


def list_snapshots() -> list[str]:
    """列出所有快照名稱（依建立時間倒序）。"""
    ensure_dirs()
    if not SNAPSHOT_DIR.exists():
        return []
    entries = [p.name for p in SNAPSHOT_DIR.iterdir() if p.is_dir()]
    entries.sort(reverse=True)
    return entries


def snapshot_exists(name: str) -> bool:
    """檢查指定名稱的快照是否存在。"""
    return (SNAPSHOT_DIR / name).is_dir()


def _resolve_safe(path: str | Path, base: Path) -> Path:
    """解析路徑並確保不超出 base 目錄，防止路徑逃逸。"""
    resolved = (base / path).resolve() if not Path(path).is_absolute() else Path(path).resolve()
    base_resolved = base.resolve()
    try:
        resolved.relative_to(base_resolved)
    except ValueError as exc:
        raise ValueError(f"路徑逃逸，不允許超出 {base_resolved}: {path}") from exc
    return resolved


def _is_symlink(path: Path) -> bool:
    return path.is_symlink()


def _compute_sha256(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def _collect_files(root: Path) -> dict[str, str]:
    """
    遞迴收集 root 下所有非符號連結的一般檔案。
    回傳 {相對路徑: sha256}。
    不跟隨符號連結。
    """
    result: dict[str, str] = {}
    if not root.exists():
        return result
    for p in root.rglob("*"):
        if p.is_symlink():
            # 不跟隨符號連結，不列入快照檔案清單
            continue
        if p.is_file():
            rel = p.relative_to(root).as_posix()
            result[rel] = _compute_sha256(p)
    return result


def _write_manifest(snap_path: Path, files_hash: dict[str, str]) -> None:
    manifest = {
        "created_at": now_iso(),
        "file_count": len(files_hash),
        "files": files_hash,
    }
    (snap_path / MANIFEST_NAME).write_text(
        json.dumps(manifest, ensure_ascii=False, indent=2), encoding="utf-8"
    )


def _read_manifest(snap_path: Path) -> dict | None:
    manifest_file = snap_path / MANIFEST_NAME
    if not manifest_file.is_file():
        return None
    try:
        return json.loads(manifest_file.read_text(encoding="utf-8"))
    except (json.JSONDecodeError, OSError):
        return None


def _safe_copy_tree(src: Path, dst: Path) -> None:
    """遞迴複製目錄；若 dst 已存在則先刪除再複製（確保快照乾淨）。
    不複製符號連結本身，不跟隨符號連結。
    """
    if dst.exists():
        shutil.rmtree(dst)
    shutil.copytree(src, dst, symlinks=False)


def create_snapshot(name: str, source: str | Path = "sandbox") -> dict:
    """
    建立指定來源的快照，並為每個檔案計算 SHA-256 保存至 manifest.json。

    參數:
        name: 快照名稱，會作為 .snapshots/<name> 子目錄。
        source: 來源路徑（相對專案根目錄或絕對路徑），預設為 "sandbox"。

    回傳:
        包含操作結果的字典。
    """
    ensure_dirs()

    src_path = Path(source)
    if not src_path.is_absolute():
        src_path = PROJECT_ROOT / src_path

    if not src_path.exists():
        return {
            "status": "error",
            "message": f"來源路徑不存在：{src_path}",
            "name": name,
            "timestamp": now_iso(),
        }

    if snapshot_exists(name):
        return {
            "status": "error",
            "message": f"快照名稱已存在：{name}",
            "name": name,
            "timestamp": now_iso(),
        }

    snap_path = SNAPSHOT_DIR / name
    try:
        if src_path.is_dir():
            # 防路徑逃逸：確保來源在專案內
            _resolve_safe(src_path, PROJECT_ROOT)
            _safe_copy_tree(src_path, snap_path)
            # 計算 SHA-256 並寫入 manifest（排除 manifest 本身）
            files_hash = _collect_files(snap_path)
            files_hash.pop(MANIFEST_NAME, None)
            _write_manifest(snap_path, files_hash)
        else:
            _resolve_safe(src_path, PROJECT_ROOT)
            snap_path.mkdir(parents=True, exist_ok=True)
            shutil.copy2(src_path, snap_path / src_path.name)
            files_hash = {src_path.name: _compute_sha256(snap_path / src_path.name)}
            _write_manifest(snap_path, files_hash)
    except ValueError as exc:
        return {
            "status": "error",
            "message": str(exc),
            "name": name,
            "timestamp": now_iso(),
        }
    except Exception as exc:  # noqa: BLE001
        return {
            "status": "error",
            "message": f"建立快照失敗：{exc}",
            "name": name,
            "timestamp": now_iso(),
        }

    return {
        "status": "ok",
        "message": f"快照已建立：{snap_path}",
        "name": name,
        "source": str(src_path),
        "snapshot_path": str(snap_path),
        "file_count": len(_read_manifest(snap_path).get("files", {}))
        if _read_manifest(snap_path)
        else 0,
        "timestamp": now_iso(),
    }


def verify_snapshot(name: str) -> dict:
    """
    驗證指定快照內各檔案的 SHA-256 是否與 manifest 一致。

    參數:
        name: 快照名稱（.snapshots/<name>）。

    回傳:
        {
            "status": "ok" | "error" | "failed",
            "verified": bool,
            "name": str,
            "mismatched": [相對路徑, ...],
            "missing": [相對路徑, ...],
            "timestamp": str,
        }
    """
    ensure_dirs()
    snap_path = SNAPSHOT_DIR / name
    if not snap_path.is_dir():
        return {
            "status": "error",
            "message": f"快照不存在：{snap_path}",
            "verified": False,
            "name": name,
            "timestamp": now_iso(),
        }

    manifest = _read_manifest(snap_path)
    if manifest is None:
        return {
            "status": "error",
            "message": f"快照 manifest 缺損或無法讀取：{snap_path}",
            "verified": False,
            "name": name,
            "timestamp": now_iso(),
        }

    recorded_files = manifest.get("files", {})
    mismatched: list[str] = []
    missing: list[str] = []

    for rel_path, recorded_hash in recorded_files.items():
        try:
            file_path = _resolve_safe(rel_path, snap_path)
        except ValueError:
            mismatched.append(rel_path)
            continue
        if not file_path.is_file() or file_path.is_symlink():
            missing.append(rel_path)
            continue
        actual_hash = _compute_sha256(file_path)
        if actual_hash != recorded_hash:
            mismatched.append(rel_path)

    verified = len(mismatched) == 0 and len(missing) == 0

    if verified:
        return {
            "status": "ok",
            "message": f"快照驗證通過：{name}（{len(recorded_files)} 個檔案）",
            "verified": True,
            "name": name,
            "mismatched": [],
            "missing": [],
            "file_count": len(recorded_files),
            "timestamp": now_iso(),
        }

    return {
        "status": "failed",
        "message": f"快照驗證失敗：{name}（不匹配 {len(mismatched)} 個，缺失 {len(missing)} 個）",
        "verified": False,
        "name": name,
        "mismatched": mismatched,
        "missing": missing,
        "file_count": len(recorded_files),
        "timestamp": now_iso(),
    }


def rollback(name: str, target: str | Path = "sandbox") -> dict:
    """
    從指定快照還原到目標路徑。

    還原前必須先執行 verify_snapshot()，驗證失敗時禁止還原。

    參數:
        name: 快照名稱（.snapshots/<name>）。
        target: 還回目標路徑（相對專案根目錄或絕對路徑），預設為 "sandbox"。

    回傳:
        包含操作結果的字典。
    """
    ensure_dirs()

    snap_path = SNAPSHOT_DIR / name
    if not snap_path.is_dir():
        return {
            "status": "error",
            "message": f"快照不存在：{snap_path}",
            "name": name,
            "timestamp": now_iso(),
        }

    # 還原前先驗證快照完整性
    verification = verify_snapshot(name)
    if not verification["verified"]:
        return {
            "status": "rejected",
            "message": f"還原被拒絕：快照驗證失敗 - {verification['message']}",
            "name": name,
            "verification": verification,
            "timestamp": now_iso(),
        }

    dst_path = Path(target)
    if not dst_path.is_absolute():
        dst_path = PROJECT_ROOT / dst_path

    try:
        # 防路徑逃逸：確保目標在專案內
        _resolve_safe(dst_path, PROJECT_ROOT)
    except ValueError as exc:
        return {
            "status": "error",
            "message": str(exc),
            "name": name,
            "timestamp": now_iso(),
        }

    try:
        if dst_path.exists():
            if dst_path.is_dir():
                shutil.rmtree(dst_path)
            else:
                dst_path.unlink()
        if snap_path.is_dir():
            # 複製快照內容（排除 manifest.json）
            _safe_copy_tree(snap_path, dst_path)
            manifest_file = dst_path / MANIFEST_NAME
            if manifest_file.is_file():
                manifest_file.unlink()
        else:
            dst_path.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(snap_path, dst_path)
    except Exception as exc:  # noqa: BLE001
        return {
            "status": "error",
            "message": f"還原失敗：{exc}",
            "name": name,
            "target": str(dst_path),
            "timestamp": now_iso(),
        }

    return {
        "status": "ok",
        "message": f"已從快照 {name} 還原至 {dst_path}",
        "name": name,
        "snapshot_path": str(snap_path),
        "target": str(dst_path),
        "verified_before_rollback": True,
        "timestamp": now_iso(),
    }


def delete_snapshot(name: str) -> dict:
    """刪除指定名稱的快照。"""
    ensure_dirs()
    snap_path = SNAPSHOT_DIR / name
    if not snap_path.is_dir():
        return {
            "status": "error",
            "message": f"快照不存在：{snap_path}",
            "name": name,
            "timestamp": now_iso(),
        }
    try:
        shutil.rmtree(snap_path)
    except Exception as exc:  # noqa: BLE001
        return {
            "status": "error",
            "message": f"刪除快照失敗：{exc}",
            "name": name,
            "timestamp": now_iso(),
        }
    return {
        "status": "ok",
        "message": f"快照已刪除：{name}",
        "name": name,
        "timestamp": now_iso(),
    }


def compare_snapshot(name: str) -> dict:
    """
    比較目前 sandbox/ 與指定快照，回傳差異。

    回傳:
        {
            "status": "ok" | "error",
            "name": str,
            "added": [相對路徑, ...],        # 目前有但快照沒有
            "deleted": [相對路徑, ...],      # 快照有但目前沒有
            "modified": [相對路徑, ...],     # 兩者都有但雜湊不同
            "unchanged": [相對路徑, ...],    # 兩者都有且雜湊相同
            "timestamp": str,
        }
    """
    ensure_dirs()
    snap_path = SNAPSHOT_DIR / name
    if not snap_path.is_dir():
        return {
            "status": "error",
            "message": f"快照不存在：{snap_path}",
            "name": name,
            "timestamp": now_iso(),
        }

    manifest = _read_manifest(snap_path)
    if manifest is None:
        return {
            "status": "error",
            "message": f"快照 manifest 缺損或無法讀取：{snap_path}",
            "name": name,
            "timestamp": now_iso(),
        }

    recorded_files = manifest.get("files", {})
    current_files = _collect_files(SANDBOX_DIR)

    recorded_set = set(recorded_files.keys())
    current_set = set(current_files.keys())

    added = sorted(current_set - recorded_set)
    deleted = sorted(recorded_set - current_set)
    common = recorded_set & current_set

    modified = []
    unchanged = []
    for rel in common:
        if current_files[rel] != recorded_files[rel]:
            modified.append(rel)
        else:
            unchanged.append(rel)
    modified.sort()
    unchanged.sort()

    return {
        "status": "ok",
        "message": f"快照比較完成：{name}",
        "name": name,
        "snapshot_path": str(snap_path),
        "added": added,
        "deleted": deleted,
        "modified": modified,
        "unchanged": unchanged,
        "counts": {
            "added": len(added),
            "deleted": len(deleted),
            "modified": len(modified),
            "unchanged": len(unchanged),
        },
        "timestamp": now_iso(),
    }


def snapshot_sandbox(name: Optional[str] = None) -> dict:
    """對整個 sandbox/ 目錄建立快照。若未給名稱，自動以時間戳記命名。"""
    if name is None:
        name = f"sandbox_{datetime.now(timezone.utc).strftime('%Y%m%d_%H%M%S')}"
    return create_snapshot(name, SANDBOX_DIR)


def rollback_sandbox(name: str) -> dict:
    """從指定快照還原 sandbox/ 目錄（還原前會先驗證快照）。"""
    return rollback(name, SANDBOX_DIR)


def sandbox_files() -> list[str]:
    """列出 sandbox/ 下的所有檔案（相對路徑，不含符號連結）。"""
    ensure_dirs()
    if not SANDBOX_DIR.exists():
        return []
    return sorted(str(p.relative_to(SANDBOX_DIR)) for p in SANDBOX_DIR.rglob("*") if p.is_file() and not p.is_symlink())


def write_sandbox_file(rel_path: str, content: str) -> dict:
    """在 sandbox/ 下寫入檔案（供測試與實驗使用）。"""
    ensure_dirs()
    try:
        _resolve_safe(rel_path, SANDBOX_DIR)
    except ValueError as exc:
        return {"status": "error", "message": str(exc), "path": rel_path}
    target = SANDBOX_DIR / rel_path
    try:
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(content, encoding="utf-8")
    except Exception as exc:  # noqa: BLE001
        return {"status": "error", "message": f"寫入失敗：{exc}", "path": str(target)}
    return {"status": "ok", "message": "已寫入", "path": str(target)}


def read_sandbox_file(rel_path: str) -> dict:
    """讀取 sandbox/ 下的檔案內容。"""
    ensure_dirs()
    try:
        _resolve_safe(rel_path, SANDBOX_DIR)
    except ValueError as exc:
        return {"status": "error", "message": str(exc), "path": rel_path}
    target = SANDBOX_DIR / rel_path
    if not target.is_file() or target.is_symlink():
        return {"status": "error", "message": "檔案不存在", "path": str(target)}
    return {
        "status": "ok",
        "path": str(target),
        "content": target.read_text(encoding="utf-8"),
    }


if __name__ == "__main__":
    import json

    print("=== Snapshot / Rollback 模組 ===")
    print(f"專案根目錄：{PROJECT_ROOT}")
    print(f"快照目錄：{SNAPSHOT_DIR}")
    print(f"Sandbox 目錄：{SANDBOX_DIR}")
    print(f"現有快照：{list_snapshots()}")
    print(f"Sandbox 檔案：{sandbox_files()}")
