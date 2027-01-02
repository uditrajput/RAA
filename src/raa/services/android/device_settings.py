"""Android hidden settings editor, privilege-tier probe, app freeze/suspend & split-APK backup.

Pure-Python ADB wrapper enforcing:
- Plain-English descriptions for RE/security-relevant global/secure/system keys
- Read-back verification after every setting mutation
- JSON undo snapshot persistence under ``<workspace>/settings_snapshots/``
- Multi-tier privilege detection (adb / wireless / shizuku / root)
- Reversible app freeze/suspend/unfreeze with ``--user <id>`` support
- Split-APK live backup via ``pm path <package>``
"""

from __future__ import annotations

import json
import re
import shutil
import subprocess
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from raa.errors import InvalidArgumentsError

_VALID_NAMESPACES = frozenset({"global", "secure", "system"})
_SAFE_KEY_RE = re.compile(r"^[a-zA-Z0-9._-]+$")
_SAFE_PKG_RE = re.compile(r"^[a-zA-Z0-9._]+$")

KNOWN_SETTINGS: dict[str, dict[str, str]] = {
    "global:http_proxy": {
        "description": "Device-wide HTTP proxy host:port for intercepting mobile traffic.",
        "risk": "medium",
    },
    "global:private_dns_mode": {
        "description": "Private DNS mode (off, opportunistic, hostname).",
        "risk": "low",
    },
    "global:adb_enabled": {
        "description": "Whether USB debugging (ADB) is enabled.",
        "risk": "high",
    },
    "global:adb_wifi_enabled": {
        "description": "Whether Android 11+ Wireless Debugging is enabled.",
        "risk": "high",
    },
    "global:stay_on_while_plugged_in": {
        "description": "Keep screen awake while charging (bitmask: 1=AC, 2=USB, 4=Wireless).",
        "risk": "low",
    },
    "global:animator_duration_scale": {
        "description": "Animation duration scale (0.0 disables animations for faster UI automation).",
        "risk": "low",
    },
    "global:development_settings_enabled": {
        "description": "Whether Developer Options are enabled.",
        "risk": "medium",
    },
    "secure:mock_location": {
        "description": "Legacy mock GPS location toggle.",
        "risk": "medium",
    },
    "secure:install_non_market_apps": {
        "description": "Allow sideloading APKs from unknown sources (legacy).",
        "risk": "high",
    },
    "system:screen_off_timeout": {
        "description": "Screen sleep timeout in milliseconds.",
        "risk": "low",
    },
}


def _adb_base(serial: str | None) -> list[str]:
    adb = shutil.which("adb") or "adb"
    cmd = [adb]
    if serial:
        cmd.extend(["-s", serial])
    return cmd


def _run_adb(
    args: list[str], *, serial: str | None = None, timeout: float = 15.0
) -> tuple[int, str, str]:
    try:
        proc = subprocess.run(
            [*_adb_base(serial), *args],
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
        return proc.returncode, proc.stdout.strip(), proc.stderr.strip()
    except (OSError, subprocess.SubprocessError) as exc:
        return 1, "", f"{type(exc).__name__}: {exc}"


def _validate_namespace_and_key(namespace: str, key: str) -> tuple[str, str]:
    ns = namespace.strip().lower()
    if ns not in _VALID_NAMESPACES:
        raise InvalidArgumentsError(
            f"Invalid settings namespace '{namespace}'. Must be one of: global, secure, system."
        )
    clean_key = key.strip()
    if not clean_key or not _SAFE_KEY_RE.match(clean_key):
        raise InvalidArgumentsError(f"Invalid settings key '{key}'.")
    return ns, clean_key


def _validate_package(package: str) -> str:
    pkg = package.strip()
    if not pkg or not _SAFE_PKG_RE.match(pkg):
        raise InvalidArgumentsError(f"Invalid Android package name '{package}'.")
    return pkg


def _snapshot_dir(workspace_root: Path) -> Path:
    d = workspace_root / "settings_snapshots"
    d.mkdir(parents=True, exist_ok=True)
    return d


def get_setting(
    *,
    namespace: str,
    key: str,
    serial: str | None = None,
) -> dict[str, Any]:
    ns, clean_key = _validate_namespace_and_key(namespace, key)
    rc, out, err = _run_adb(["shell", "settings", "get", ns, clean_key], serial=serial)
    meta = KNOWN_SETTINGS.get(f"{ns}:{clean_key}", {})
    return {
        "ok": rc == 0,
        "namespace": ns,
        "key": clean_key,
        "value": None if out == "null" else out,
        "description": meta.get("description", ""),
        "risk": meta.get("risk", "unknown"),
        "error": err if rc != 0 else "",
    }


def set_setting_with_verify(
    *,
    workspace_root: Path,
    namespace: str,
    key: str,
    value: str,
    serial: str | None = None,
) -> dict[str, Any]:
    """Update an Android setting, persist an undo snapshot, and read back to verify."""
    ns, clean_key = _validate_namespace_and_key(namespace, key)
    before = get_setting(namespace=ns, key=clean_key, serial=serial)
    prev_value = before["value"]

    rc, _, err = _run_adb(["shell", "settings", "put", ns, clean_key, value], serial=serial)
    if rc != 0:
        return {
            "ok": False,
            "namespace": ns,
            "key": clean_key,
            "previous_value": prev_value,
            "requested_value": value,
            "verified": False,
            "error": err or "adb settings put failed",
        }

    after = get_setting(namespace=ns, key=clean_key, serial=serial)
    verified = after["value"] == value
    ts = datetime.now(UTC).strftime("%Y%m%dT%H%M%SZ")
    snap_id = f"set_{ns}_{clean_key}_{ts}".replace(".", "_")
    snap_path = _snapshot_dir(workspace_root) / f"{snap_id}.json"
    snapshot = {
        "snapshot_id": snap_id,
        "serial": serial,
        "namespace": ns,
        "key": clean_key,
        "previous_value": prev_value,
        "new_value": value,
        "verified": verified,
        "created_at": datetime.now(UTC).isoformat(),
    }
    snap_path.write_text(json.dumps(snapshot, indent=2), encoding="utf-8")

    return {
        "ok": True,
        "snapshot_id": snap_id,
        "snapshot_path": str(snap_path),
        "namespace": ns,
        "key": clean_key,
        "previous_value": prev_value,
        "actual_value": after["value"],
        "verified": verified,
        "undo_command": (
            f"adb settings delete {ns} {clean_key}"
            if prev_value is None
            else f"adb settings put {ns} {clean_key} {prev_value}"
        ),
    }


def restore_setting_snapshot(
    *,
    workspace_root: Path,
    snapshot_id: str,
    serial: str | None = None,
) -> dict[str, Any]:
    snap_path = _snapshot_dir(workspace_root) / f"{Path(snapshot_id).name}.json"
    if not snap_path.is_file():
        raise InvalidArgumentsError(f"Settings snapshot not found: {snapshot_id}")
    snap = json.loads(snap_path.read_text(encoding="utf-8"))
    ns = str(snap["namespace"])
    key = str(snap["key"])
    prev_val = snap.get("previous_value")
    target_serial = serial or snap.get("serial")

    if prev_val is None:
        rc, _, err = _run_adb(["shell", "settings", "delete", ns, key], serial=target_serial)
    else:
        rc, _, err = _run_adb(
            ["shell", "settings", "put", ns, key, str(prev_val)],
            serial=target_serial,
        )
    after = get_setting(namespace=ns, key=key, serial=target_serial)
    return {
        "ok": rc == 0,
        "snapshot_id": snapshot_id,
        "namespace": ns,
        "key": key,
        "restored_value": prev_val,
        "actual_value": after["value"],
        "verified": after["value"] == prev_val,
        "error": err if rc != 0 else "",
    }


def detect_privilege_tier(*, serial: str | None = None) -> dict[str, Any]:
    """Detect highest available Android control tier: root, shizuku, wireless, or adb."""
    rc_id, id_out, _ = _run_adb(["shell", "id"], serial=serial)
    connected = rc_id == 0
    has_root = False
    has_shizuku = False
    is_wireless = bool(serial and ":" in serial)

    if connected:
        if "uid=0(" in id_out:
            has_root = True
        else:
            rc_su, su_out, _ = _run_adb(["shell", "su", "-c", "id"], serial=serial, timeout=5.0)
            has_root = rc_su == 0 and "uid=0(" in su_out
        rc_shz, shz_out, _ = _run_adb(
            ["shell", "pm", "list", "packages", "moe.shizuku.privileged.api"],
            serial=serial,
            timeout=5.0,
        )
        has_shizuku = rc_shz == 0 and "moe.shizuku.privileged.api" in shz_out

    if has_root:
        tier = "root"
    elif has_shizuku:
        tier = "shizuku"
    elif is_wireless:
        tier = "wireless"
    elif connected:
        tier = "adb"
    else:
        tier = "unavailable"

    return {
        "connected": connected,
        "serial": serial,
        "active_tier": tier,
        "capabilities": {
            "root": has_root,
            "shizuku_installed": has_shizuku,
            "wireless_adb": is_wireless,
            "shell_adb": connected,
        },
    }


def control_app_state(
    *,
    package: str,
    action: str,
    user_id: int = 0,
    serial: str | None = None,
) -> dict[str, Any]:
    """Freeze (disable-user), suspend, or unfreeze/unsuspend an Android package."""
    pkg = _validate_package(package)
    act = action.strip().lower()
    uid = max(0, int(user_id))

    if act == "freeze":
        cmd = ["shell", "pm", "disable-user", "--user", str(uid), pkg]
    elif act == "suspend":
        cmd = ["shell", "pm", "suspend", "--user", str(uid), pkg]
    elif act == "unfreeze":
        cmd = ["shell", "pm", "enable", "--user", str(uid), pkg]
    elif act == "unsuspend":
        cmd = ["shell", "pm", "unsuspend", "--user", str(uid), pkg]
    else:
        raise InvalidArgumentsError(
            f"Invalid app state action '{action}'. Must be freeze, suspend, unfreeze, or unsuspend."
        )

    rc, out, err = _run_adb(cmd, serial=serial)
    return {
        "ok": rc == 0,
        "package": pkg,
        "action": act,
        "user_id": uid,
        "output": out,
        "error": err if rc != 0 else "",
    }


def backup_package_splits(
    *,
    workspace_root: Path,
    package: str,
    serial: str | None = None,
) -> dict[str, Any]:
    """Pull base and all split APKs for a live installed package via ``pm path``."""
    pkg = _validate_package(package)
    rc, out, err = _run_adb(["shell", "pm", "path", pkg], serial=serial)
    if rc != 0 or not out:
        return {
            "ok": False,
            "package": pkg,
            "pulled_files": [],
            "error": err or f"Package '{pkg}' not found on device.",
        }

    remote_paths = [
        line.removeprefix("package:").strip()
        for line in out.splitlines()
        if line.strip().startswith("package:")
    ]
    ts = datetime.now(UTC).strftime("%Y%m%dT%H%M%SZ")
    dest_dir = workspace_root / "apk_backups" / f"{pkg}_{ts}"
    dest_dir.mkdir(parents=True, exist_ok=True)

    pulled: list[str] = []
    errors: list[str] = []
    for rpath in remote_paths:
        local_name = Path(rpath).name or "base.apk"
        target = dest_dir / local_name
        p_rc, _, p_err = _run_adb(["pull", rpath, str(target)], serial=serial, timeout=60.0)
        if p_rc == 0:
            pulled.append(str(target))
        else:
            errors.append(f"{rpath}: {p_err}")

    return {
        "ok": len(pulled) > 0 and not errors,
        "package": pkg,
        "backup_dir": str(dest_dir),
        "split_count": len(remote_paths),
        "pulled_files": pulled,
        "errors": errors,
    }
