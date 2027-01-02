"""Enhanced Host & Virtualization Prerequisite Doctor.

Inspired by simbox doctor: inspects host Python runtime, OS/architecture,
workspace disk headroom, container/virtualization tooling, and mobile CLI
prerequisites in a single pure-Python diagnostic report.
"""

from __future__ import annotations

import os
import platform
import shutil
import sys
from pathlib import Path
from typing import Any


def inspect_host_capabilities(workspace_root: Path) -> dict[str, Any]:
    """Inspect host OS, runtime, disk headroom, and mobile/container prerequisites."""
    workspace_root.mkdir(parents=True, exist_ok=True)
    disk = shutil.disk_usage(workspace_root)
    free_gb = round(disk.free / (1024**3), 2)

    binaries = ("adb", "docker", "java", "git", "python")
    detected_binaries = {b: shutil.which(b) for b in binaries}
    ios_binaries = ("swift", "usbmuxd", "idevice_id", "xtool")
    detected_ios_binaries = {b: shutil.which(b) for b in ios_binaries}

    sys_name = platform.system().lower()
    kvm_available = sys_name == "linux" and Path("/dev/kvm").exists()
    wsl_present = sys_name == "windows" and bool(shutil.which("wsl"))

    checks: list[dict[str, Any]] = [
        {
            "name": "python_runtime",
            "ok": sys.version_info >= (3, 11),
            "detail": platform.python_version(),
        },
        {
            "name": "workspace_disk_free_gb",
            "ok": free_gb >= 1.0,
            "detail": f"{free_gb} GiB free at {workspace_root}",
        },
        {
            "name": "adb_available",
            "ok": detected_binaries["adb"] is not None,
            "detail": detected_binaries["adb"]
            or "Not found in PATH (optional for static analysis)",
        },
        {
            "name": "docker_available",
            "ok": detected_binaries["docker"] is not None,
            "detail": detected_binaries["docker"] or "Not found in PATH (optional)",
        },
        {
            "name": "ios_toolchain_ready",
            "ok": any(detected_ios_binaries.values()),
            "detail": ", ".join(
                f"{k}={'ok' if v else 'missing'}" for k, v in detected_ios_binaries.items()
            ),
        },
    ]

    return {
        "os": platform.system(),
        "os_release": platform.release(),
        "arch": platform.machine(),
        "cpu_count": os.cpu_count() or 1,
        "python_version": platform.python_version(),
        "workspace_free_gb": free_gb,
        "kvm_available": kvm_available,
        "wsl_available": wsl_present,
        "detected_binaries": detected_binaries,
        "ios_binaries": detected_ios_binaries,
        "checks": checks,
        "core_ready": sys.version_info >= (3, 11) and free_gb >= 0.25,
    }
