"""Tests for pure-Python APK Dynamic Compatibility Pre-Flight Check."""

from __future__ import annotations

import zipfile
from pathlib import Path
from types import SimpleNamespace

import pytest

from raa.runtime import Runtime
from raa.services.android.runtime_compat import check_apk_runtime_compatibility


@pytest.mark.asyncio
async def test_lightweight_sandbox_ready_apk(runtime: Runtime) -> None:
    proj = runtime.projects.create(name="CompatLite")
    apk = runtime.workspace.root / "pure_arm64.apk"
    with zipfile.ZipFile(apk, "w") as zf:
        zf.writestr("lib/arm64-v8a/libapp.so", b"\x7fELF")
        zf.writestr("classes.dex", b"dex\n035\x00com/example/MainActivity;")

    res = await runtime.invoke(
        "device_runtime_compat_check",
        {"apk_path": str(apk), "project_id": proj.id},
        profile="core",
    )
    assert res.data["is_arm64_only"] is True
    assert res.data["is_32bit_only"] is False
    assert res.data["gms_dependencies"] == []
    assert res.data["lightweight_sandbox_ready"] is True
    assert res.data["recommended_runtime"] == "lightweight_sandbox"


def test_32bit_gms_and_hardware_flags(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    apk = tmp_path / "heavy_32bit.apk"
    with zipfile.ZipFile(apk, "w") as zf:
        zf.writestr("AndroidManifest.xml", b"\x03\x00\x08\x00")
        zf.writestr("lib/armeabi-v7a/liblegacy.so", b"\x7fELF")
        zf.writestr(
            "classes.dex",
            b"dex\n035\x00com/google/android/gms/common/api/GoogleApiClient;"
            b"com/google/firebase/FirebaseApp;",
        )

    fake_manifest = SimpleNamespace(
        requested_permissions=[
            SimpleNamespace(name="android.permission.CAMERA"),
            SimpleNamespace(name="android.permission.ACCESS_FINE_LOCATION"),
            SimpleNamespace(name="android.permission.BLUETOOTH_SCAN"),
        ],
        features=[
            SimpleNamespace(name="android.hardware.camera", required=True),
            SimpleNamespace(name="android.hardware.bluetooth_le", required=True),
            SimpleNamespace(name="android.hardware.location.gps", required=False),
        ],
    )
    monkeypatch.setattr(
        "raa.services.android.runtime_compat.parse_manifest",
        lambda _raw: fake_manifest,
    )

    report = check_apk_runtime_compatibility(apk)
    assert report["manifest_parsed"] is True
    assert report["is_32bit_only"] is True
    assert report["has_arm64"] is False
    assert set(report["gms_dependencies"]) == {"google_play_services", "firebase"}
    assert report["hardware"]["camera"]["required"] is True
    assert report["hardware"]["bluetooth_ble"]["required"] is True
    assert report["hardware"]["gps_location"]["optional"] is True
    assert report["lightweight_sandbox_ready"] is False
    assert report["recommended_runtime"] == "physical_device"
    assert len(report["blockers"]) == 1
