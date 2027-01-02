"""Tests for Android device settings editor, privilege tier, freeze/suspend,
split-APK backup, expanded OEM debloat catalog, host doctor iOS checks,
and pure-Python IPA provisioning/entitlements inspector.
"""

from __future__ import annotations

import plistlib
import zipfile
from datetime import UTC, datetime, timedelta
from pathlib import Path
from types import SimpleNamespace

import pytest

from raa.runtime import Runtime
from raa.services.android.device_settings import (
    backup_package_splits,
    control_app_state,
    detect_privilege_tier,
    restore_setting_snapshot,
    set_setting_with_verify,
)
from raa.services.debloat import AndroidDebloatService
from raa.services.host_doctor import inspect_host_capabilities
from raa.services.platform.ios_signing import inspect_ipa_signing


def test_device_settings_put_verify_and_restore(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    store: dict[tuple[str, str], str] = {("global", "http_proxy"): "10.0.0.1:8080"}

    def fake_run(cmd: list[str], **_: object) -> SimpleNamespace:
        if cmd[-4:-2] == ["settings", "get"]:
            ns, key = cmd[-2], cmd[-1]
            return SimpleNamespace(returncode=0, stdout=store.get((ns, key), "null"), stderr="")
        if cmd[-5:-3] == ["settings", "put"]:
            ns, key, val = cmd[-3], cmd[-2], cmd[-1]
            store[(ns, key)] = val
            return SimpleNamespace(returncode=0, stdout="", stderr="")
        if cmd[-4:-2] == ["settings", "delete"]:
            ns, key = cmd[-2], cmd[-1]
            store.pop((ns, key), None)
            return SimpleNamespace(returncode=0, stdout="", stderr="")
        return SimpleNamespace(returncode=1, stdout="", stderr="unknown")

    monkeypatch.setattr("raa.services.android.device_settings.subprocess.run", fake_run)

    res = set_setting_with_verify(
        workspace_root=tmp_path,
        namespace="global",
        key="http_proxy",
        value="127.0.0.1:8888",
        serial="emulator-5554",
    )
    assert res["ok"] is True
    assert res["verified"] is True
    assert res["previous_value"] == "10.0.0.1:8080"
    assert res["actual_value"] == "127.0.0.1:8888"

    restored = restore_setting_snapshot(
        workspace_root=tmp_path,
        snapshot_id=res["snapshot_id"],
        serial="emulator-5554",
    )
    assert restored["ok"] is True
    assert restored["verified"] is True
    assert restored["actual_value"] == "10.0.0.1:8080"


def test_privilege_tier_and_app_state_control(monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[list[str]] = []

    def fake_run(cmd: list[str], **_: object) -> SimpleNamespace:
        calls.append(cmd)
        joined = " ".join(cmd)
        if joined.endswith("shell id"):
            return SimpleNamespace(returncode=0, stdout="uid=2000(shell)", stderr="")
        if "moe.shizuku.privileged.api" in joined:
            return SimpleNamespace(
                returncode=0, stdout="package:moe.shizuku.privileged.api", stderr=""
            )
        return SimpleNamespace(returncode=0, stdout="new state: disabled-user", stderr="")

    monkeypatch.setattr("raa.services.android.device_settings.subprocess.run", fake_run)

    tier = detect_privilege_tier(serial="192.168.1.20:5555")
    assert tier["connected"] is True
    assert tier["active_tier"] == "shizuku"
    assert tier["capabilities"]["wireless_adb"] is True

    frz = control_app_state(package="com.miui.msa.global", action="freeze", user_id=10)
    assert frz["ok"] is True
    assert "--user" in calls[-1] and "10" in calls[-1]


def test_backup_package_splits(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    def fake_run(cmd: list[str], **_: object) -> SimpleNamespace:
        if "pm" in cmd and "path" in cmd:
            return SimpleNamespace(
                returncode=0,
                stdout="package:/data/app/base.apk\npackage:/data/app/split_config.arm64_v8a.apk\n",
                stderr="",
            )
        if "pull" in cmd:
            Path(cmd[-1]).write_bytes(b"PK\x03\x04")
            return SimpleNamespace(returncode=0, stdout="1 file pulled", stderr="")
        return SimpleNamespace(returncode=1, stdout="", stderr="")

    monkeypatch.setattr("raa.services.android.device_settings.subprocess.run", fake_run)

    out = backup_package_splits(workspace_root=tmp_path, package="com.example.app")
    assert out["ok"] is True
    assert out["split_count"] == 2
    assert len(out["pulled_files"]) == 2


def test_expanded_debloat_oem_catalog_and_user_keep_data(tmp_path: Path) -> None:
    svc = AndroidDebloatService(tmp_path)
    res = svc.apply_debloat(
        packages=[
            "com.miui.msa.global",
            "com.samsung.android.rubin.app",
            "com.transsion.phoenix",
            "com.android.systemui",
        ],
        dry_run=True,
        user_id=10,
        keep_data=True,
    )
    assert res["user_id"] == 10
    assert res["keep_data"] is True
    assert res["blocked_count"] == 1
    assert res["actionable_count"] == 3
    for item in res["preview"]:
        assert "--user 10" in item["planned_command"]
        assert "-k --user 10" in item["uninstall_command_preview"]


@pytest.mark.asyncio
async def test_ios_ipa_signing_inspect_and_host_doctor(runtime: Runtime) -> None:
    proj = runtime.projects.create(name="IosSigningTest")
    ipa = runtime.workspace.root / "sample.ipa"
    info_bytes = plistlib.dumps(
        {"CFBundleIdentifier": "com.example.iosapp", "CFBundleShortVersionString": "1.2.3"}
    )
    profile_bytes = plistlib.dumps(
        {
            "Name": "Dev Profile",
            "UUID": "0000-1111",
            "TeamName": "Example Corp",
            "TeamIdentifier": ["ABCDE12345"],
            "ExpirationDate": datetime.now(UTC) - timedelta(days=5),
            "ProvisionedDevices": ["udid1", "udid2"],
            "Entitlements": {
                "application-identifier": "ABCDE12345.*",
                "get-task-allow": True,
                "aps-environment": "development",
                "keychain-access-groups": ["ABCDE12345.*"],
                "com.apple.security.application-groups": ["group.com.example.shared"],
            },
        }
    )
    cms_blob = b"\x30\x82\x01\x00" + profile_bytes + b"\x00\x00"
    with zipfile.ZipFile(ipa, "w") as zf:
        zf.writestr("Payload/Demo.app/Info.plist", info_bytes)
        zf.writestr("Payload/Demo.app/embedded.mobileprovision", cms_blob)

    res = await runtime.invoke(
        "ios_ipa_signing_inspect",
        {"ipa_path": str(ipa), "project_id": proj.id},
        profile="core",
    )
    assert res.data["has_provisioning_profile"] is True
    assert res.data["bundle_id"] == "com.example.iosapp"
    assert res.data["team_id"] == "ABCDE12345"
    assert res.data["expired"] is True
    assert res.data["get_task_allow"] is True
    flag_ids = {f["id"] for f in res.data["risk_flags"]}
    assert "get_task_allow_enabled" in flag_ids
    assert "profile_expired" in flag_ids
    assert "wildcard_app_id" in flag_ids

    doctor = inspect_host_capabilities(runtime.workspace.root)
    assert "ios_binaries" in doctor
    assert any(c["name"] == "ios_toolchain_ready" for c in doctor["checks"])

    # Direct service check without profile
    bare_ipa = runtime.workspace.root / "bare.ipa"
    with zipfile.ZipFile(bare_ipa, "w") as zf:
        zf.writestr("Payload/Bare.app/Info.plist", info_bytes)
    bare_res = inspect_ipa_signing(bare_ipa)
    assert bare_res["has_provisioning_profile"] is False
