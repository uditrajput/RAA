"""Native Android device settings, privilege-tier, freeze/suspend, split-APK backup & iOS signing MCP tools.

Registers 4 focused, zero-download tools:
- device_settings_manage
- device_app_state_control
- device_app_backup_splits
- ios_ipa_signing_inspect
"""

from __future__ import annotations

from pathlib import Path
from typing import Literal

from pydantic import Field

from raa.errors import InvalidArgumentsError
from raa.policy.scopes import PROJECT_READ, STATIC_READ
from raa.registry.models import (
    CapabilityRegistry,
    ToolAnnotations,
    ToolContext,
    ToolInput,
    ToolOutcome,
    ToolSpec,
)
from raa.registry.profiles import CORE, DYNAMIC
from raa.services.android.device_settings import (
    backup_package_splits,
    control_app_state,
    detect_privilege_tier,
    get_setting,
    restore_setting_snapshot,
    set_setting_with_verify,
)
from raa.services.android.runtime_compat import check_apk_runtime_compatibility
from raa.services.platform.ios_signing import inspect_ipa_signing


class DeviceSettingsManageInput(ToolInput):
    action: Literal["get", "set", "restore"] = Field(
        description="Read a setting, update with read-back verification + snapshot, or restore a snapshot."
    )
    namespace: Literal["global", "secure", "system"] = Field(
        default="global",
        description="Android settings table namespace.",
    )
    key: str = Field(default="http_proxy", description="Settings key name.")
    value: str = Field(default="", description="Value to write when action='set'.")
    snapshot_id: str = Field(default="", description="Snapshot ID when action='restore'.")
    serial: str | None = Field(default=None, description="Optional ADB device serial.")


class DeviceAppStateControlInput(ToolInput):
    action: Literal["freeze", "suspend", "unfreeze", "unsuspend", "privilege_tier"] = Field(
        description="Freeze/suspend/unfreeze/unsuspend a package, or probe device privilege tier."
    )
    package: str = Field(default="", description="Target Android package name.")
    user_id: int = Field(default=0, ge=0, description="Android user/work-profile ID.")
    serial: str | None = Field(default=None, description="Optional ADB device serial.")


class DeviceAppBackupSplitsInput(ToolInput):
    package: str = Field(min_length=1, description="Installed Android package name to back up.")
    serial: str | None = Field(default=None, description="Optional ADB device serial.")


class IosIpaSigningInspectInput(ToolInput):
    ipa_path: str = Field(min_length=1, description="Path to target .ipa file.")
    project_id: str | None = Field(
        default=None, description="Optional project ID for policy scoping."
    )


class DeviceRuntimeCompatCheckInput(ToolInput):
    apk_path: str = Field(min_length=1, description="Path to target .apk file.")
    project_id: str | None = Field(
        default=None, description="Optional project ID for policy scoping."
    )


async def _device_settings_manage(ctx: ToolContext, args: DeviceSettingsManageInput) -> ToolOutcome:
    if args.action == "get":
        return ToolOutcome(
            data=get_setting(namespace=args.namespace, key=args.key, serial=args.serial)
        )
    if args.action == "set":
        return ToolOutcome(
            data=set_setting_with_verify(
                workspace_root=ctx.runtime.workspace.root,
                namespace=args.namespace,
                key=args.key,
                value=args.value,
                serial=args.serial,
            )
        )
    return ToolOutcome(
        data=restore_setting_snapshot(
            workspace_root=ctx.runtime.workspace.root,
            snapshot_id=args.snapshot_id,
            serial=args.serial,
        )
    )


async def _device_app_state_control(
    ctx: ToolContext, args: DeviceAppStateControlInput
) -> ToolOutcome:
    _ = ctx
    if args.action == "privilege_tier":
        return ToolOutcome(data=detect_privilege_tier(serial=args.serial))
    return ToolOutcome(
        data=control_app_state(
            package=args.package,
            action=args.action,
            user_id=args.user_id,
            serial=args.serial,
        )
    )


async def _device_app_backup_splits(
    ctx: ToolContext, args: DeviceAppBackupSplitsInput
) -> ToolOutcome:
    return ToolOutcome(
        data=backup_package_splits(
            workspace_root=ctx.runtime.workspace.root,
            package=args.package,
            serial=args.serial,
        )
    )


def _resolve_allowed_ipa(ctx: ToolContext, raw_path: str) -> Path:
    target = Path(raw_path).expanduser().resolve()
    allowed_roots = [ctx.runtime.workspace.root, *ctx.runtime.settings.resolved_input_roots()]
    if not any(ctx.runtime.workspace.is_within(target, root) for root in allowed_roots):
        raise InvalidArgumentsError(
            f"Path '{target}' is outside workspace and configured input roots."
        )
    return target


async def _ios_ipa_signing_inspect(
    ctx: ToolContext, args: IosIpaSigningInspectInput
) -> ToolOutcome:
    target = _resolve_allowed_ipa(ctx, args.ipa_path)
    return ToolOutcome(data=inspect_ipa_signing(target))


async def _device_runtime_compat_check(
    ctx: ToolContext, args: DeviceRuntimeCompatCheckInput
) -> ToolOutcome:
    target = _resolve_allowed_ipa(ctx, args.apk_path)
    return ToolOutcome(data=check_apk_runtime_compatibility(target))


def register(registry: CapabilityRegistry) -> None:
    registry.register(
        ToolSpec(
            name="device_settings_manage",
            title="Inspect, Update & Restore Android Settings",
            description=(
                "Read, update (with read-back verification and JSON undo snapshot), or restore "
                "Android global/secure/system settings with plain-English descriptions."
            ),
            input_model=DeviceSettingsManageInput,
            handler=_device_settings_manage,
            family="device",
            profiles=DYNAMIC,
            scopes=frozenset(),
            annotations=ToolAnnotations(read_only=False),
        )
    )
    registry.register(
        ToolSpec(
            name="device_app_state_control",
            title="Freeze, Suspend, Unfreeze App & Probe Privilege Tier",
            description=(
                "Neutralize or restore Android packages via pm disable-user/suspend/enable with "
                "--user <id> support, or detect active privilege tier (root/shizuku/wireless/adb)."
            ),
            input_model=DeviceAppStateControlInput,
            handler=_device_app_state_control,
            family="device",
            profiles=DYNAMIC,
            scopes=frozenset(),
            annotations=ToolAnnotations(read_only=False),
        )
    )
    registry.register(
        ToolSpec(
            name="device_app_backup_splits",
            title="Backup Installed Base & Split APKs",
            description=(
                "Resolve all APK paths for an installed Android package via pm path and pull "
                "base + split APKs into a timestamped workspace backup directory."
            ),
            input_model=DeviceAppBackupSplitsInput,
            handler=_device_app_backup_splits,
            family="device",
            profiles=DYNAMIC,
            scopes=frozenset(),
            annotations=ToolAnnotations(read_only=False),
        )
    )
    registry.register(
        ToolSpec(
            name="ios_ipa_signing_inspect",
            title="Inspect iOS IPA Provisioning & Entitlements",
            description=(
                "Pure-Python parser for embedded.mobileprovision and Info.plist inside .ipa "
                "archives: reports team, expiration, get-task-allow, keychain/app groups, "
                "associated domains, and security risk flags."
            ),
            input_model=IosIpaSigningInspectInput,
            handler=_ios_ipa_signing_inspect,
            family="platform",
            profiles=CORE,
            scopes=frozenset({PROJECT_READ, STATIC_READ}),
            annotations=ToolAnnotations(read_only=True, idempotent=True),
        )
    )
    registry.register(
        ToolSpec(
            name="device_runtime_compat_check",
            title="APK Dynamic Compatibility Pre-Flight Check",
            description=(
                "Inspect APK native ABIs (arm64-v8a vs 32-bit), Google Play Services / Firebase "
                "dependencies, and hardware features (camera, GPS, BLE, NFC, telephony) to "
                "recommend lightweight sandbox, AVD with Play, or physical device."
            ),
            input_model=DeviceRuntimeCompatCheckInput,
            handler=_device_runtime_compat_check,
            family="device",
            profiles=CORE,
            scopes=frozenset({PROJECT_READ, STATIC_READ}),
            annotations=ToolAnnotations(read_only=True, idempotent=True),
        )
    )
