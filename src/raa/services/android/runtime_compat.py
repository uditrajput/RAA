"""Pure-Python APK Dynamic Compatibility Pre-Flight Check.

Inspects an APK's native ABIs (arm64-v8a vs 32-bit), Google Play Services /
Firebase dependencies, and hardware requirements (camera, GPS, Bluetooth/BLE,
NFC, telephony) to recommend whether the APK fits a lightweight sandbox, a full
Android AVD with Play Services, or a physical device.
"""

from __future__ import annotations

import contextlib
import zipfile
from pathlib import Path
from typing import Any

from raa.errors import InvalidArgumentsError
from raa.services.android.manifest import parse_manifest

_GMS_DEX_MARKERS: tuple[tuple[str, str], ...] = (
    ("google_play_services", "com/google/android/gms/"),
    ("firebase", "com/google/firebase/"),
    ("play_billing", "com/android/vending/billing/"),
    ("play_core", "com/google/android/play/core/"),
)

_HARDWARE_RULES: dict[str, tuple[tuple[str, ...], tuple[str, ...]]] = {
    "camera": (
        ("android.hardware.camera",),
        ("android.permission.CAMERA",),
    ),
    "gps_location": (
        ("android.hardware.location",),
        ("android.permission.ACCESS_FINE_LOCATION", "android.permission.ACCESS_COARSE_LOCATION"),
    ),
    "bluetooth_ble": (
        ("android.hardware.bluetooth",),
        (
            "android.permission.BLUETOOTH",
            "android.permission.BLUETOOTH_SCAN",
            "android.permission.BLUETOOTH_CONNECT",
        ),
    ),
    "nfc": (
        ("android.hardware.nfc",),
        ("android.permission.NFC",),
    ),
    "telephony": (
        ("android.hardware.telephony",),
        ("android.permission.CALL_PHONE", "android.permission.READ_PHONE_STATE"),
    ),
}


def check_apk_runtime_compatibility(apk_path: Path) -> dict[str, Any]:
    """Evaluate APK ABIs, Play Services usage, and hardware requirements for dynamic testing."""
    if not apk_path.is_file():
        raise InvalidArgumentsError(f"APK file not found: {apk_path}")

    abis: set[str] = set()
    has_split_hint = False
    gms_detected: set[str] = set()
    required_features: list[str] = []
    optional_features: list[str] = []
    permissions: set[str] = set()
    manifest_parsed = False

    with zipfile.ZipFile(apk_path, "r") as zf:
        names = zf.namelist()
        for name in names:
            norm = name.replace("\\", "/")
            if norm.startswith("lib/"):
                parts = norm.split("/")
                if len(parts) >= 3 and parts[2].lower().endswith(".so"):
                    abis.add(parts[1])
            elif norm.startswith("split_") and norm.endswith(".apk"):
                has_split_hint = True
            elif norm == "AndroidManifest.xml":
                raw = zf.read(name)
                if raw and not raw.lstrip().startswith(b"<"):
                    with contextlib.suppress(Exception):
                        manifest = parse_manifest(raw)
                        manifest_parsed = True
                        permissions = {p.name for p in manifest.requested_permissions}
                        for feat in manifest.features:
                            if feat.required:
                                required_features.append(feat.name)
                            else:
                                optional_features.append(feat.name)
            elif norm.endswith(".dex"):
                with contextlib.suppress(OSError, KeyError):
                    dex_bytes = zf.read(name)
                    for label, marker in _GMS_DEX_MARKERS:
                        if marker.encode("ascii") in dex_bytes:
                            gms_detected.add(label)

    # Check manifest metadata permissions for Play Billing / GMS hints too
    if "com.android.vending.BILLING" in permissions:
        gms_detected.add("play_billing")

    sorted_abis = sorted(abis)
    has_arm64 = "arm64-v8a" in abis
    has_x86_64 = "x86_64" in abis
    has_32bit = bool(abis & {"armeabi-v7a", "armeabi", "x86"})
    has_64bit = has_arm64 or has_x86_64
    is_32bit_only = bool(abis) and has_32bit and not has_64bit
    is_arm64_only = sorted_abis == ["arm64-v8a"]

    hardware: dict[str, dict[str, Any]] = {}
    for hw_name, (feat_prefixes, perm_names) in _HARDWARE_RULES.items():
        req_match = [f for f in required_features if f.startswith(feat_prefixes)]
        opt_match = [f for f in optional_features if f.startswith(feat_prefixes)]
        perm_match = sorted(p for p in permissions if p in perm_names)
        hardware[hw_name] = {
            "required": bool(req_match),
            "optional": bool(opt_match) and not req_match,
            "permissions": perm_match,
            "features": sorted(set(req_match + opt_match)),
        }

    blockers: list[str] = []
    warnings: list[str] = []

    if is_32bit_only:
        blockers.append(
            f"32-bit-only native libraries ({', '.join(sorted_abis)}); "
            "incompatible with arm64-only lightweight sandboxes."
        )
    if gms_detected:
        warnings.append(
            f"Uses Google Play / Firebase services ({', '.join(sorted(gms_detected))}); "
            "may fail without Play Services."
        )
    req_hw = [k for k, v in hardware.items() if v["required"]]
    if req_hw:
        warnings.append(
            f"Requires hardware features ({', '.join(sorted(req_hw))}); "
            "physical device or full emulator recommended."
        )
    if any(k in req_hw for k in ("camera", "bluetooth_ble", "nfc", "telephony")):
        recommended = "physical_device"
    elif is_32bit_only or gms_detected:
        recommended = "android_avd_with_play"
    else:
        recommended = "lightweight_sandbox"

    return {
        "apk_path": str(apk_path),
        "manifest_parsed": manifest_parsed,
        "abis": sorted_abis,
        "has_arm64": has_arm64,
        "has_x86_64": has_x86_64,
        "is_arm64_only": is_arm64_only,
        "is_32bit_only": is_32bit_only,
        "no_native_libs": len(sorted_abis) == 0,
        "has_split_hint": has_split_hint,
        "gms_dependencies": sorted(gms_detected),
        "hardware": hardware,
        "lightweight_sandbox_ready": recommended == "lightweight_sandbox",
        "recommended_runtime": recommended,
        "blockers": blockers,
        "warnings": warnings,
    }
