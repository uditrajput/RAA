"""Native Pre-Submission Google Play & Apple App Store Compliance Auditor.

Replaces external app-store-compliance downloads with a pure-Python APK/IPA
manifest, Info.plist, permission, 16KB ELF alignment, and privacy audit.
"""

from __future__ import annotations

import plistlib
import struct
import xml.etree.ElementTree as ET
import zipfile
from pathlib import Path
from typing import Any

from raa.errors import InvalidArgumentsError, InvalidArtifactError

_RESTRICTED_PLAY_PERMISSIONS: dict[str, str] = {
    "android.permission.READ_SMS": "Requires Google Play SMS/Call Log declaration form.",
    "android.permission.RECEIVE_SMS": "Requires Google Play SMS/Call Log declaration form.",
    "android.permission.QUERY_ALL_PACKAGES": "Restricted broad package visibility; justify or use <queries>.",
    "android.permission.MANAGE_EXTERNAL_STORAGE": "Restricted All Files Access; requires Play policy approval.",
    "android.permission.REQUEST_INSTALL_PACKAGES": "Restricted app-install permission; blocked for most apps.",
}

_IOS_PRIVACY_KEYS: tuple[str, ...] = (
    "NSCameraUsageDescription",
    "NSLocationWhenInUseUsageDescription",
    "NSPhotoLibraryUsageDescription",
    "NSMicrophoneUsageDescription",
    "NSUserTrackingUsageDescription",
    "ITSAppUsesNonExemptEncryption",
)


def _check_elf_16kb_alignment(elf_bytes: bytes) -> bool:
    """Return True if ELF64 PT_LOAD segments are >= 16KB aligned (or non-ELF64)."""
    if len(elf_bytes) < 64 or elf_bytes[:4] != b"\x7fELF" or elf_bytes[4] != 2:
        return True
    e_phoff = struct.unpack_from("<Q", elf_bytes, 32)[0]
    e_phentsize, e_phnum = struct.unpack_from("<HH", elf_bytes, 54)
    for idx in range(min(e_phnum, 32)):
        off = e_phoff + idx * e_phentsize
        if off + 56 > len(elf_bytes):
            break
        p_type = struct.unpack_from("<I", elf_bytes, off)[0]
        p_align = struct.unpack_from("<Q", elf_bytes, off + 48)[0]
        if p_type == 1 and p_align < 16384:
            return False
    return True


def audit_store_compliance(
    *,
    artifact_path: str | Path | None = None,
    manifest_xml: str | None = None,
    info_plist_bytes: bytes | None = None,
    min_target_sdk: int = 34,
) -> dict[str, Any]:
    """Audit APK/IPA or manifest/Info.plist for Google Play & Apple App Store compliance."""
    if artifact_path is None and manifest_xml is None and info_plist_bytes is None:
        raise InvalidArgumentsError("Provide artifact_path, manifest_xml, or info_plist_bytes.")

    findings: list[dict[str, Any]] = []
    platform = "unknown"
    target_sdk: int | None = None
    unaligned_libs: list[str] = []

    if artifact_path is not None:
        p = Path(artifact_path)
        if not p.is_file():
            raise InvalidArgumentsError(f"Artifact not found: {p}")
        if not zipfile.is_zipfile(p):
            raise InvalidArtifactError(f"Not a valid APK/IPA ZIP archive: {p.name}")
        with zipfile.ZipFile(p, "r") as zf:
            names = zf.namelist()
            if "AndroidManifest.xml" in names:
                platform = "android"
                raw_manifest = zf.read("AndroidManifest.xml")
                if raw_manifest.lstrip().startswith(b"<"):
                    manifest_xml = raw_manifest.decode("utf-8", errors="ignore")
                for name in names:
                    if (
                        name.startswith("lib/arm64-v8a/")
                        and name.endswith(".so")
                        and zf.getinfo(name).file_size <= 32 * 1024 * 1024
                        and not _check_elf_16kb_alignment(zf.read(name)[:4096])
                    ):
                        unaligned_libs.append(name)
            for name in names:
                if name.endswith(".app/Info.plist") or name == "Info.plist":
                    platform = "ios"
                    info_plist_bytes = zf.read(name)
                    break

    if manifest_xml:
        platform = "android"
        if "<!DOCTYPE" in manifest_xml or "<!ENTITY" in manifest_xml:
            raise InvalidArtifactError("XML DOCTYPE/ENTITY declarations are not permitted.")
        try:
            root = ET.fromstring(manifest_xml)  # noqa: S314
        except ET.ParseError as exc:
            raise InvalidArtifactError(f"Malformed XML AndroidManifest: {exc}") from exc

        ns_android = "{http://schemas.android.com/apk/res/android}"
        uses_sdk = root.find("uses-sdk")
        if uses_sdk is not None:
            raw_t = uses_sdk.attrib.get(f"{ns_android}targetSdkVersion")
            if raw_t and raw_t.isdigit():
                target_sdk = int(raw_t)
                if target_sdk < min_target_sdk:
                    findings.append(
                        {
                            "store": "Google Play",
                            "rule_id": "PLAY_TARGET_SDK_TOO_LOW",
                            "severity": "HIGH",
                            "summary": f"targetSdkVersion={target_sdk} is below Play requirement ({min_target_sdk}).",
                        }
                    )

        app_el = root.find("application")
        if app_el is not None:
            if app_el.attrib.get(f"{ns_android}debuggable") == "true":
                findings.append(
                    {
                        "store": "Google Play",
                        "rule_id": "PLAY_DEBUGGABLE_ENABLED",
                        "severity": "CRITICAL",
                        "summary": "android:debuggable='true' is rejected on Google Play release builds.",
                    }
                )
            if app_el.attrib.get(f"{ns_android}usesCleartextTraffic") == "true":
                findings.append(
                    {
                        "store": "Google Play",
                        "rule_id": "PLAY_CLEARTEXT_TRAFFIC",
                        "severity": "MEDIUM",
                        "summary": "android:usesCleartextTraffic='true' weakens transport security.",
                    }
                )

        for perm_el in root.findall("uses-permission"):
            pname = perm_el.attrib.get(f"{ns_android}name", "")
            if pname in _RESTRICTED_PLAY_PERMISSIONS:
                findings.append(
                    {
                        "store": "Google Play",
                        "rule_id": "PLAY_RESTRICTED_PERMISSION",
                        "severity": "HIGH",
                        "summary": f"{pname}: {_RESTRICTED_PLAY_PERMISSIONS[pname]}",
                    }
                )

    if unaligned_libs:
        findings.append(
            {
                "store": "Google Play",
                "rule_id": "PLAY_16KB_ELF_ALIGNMENT",
                "severity": "HIGH",
                "summary": f"arm64-v8a libraries not 16KB page aligned: {', '.join(unaligned_libs[:10])}",
            }
        )

    if info_plist_bytes:
        platform = "ios"
        try:
            plist_data = plistlib.loads(info_plist_bytes)
        except Exception as exc:
            raise InvalidArtifactError(f"Malformed Info.plist: {exc}") from exc
        if isinstance(plist_data, dict):
            missing_keys = [k for k in _IOS_PRIVACY_KEYS if k not in plist_data]
            if "ITSAppUsesNonExemptEncryption" in missing_keys:
                findings.append(
                    {
                        "store": "Apple App Store",
                        "rule_id": "APPSTORE_EXPORT_COMPLIANCE_KEY",
                        "severity": "MEDIUM",
                        "summary": "ITSAppUsesNonExemptEncryption missing in Info.plist (triggers manual App Store Connect prompt).",
                    }
                )
            privacy_missing = [k for k in missing_keys if k != "ITSAppUsesNonExemptEncryption"]
            if len(privacy_missing) == len(_IOS_PRIVACY_KEYS) - 1:
                findings.append(
                    {
                        "store": "Apple App Store",
                        "rule_id": "APPSTORE_MISSING_PRIVACY_DESCRIPTIONS",
                        "severity": "MEDIUM",
                        "summary": "No NS*UsageDescription privacy purpose strings found in Info.plist.",
                    }
                )

    return {
        "platform": platform,
        "target_sdk": target_sdk,
        "compliant": not any(f["severity"] in {"CRITICAL", "HIGH"} for f in findings),
        "finding_count": len(findings),
        "findings": findings,
    }
