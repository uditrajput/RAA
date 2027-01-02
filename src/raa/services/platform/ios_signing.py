"""Pure-Python Apple IPA provisioning profile & entitlements security inspector.

Parses ``Payload/*.app/embedded.mobileprovision`` (CMS-wrapped XML plist) with
stdlib ``zipfile`` + ``plistlib`` — zero Xcode, macOS, or external downloads.
"""

from __future__ import annotations

import plistlib
import zipfile
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from raa.errors import InvalidArgumentsError


def _extract_plist_bytes(cms_bytes: bytes) -> bytes:
    start = cms_bytes.find(b"<?xml")
    end = cms_bytes.rfind(b"</plist>")
    if start == -1 or end == -1 or end < start:
        raise InvalidArgumentsError(
            "embedded.mobileprovision does not contain an XML plist payload."
        )
    return cms_bytes[start : end + len(b"</plist>")]


def inspect_ipa_signing(ipa_path: Path) -> dict[str, Any]:
    """Extract provisioning profile metadata, entitlements, and security flags from an IPA."""
    if not ipa_path.is_file():
        raise InvalidArgumentsError(f"IPA file not found: {ipa_path}")

    profile_member: str | None = None
    info_member: str | None = None
    profile_bytes: bytes | None = None
    info_plist: dict[str, Any] = {}

    with zipfile.ZipFile(ipa_path, "r") as zf:
        for name in zf.namelist():
            norm = name.replace("\\", "/")
            if norm.startswith("Payload/") and norm.endswith(".app/embedded.mobileprovision"):
                profile_member = norm
                profile_bytes = zf.read(name)
            elif norm.startswith("Payload/") and norm.endswith(".app/Info.plist"):
                parts = norm.split("/")
                if len(parts) == 3:
                    info_member = norm
                    try:
                        parsed_info = plistlib.loads(zf.read(name))
                        if isinstance(parsed_info, dict):
                            info_plist = parsed_info
                    except Exception:
                        info_plist = {}

    bundle_id = str(info_plist.get("CFBundleIdentifier") or "")
    bundle_version = str(info_plist.get("CFBundleShortVersionString") or "")

    if profile_bytes is None:
        return {
            "ipa_path": str(ipa_path),
            "bundle_id": bundle_id,
            "bundle_version": bundle_version,
            "info_plist_member": info_member,
            "has_provisioning_profile": False,
            "entitlements": {},
            "risk_flags": [
                {
                    "id": "no_provisioning_profile",
                    "severity": "info",
                    "detail": "No embedded.mobileprovision found (typical for App Store encrypted/unsigned IPAs).",
                }
            ],
        }

    plist_raw = _extract_plist_bytes(profile_bytes)
    profile = plistlib.loads(plist_raw)
    if not isinstance(profile, dict):
        raise InvalidArgumentsError("Parsed provisioning profile is not a plist dictionary.")

    entitlements: dict[str, Any] = (
        profile.get("Entitlements", {}) if isinstance(profile.get("Entitlements"), dict) else {}
    )
    exp_dt = profile.get("ExpirationDate")
    expired = False
    exp_iso: str | None = None
    if isinstance(exp_dt, datetime):
        exp_utc = exp_dt if exp_dt.tzinfo else exp_dt.replace(tzinfo=UTC)
        exp_iso = exp_utc.isoformat()
        expired = exp_utc <= datetime.now(UTC)

    provisioned_devices = profile.get("ProvisionedDevices")
    dev_count = len(provisioned_devices) if isinstance(provisioned_devices, list) else 0
    provisions_all = bool(profile.get("ProvisionsAllDevices", False))
    app_id = str(entitlements.get("application-identifier") or "")
    get_task_allow = bool(entitlements.get("get-task-allow", False))

    risk_flags: list[dict[str, str]] = []
    if get_task_allow:
        risk_flags.append(
            {
                "id": "get_task_allow_enabled",
                "severity": "high",
                "detail": "get-task-allow=true permits debugger/LLDB attachment and runtime inspection.",
            }
        )
    if expired:
        risk_flags.append(
            {
                "id": "profile_expired",
                "severity": "medium",
                "detail": f"Provisioning profile expired on {exp_iso}.",
            }
        )
    if app_id.endswith(".*"):
        risk_flags.append(
            {
                "id": "wildcard_app_id",
                "severity": "low",
                "detail": f"Wildcard application-identifier detected: {app_id}.",
            }
        )
    if provisions_all:
        risk_flags.append(
            {
                "id": "enterprise_distribution",
                "severity": "info",
                "detail": "Profile has ProvisionsAllDevices=true (in-house enterprise distribution).",
            }
        )

    team_ids = profile.get("TeamIdentifier")
    team_id = str(team_ids[0]) if isinstance(team_ids, list) and team_ids else ""

    return {
        "ipa_path": str(ipa_path),
        "bundle_id": bundle_id,
        "bundle_version": bundle_version,
        "info_plist_member": info_member,
        "profile_member": profile_member,
        "has_provisioning_profile": True,
        "profile_name": str(profile.get("Name") or ""),
        "profile_uuid": str(profile.get("UUID") or ""),
        "team_name": str(profile.get("TeamName") or ""),
        "team_id": team_id,
        "application_identifier": app_id,
        "expiration_date": exp_iso,
        "expired": expired,
        "provisioned_device_count": dev_count,
        "provisions_all_devices": provisions_all,
        "get_task_allow": get_task_allow,
        "aps_environment": str(entitlements.get("aps-environment") or ""),
        "keychain_access_groups": list(entitlements.get("keychain-access-groups") or []),
        "application_groups": list(entitlements.get("com.apple.security.application-groups") or []),
        "associated_domains": list(
            entitlements.get("com.apple.developer.associated-domains") or []
        ),
        "entitlements": {str(k): str(v) for k, v in entitlements.items()},
        "risk_flags": risk_flags,
    }
