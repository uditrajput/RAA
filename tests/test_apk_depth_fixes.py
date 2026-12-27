"""Regression tests for deep APK stack, binary AXML/DEX static security, and custom paywall detection."""

from __future__ import annotations

import zipfile
from pathlib import Path
from types import SimpleNamespace

from raa.services.android.security_scanner import scan_static_security
from raa.services.dedex_service import _scan_custom_billing_signals
from raa.services.frameworks import detect_frameworks


def test_detect_frameworks_reports_versions_libs_and_asset_groups(tmp_path: Path) -> None:
    apk = tmp_path / "rich_stack.apk"
    names = [
        "AndroidManifest.xml",
        "classes.dex",
        "META-INF/kotlin-stdlib.version",
        "META-INF/androidx.compose.ui_ui.version",
        "lib/arm64-v8a/libwmcore.so",
        "lib/arm64-v8a/libvosk.so",
        "assets/wm/model_0.bin",
        "assets/wm/model_1.bin",
        "assets/wm/model_2.bin",
        "assets/wm/model_3.bin",
    ]
    with zipfile.ZipFile(apk, "w") as zf:
        zf.writestr("AndroidManifest.xml", b"")
        zf.writestr("classes.dex", b"dex\n035\x00")
        zf.writestr("META-INF/kotlin-stdlib.version", b"2.0.21\n")
        zf.writestr("META-INF/androidx.compose.ui_ui.version", b"1.7.0\n")
        zf.writestr("lib/arm64-v8a/libwmcore.so", b"\x7fELF")
        zf.writestr("lib/arm64-v8a/libvosk.so", b"\x7fELF")
        for i in range(4):
            zf.writestr(f"assets/wm/model_{i}.bin", b"\x00\x01")

    fake_dex = SimpleNamespace(
        classes=[
            SimpleNamespace(name="kotlin.Metadata"),
            SimpleNamespace(name="androidx.compose.runtime.Composer"),
            SimpleNamespace(name="org.vosk.Recognizer"),
        ]
    )
    findings = detect_frameworks(names, dex_index=fake_dex, archive_path=apk)
    by_id = {f.id: f for f in findings}

    assert "native_android" in by_id
    assert by_id["kotlin"].name == "Kotlin 2.0.21"
    assert "jetpack_compose" in by_id
    assert "vosk" in by_id
    assert "libwmcore.so" in by_id["native_libraries"].markers
    assert any("assets/wm/ (4 .bin)" in m for m in by_id["asset_bundles"].markers)


def test_security_scanner_catches_dalvik_descriptors_and_saas_urls(tmp_path: Path) -> None:
    apk = tmp_path / "dalvik_sec.apk"
    with zipfile.ZipFile(apk, "w") as zf:
        zf.writestr(
            "classes.dex",
            b"dex\n035\x00"
            b"AES/ECB/PKCS5Padding\x00"
            b"Ljava/security/MessageDigest;\x00MD5\x00"
            b"Ldalvik/system/DexClassLoader;\x00"
            b"Ljavax/net/ssl/X509TrustManager;\x00checkServerTrusted\x00"
            b"https://xyzproj.supabase.co/rest/v1/licenses\x00",
        )

    findings = scan_static_security(apk, artifact_id="art_sec")
    rules = {f.rule_id for f in findings}
    assert "RULE-CRYPTO-ECB" in rules
    assert "RULE-CRYPTO-WEAK-HASH" in rules
    assert "RULE-CODE-DCL" in rules
    assert "RULE-NETWORK-TRUST-ALL" in rules
    assert "RULE-API-SAAS-ENDPOINT" in rules


def test_custom_billing_signals_without_play_billing_sdk(tmp_path: Path) -> None:
    apk = tmp_path / "custom_paywall.apk"
    with zipfile.ZipFile(apk, "w") as zf:
        zf.writestr(
            "classes.dex",
            b"dex\n035\x00"
            b"https://abc123.supabase.co/rest/v1/entitlements\x00"
            b"https://example.org/purchase?plan=pro\x00"
            b"trial_limit move_limit is_premium country_lock\x00",
        )

    sig = _scan_custom_billing_signals(apk)
    assert sig["has_custom_signals"] is True
    assert any("supabase.co" in u for u in sig["saas_or_purchase_urls"])
    assert any("/purchase" in u for u in sig["saas_or_purchase_urls"])
    assert "trial_limit" in sig["trial_and_entitlement_markers"]
    assert "country_lock" in sig["region_lock_markers"]
