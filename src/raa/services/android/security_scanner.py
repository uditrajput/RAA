"""Static MASVS/MASTG security checks scanner for Android applications.

Supports BOTH compiled binary AXML ``AndroidManifest.xml`` (via RAA's native
``parse_manifest`` decoder) and plain-text XML manifests, AND matches Dalvik
bytecode descriptors/strings in compiled ``classes*.dex`` files as well as
Java-source syntax snippets. Also surfaces custom paywall / SaaS backend URLs.
"""

from __future__ import annotations

import contextlib
import re
import uuid
import zipfile
from pathlib import Path

from raa.domain.security import MasvsCategory, SecurityFinding
from raa.services.android.manifest import parse_manifest

# Manifest plain-text fallback regexes (for synthetic test XML only)
_CLEARTEXT_TRAFFIC_RE = re.compile(r'android:usesCleartextTraffic\s*=\s*["\']true["\']')
_DEBUGGABLE_RE = re.compile(r'android:debuggable\s*=\s*["\']true["\']')
_ALLOW_BACKUP_RE = re.compile(r'android:allowBackup\s*=\s*["\']true["\']')
_EXPORTED_COMPONENT_RE = re.compile(
    r'<(?:activity|service|receiver|provider)[^>]+android:exported\s*=\s*["\']true["\'][^>]*>',
    re.IGNORECASE,
)

# Bytecode / source checks (Dalvik descriptors & runtime string literals + Java source forms)
_ECB_MODE_RE = re.compile(
    r'Cipher\.getInstance\(\s*"(?:AES|DES|DESede)/ECB/|\b(?:AES|DES|DESede)/ECB/(?:PKCS5Padding|PKCS7Padding|NoPadding)',
    re.IGNORECASE,
)
_WEAK_HASH_SOURCE_RE = re.compile(
    r'MessageDigest\.getInstance\(\s*"(?:MD5|SHA-1|MD4)"\s*\)', re.IGNORECASE
)
_TRUST_ALL_SOURCE_RE = re.compile(r"checkServerTrusted\s*\([^)]*\)\s*\{\s*\}", re.DOTALL)
_DEX_CLASS_LOADER_RE = re.compile(
    r"new\s+DexClassLoader\s*\(|Ldalvik/system/(?:DexClassLoader|InMemoryDexClassLoader);",
    re.IGNORECASE,
)
_CUSTOM_BACKEND_URL_RE = re.compile(
    r"https://[a-z0-9-]{3,63}\.(?:supabase\.co|firebaseio\.com|lemonsqueezy\.com|paddle\.com|stripe\.com)(?:/[A-Za-z0-9._~:/?#\[\]@!$&'()*+,;=-]*)?",
    re.IGNORECASE,
)


def _add_finding(
    findings: list[SecurityFinding],
    *,
    artifact_id: str,
    rule_id: str,
    title: str,
    severity: str,
    masvs_id: str,
    cwe_id: str,
    description: str,
    rationale: str,
    remediation: str,
    location: str,
) -> None:
    findings.append(
        SecurityFinding(
            finding_id=f"sec_{uuid.uuid4().hex[:10]}",
            artifact_id=artifact_id,
            rule_id=rule_id,
            title=title,
            severity=severity,
            masvs_id=masvs_id,
            cwe_id=cwe_id,
            description=description,
            rationale=rationale,
            remediation=remediation,
            location=location,
        )
    )


def scan_static_security(apk_path: Path, artifact_id: str) -> list[SecurityFinding]:
    """Run static security rules against binary/text APK manifest and DEX bytecode."""
    findings: list[SecurityFinding] = []
    if not apk_path.is_file():
        return findings

    manifest_raw = b""
    dex_entries: list[tuple[str, str]] = []

    with zipfile.ZipFile(apk_path, "r") as zf:
        for name in zf.namelist():
            if name == "AndroidManifest.xml":
                manifest_raw = zf.read(name)
            elif name.endswith(".dex"):
                dex_entries.append((name, zf.read(name).decode("latin1", errors="replace")))

    # 1. Manifest checks: decode binary AXML first; fall back to plain-XML regex if text
    parsed_manifest = None
    if manifest_raw and not manifest_raw.lstrip().startswith(b"<"):
        with contextlib.suppress(Exception):
            parsed_manifest = parse_manifest(manifest_raw)

    if parsed_manifest is not None:
        app = parsed_manifest.application
        if app.debuggable:
            _add_finding(
                findings,
                artifact_id=artifact_id,
                rule_id="RULE-PLATFORM-DEBUGGABLE",
                title="Application is Marked as Debuggable",
                severity="high",
                masvs_id=MasvsCategory.PLATFORM.value,
                cwe_id="CWE-215",
                description="android:debuggable is true in binary AndroidManifest.xml.",
                rationale=(
                    "Debuggable apps allow arbitrary code execution, memory inspection, "
                    "and runtime manipulation via JDWP."
                ),
                remediation="Set android:debuggable='false' in release builds.",
                location="AndroidManifest.xml",
            )
        if app.allow_backup:
            _add_finding(
                findings,
                artifact_id=artifact_id,
                rule_id="RULE-STORAGE-BACKUP",
                title="Application Data Backup Enabled",
                severity="medium",
                masvs_id=MasvsCategory.STORAGE.value,
                cwe_id="CWE-312",
                description="android:allowBackup is true in binary AndroidManifest.xml.",
                rationale="Backup permits extracting sensitive app data via adb backup.",
                remediation="Set android:allowBackup='false' unless custom backup rules apply.",
                location="AndroidManifest.xml",
            )
        if app.uses_cleartext_traffic:
            _add_finding(
                findings,
                artifact_id=artifact_id,
                rule_id="RULE-NETWORK-CLEARTEXT",
                title="Cleartext HTTP Traffic Permitted",
                severity="high",
                masvs_id=MasvsCategory.NETWORK.value,
                cwe_id="CWE-319",
                description="android:usesCleartextTraffic is true in binary AndroidManifest.xml.",
                rationale="Unencrypted HTTP traffic enables eavesdropping and MitM attacks.",
                remediation="Enforce HTTPS via Network Security Configuration.",
                location="AndroidManifest.xml",
            )
        exported_unprotected = [
            comp for comp in parsed_manifest.components if comp.exported and not comp.permission
        ]
        if exported_unprotected:
            names = ", ".join(c.name for c in exported_unprotected[:5])
            _add_finding(
                findings,
                artifact_id=artifact_id,
                rule_id="RULE-PLATFORM-EXPORTED",
                title=f"Exported Components Without Permission Gate ({len(exported_unprotected)})",
                severity="medium",
                masvs_id=MasvsCategory.PLATFORM.value,
                cwe_id="CWE-276",
                description=f"Unprotected exported component(s): {names}",
                rationale="Unprotected exported components can be invoked by other apps.",
                remediation="Set android:exported='false' or enforce a signature permission.",
                location="AndroidManifest.xml",
            )
    elif manifest_raw:
        manifest_xml = manifest_raw.decode("latin1", errors="replace")
        if _DEBUGGABLE_RE.search(manifest_xml):
            _add_finding(
                findings,
                artifact_id=artifact_id,
                rule_id="RULE-PLATFORM-DEBUGGABLE",
                title="Application is Marked as Debuggable",
                severity="high",
                masvs_id=MasvsCategory.PLATFORM.value,
                cwe_id="CWE-215",
                description="The android:debuggable attribute is set to true in AndroidManifest.xml.",
                rationale=(
                    "Debuggable applications allow arbitrary code execution, memory inspection, "
                    "and runtime manipulation via JDWP."
                ),
                remediation="Set android:debuggable='false' in release application variants.",
                location="AndroidManifest.xml",
            )
        if _ALLOW_BACKUP_RE.search(manifest_xml):
            _add_finding(
                findings,
                artifact_id=artifact_id,
                rule_id="RULE-STORAGE-BACKUP",
                title="Application Data Backup Enabled",
                severity="medium",
                masvs_id=MasvsCategory.STORAGE.value,
                cwe_id="CWE-312",
                description="The android:allowBackup attribute is set to true in AndroidManifest.xml.",
                rationale="Enabling application backup permits extracting sensitive app data via adb backup.",
                remediation="Explicitly set android:allowBackup='false' unless custom rules apply.",
                location="AndroidManifest.xml",
            )
        if _CLEARTEXT_TRAFFIC_RE.search(manifest_xml):
            _add_finding(
                findings,
                artifact_id=artifact_id,
                rule_id="RULE-NETWORK-CLEARTEXT",
                title="Cleartext HTTP Traffic Permitted",
                severity="high",
                masvs_id=MasvsCategory.NETWORK.value,
                cwe_id="CWE-319",
                description="The android:usesCleartextTraffic attribute is set to true.",
                rationale="Allowing unencrypted HTTP enables eavesdropping and MitM attacks.",
                remediation="Enforce HTTPS via Network Security Configuration.",
                location="AndroidManifest.xml",
            )
        for exp_match in _EXPORTED_COMPONENT_RE.finditer(manifest_xml):
            tag = exp_match.group(0)
            if 'android:permission="' not in tag:
                _add_finding(
                    findings,
                    artifact_id=artifact_id,
                    rule_id="RULE-PLATFORM-EXPORTED",
                    title="Exported Component Without Permission Gate",
                    severity="medium",
                    masvs_id=MasvsCategory.PLATFORM.value,
                    cwe_id="CWE-276",
                    description=f"Exported component declared without permission guard: {tag[:80]}...",
                    rationale="Unprotected exported components can be triggered by malicious apps.",
                    remediation="Set android:exported='false' or restrict with a signature permission.",
                    location="AndroidManifest.xml",
                )
                break

    # 2. Bytecode / DEX checks (Dalvik descriptors + source patterns)
    seen_saas_urls: set[str] = set()
    for loc, d_text in dex_entries:
        if _ECB_MODE_RE.search(d_text):
            _add_finding(
                findings,
                artifact_id=artifact_id,
                rule_id="RULE-CRYPTO-ECB",
                title="Insecure Cipher Mode (ECB) Detected",
                severity="high",
                masvs_id=MasvsCategory.CRYPTO.value,
                cwe_id="CWE-327",
                description="Electronic Codebook (ECB) cipher mode observed in bytecode.",
                rationale="ECB mode leaks plaintext block structure.",
                remediation="Use AES-GCM with unique initialization vectors.",
                location=loc,
            )

        weak_hash_hit = bool(_WEAK_HASH_SOURCE_RE.search(d_text)) or (
            "Ljava/security/MessageDigest;" in d_text and ("MD5" in d_text or "SHA-1" in d_text)
        )
        if weak_hash_hit:
            _add_finding(
                findings,
                artifact_id=artifact_id,
                rule_id="RULE-CRYPTO-WEAK-HASH",
                title="Broken Cryptographic Hash Algorithm in Use",
                severity="medium",
                masvs_id=MasvsCategory.CRYPTO.value,
                cwe_id="CWE-328",
                description="References to MD5 or SHA-1 MessageDigest usage found.",
                rationale="MD5 and SHA-1 are vulnerable to collision attacks.",
                remediation="Migrate to SHA-256 or SHA-512.",
                location=loc,
            )

        if _TRUST_ALL_SOURCE_RE.search(d_text) or (
            "Ljavax/net/ssl/X509TrustManager;" in d_text and "checkServerTrusted" in d_text
        ):
            _add_finding(
                findings,
                artifact_id=artifact_id,
                rule_id="RULE-NETWORK-TRUST-ALL",
                title="Custom TrustManager / Certificate Validation Hook",
                severity="high" if not _TRUST_ALL_SOURCE_RE.search(d_text) else "critical",
                masvs_id=MasvsCategory.NETWORK.value,
                cwe_id="CWE-295",
                description="Custom X509TrustManager checkServerTrusted logic identified in bytecode.",
                rationale="Improper TLS validation allows MitM traffic interception.",
                remediation="Verify standard Android CA trust chains or pin leaf/SPKI hashes.",
                location=loc,
            )

        if _DEX_CLASS_LOADER_RE.search(d_text):
            _add_finding(
                findings,
                artifact_id=artifact_id,
                rule_id="RULE-CODE-DCL",
                title="Dynamic Code Loading (DexClassLoader)",
                severity="medium",
                masvs_id=MasvsCategory.CODE.value,
                cwe_id="CWE-94",
                description="DexClassLoader or InMemoryDexClassLoader reference observed in bytecode.",
                rationale="Dynamic code loading from writable storage risks code injection.",
                remediation="Verify cryptographic signatures before loading dynamic DEX code.",
                location=loc,
            )

        for match in _CUSTOM_BACKEND_URL_RE.finditer(d_text):
            url = match.group(0)[:160]
            if url not in seen_saas_urls and len(seen_saas_urls) < 10:
                seen_saas_urls.add(url)
                _add_finding(
                    findings,
                    artifact_id=artifact_id,
                    rule_id="RULE-API-SAAS-ENDPOINT",
                    title="Embedded SaaS / Billing Backend URL",
                    severity="info",
                    masvs_id=MasvsCategory.NETWORK.value,
                    cwe_id="CWE-200",
                    description=f"Embedded backend/payment service URL discovered: {url}",
                    rationale="Verify row-level security, auth enforcement, and client-side key scope.",
                    remediation="Enforce server-side authorization and never embed privileged service keys.",
                    location=loc,
                )

    return findings
