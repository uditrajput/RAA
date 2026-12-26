"""Pure-Python Verified Secret & High-Entropy Scanner.

Inspired by TruffleHog: combines provider-specific format/structural validators
with Shannon entropy scoring, bounded ZIP/APK reading, and automatic secret
redaction so raw credentials are never persisted in Evidence records.
"""

from __future__ import annotations

import base64
import hashlib
import json
import math
import re
import zipfile
from collections import Counter
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from raa.errors import InvalidArgumentsError

_MAX_ZIP_ENTRIES = 4000
_MAX_FILE_BYTES = 2 * 1024 * 1024
_MAX_TOTAL_BYTES = 48 * 1024 * 1024
_TEXT_EXTENSIONS = {
    ".xml",
    ".json",
    ".js",
    ".ts",
    ".txt",
    ".properties",
    ".smali",
    ".java",
    ".kt",
    ".yml",
    ".yaml",
    ".plist",
    ".env",
    ".conf",
    ".cfg",
    ".ini",
    ".dex",
    ".bundle",
    ".hbc",
}


def shannon_entropy(value: str) -> float:
    """Compute Shannon entropy in bits per character."""
    if not value:
        return 0.0
    counts = Counter(value)
    length = len(value)
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


def redact_secret(secret: str) -> str:
    """Mask a secret value while preserving short prefix/suffix context."""
    if len(secret) <= 8:
        return "*" * len(secret)
    return f"{secret[:4]}...{secret[-4:]}"


def _secret_fingerprint(secret: str) -> str:
    return hashlib.sha256(secret.encode("utf-8", errors="ignore")).hexdigest()[:16]


def _verify_jwt(token: str) -> tuple[bool, str]:
    parts = token.split(".")
    if len(parts) != 3:
        return False, "invalid_segment_count"
    try:

        def _b64_json(seg: str) -> Any:
            pad = "=" * (-len(seg) % 4)
            raw = base64.urlsafe_b64decode(seg + pad)
            return json.loads(raw.decode("utf-8"))

        header = _b64_json(parts[0])
        payload = _b64_json(parts[1])
        if (
            isinstance(header, dict)
            and isinstance(payload, dict)
            and ("alg" in header or "typ" in header)
        ):
            return True, f"jwt_alg={header.get('alg', 'unknown')}"
    except Exception:
        return False, "invalid_base64_json"
    return False, "missing_jwt_claims"


def _verify_aws_key(val: str) -> tuple[bool, str]:
    return (len(val) == 20 and val[:4] in {"AKIA", "ASIA", "AIDA", "AROA"}), "aws_prefix_length_20"


def _verify_gcp_key(val: str) -> tuple[bool, str]:
    return (len(val) == 39 and val.startswith("AIza")), "gcp_aiza_length_39"


def _verify_github_token(val: str) -> tuple[bool, str]:
    return (shannon_entropy(val) >= 3.2), "github_token_format_and_entropy"


def _verify_stripe_key(val: str) -> tuple[bool, str]:
    return ("_live_" in val and shannon_entropy(val) >= 3.0), (
        "stripe_live_key" if "_live_" in val else "stripe_test_key"
    )


def _verify_pem_key(val: str) -> tuple[bool, str]:
    return ("PRIVATE KEY" in val), "pem_private_key_header"


@dataclass(frozen=True, slots=True)
class SecretRule:
    rule_id: str
    provider: str
    severity: str
    pattern: re.Pattern[str]
    verifier: Callable[[str], tuple[bool, str]] | None = None
    min_entropy: float = 0.0


SECRET_RULES: tuple[SecretRule, ...] = (
    SecretRule(
        rule_id="AWS_ACCESS_KEY",
        provider="AWS",
        severity="CRITICAL",
        pattern=re.compile(r"\b(?:AKIA|ASIA|AIDA|AROA)[0-9A-Z]{16}\b"),
        verifier=_verify_aws_key,
    ),
    SecretRule(
        rule_id="GCP_API_KEY",
        provider="Google Cloud",
        severity="HIGH",
        pattern=re.compile(r"\bAIza[0-9A-Za-z\-_]{35}\b"),
        verifier=_verify_gcp_key,
    ),
    SecretRule(
        rule_id="GITHUB_TOKEN",
        provider="GitHub",
        severity="CRITICAL",
        pattern=re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9_]{36,}|github_pat_[A-Za-z0-9_]{22,})\b"),
        verifier=_verify_github_token,
    ),
    SecretRule(
        rule_id="STRIPE_KEY",
        provider="Stripe",
        severity="CRITICAL",
        pattern=re.compile(r"\b(?:sk|pk|rk)_(?:live|test)_[0-9a-zA-Z]{24,}\b"),
        verifier=_verify_stripe_key,
    ),
    SecretRule(
        rule_id="SLACK_TOKEN",
        provider="Slack",
        severity="HIGH",
        pattern=re.compile(r"\bxox[baprs]-[0-9A-Za-z\-]{10,48}\b"),
        min_entropy=3.0,
    ),
    SecretRule(
        rule_id="JWT_TOKEN",
        provider="JWT",
        severity="MEDIUM",
        pattern=re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b"),
        verifier=_verify_jwt,
    ),
    SecretRule(
        rule_id="PEM_PRIVATE_KEY",
        provider="PKCS/PEM",
        severity="CRITICAL",
        pattern=re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY-----"),
        verifier=_verify_pem_key,
    ),
    SecretRule(
        rule_id="FIREBASE_DB_URL",
        provider="Firebase",
        severity="MEDIUM",
        pattern=re.compile(r"https://[a-zA-Z0-9_-]{3,}\.firebaseio\.com"),
    ),
)

_GENERIC_ASSIGN_RE = re.compile(
    r"""(?i)(?:api[_-]?key|apikey|client[_-]?secret|secret[_-]?key|access[_-]?token|auth[_-]?token|private[_-]?key|password)\s*[:=]\s*["']([A-Za-z0-9_\-+/=.]{16,128})["']"""
)


def _scan_text_block(
    *,
    source_name: str,
    text: str,
    min_entropy: float,
    seen: set[tuple[str, str]],
    max_findings: int,
    findings: list[dict[str, Any]],
) -> None:
    for rule in SECRET_RULES:
        if len(findings) >= max_findings:
            return
        for match in rule.pattern.finditer(text):
            raw_val = match.group(0)
            entropy = round(shannon_entropy(raw_val), 3)
            if rule.min_entropy and entropy < rule.min_entropy:
                continue
            verified = True
            verification_note = "regex_match"
            if rule.verifier is not None:
                verified, verification_note = rule.verifier(raw_val)
            if not verified:
                continue
            fp = _secret_fingerprint(raw_val)
            if (rule.rule_id, fp) in seen:
                continue
            seen.add((rule.rule_id, fp))
            findings.append(
                {
                    "rule_id": rule.rule_id,
                    "provider": rule.provider,
                    "severity": rule.severity,
                    "verified_structure": True,
                    "verification_note": verification_note,
                    "entropy": entropy,
                    "masked_value": redact_secret(raw_val),
                    "sha256_prefix": fp,
                    "location": source_name,
                }
            )
            if len(findings) >= max_findings:
                return

    for match in _GENERIC_ASSIGN_RE.finditer(text):
        if len(findings) >= max_findings:
            return
        raw_val = match.group(1)
        entropy = round(shannon_entropy(raw_val), 3)
        if entropy < min_entropy:
            continue
        fp = _secret_fingerprint(raw_val)
        if ("GENERIC_HIGH_ENTROPY", fp) in seen:
            continue
        seen.add(("GENERIC_HIGH_ENTROPY", fp))
        findings.append(
            {
                "rule_id": "GENERIC_HIGH_ENTROPY_SECRET",
                "provider": "Generic",
                "severity": "HIGH" if entropy >= 4.2 else "MEDIUM",
                "verified_structure": False,
                "verification_note": "entropy_threshold_met",
                "entropy": entropy,
                "masked_value": redact_secret(raw_val),
                "sha256_prefix": fp,
                "location": source_name,
            }
        )


def scan_verified_secrets(
    *,
    apk_or_file_path: str | Path | None = None,
    content_strings: list[str] | None = None,
    min_entropy: float = 3.6,
    max_findings: int = 200,
) -> dict[str, Any]:
    """Scan APK/ZIP archives, files, or strings for verified & high-entropy secrets."""
    if min_entropy < 0.0 or min_entropy > 8.0:
        raise InvalidArgumentsError("min_entropy must be between 0.0 and 8.0.")
    if max_findings < 1 or max_findings > 1000:
        raise InvalidArgumentsError("max_findings must be between 1 and 1000.")

    findings: list[dict[str, Any]] = []
    seen: set[tuple[str, str]] = set()
    files_scanned = 0
    bytes_scanned = 0

    if content_strings:
        joined = "\n".join(content_strings)
        bytes_scanned += len(joined.encode("utf-8", errors="ignore"))
        _scan_text_block(
            source_name="inline_strings",
            text=joined,
            min_entropy=min_entropy,
            seen=seen,
            max_findings=max_findings,
            findings=findings,
        )

    if apk_or_file_path is not None:
        target = Path(apk_or_file_path)
        if not target.is_file():
            raise InvalidArgumentsError(f"Target file does not exist: {target}")
        if zipfile.is_zipfile(target):
            with zipfile.ZipFile(target, "r") as zf:
                for idx, info in enumerate(zf.infolist()):
                    if idx >= _MAX_ZIP_ENTRIES or len(findings) >= max_findings:
                        break
                    if info.is_dir() or info.file_size <= 0 or info.file_size > _MAX_FILE_BYTES:
                        continue
                    ext = Path(info.filename).suffix.lower()
                    if ext and ext not in _TEXT_EXTENSIONS:
                        continue
                    if bytes_scanned + info.file_size > _MAX_TOTAL_BYTES:
                        break
                    raw = zf.read(info.filename)
                    bytes_scanned += len(raw)
                    files_scanned += 1
                    _scan_text_block(
                        source_name=info.filename,
                        text=raw.decode("utf-8", errors="ignore"),
                        min_entropy=min_entropy,
                        seen=seen,
                        max_findings=max_findings,
                        findings=findings,
                    )
        else:
            raw = target.read_bytes()[:_MAX_FILE_BYTES]
            bytes_scanned += len(raw)
            files_scanned += 1
            _scan_text_block(
                source_name=target.name,
                text=raw.decode("utf-8", errors="ignore"),
                min_entropy=min_entropy,
                seen=seen,
                max_findings=max_findings,
                findings=findings,
            )

    return {
        "files_scanned": files_scanned,
        "bytes_scanned": bytes_scanned,
        "finding_count": len(findings),
        "verified_count": sum(1 for f in findings if f["verified_structure"]),
        "findings": findings,
    }
