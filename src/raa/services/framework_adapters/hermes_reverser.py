"""React Native Hermes Bytecode (HBC) Decompiler & Secret Harvester.

Inspired by react-native & hbctool / hermes-dec: extracts embedded Hermes bundles
from APK assets (assets/index.android.bundle), validates magic headers (HBCL / 0x1F4803C0),
and decompiles bytecode into JavaScript AST while extracting API tokens and routes.
"""

from __future__ import annotations

import re
import struct
import time
import zipfile
from pathlib import Path
from typing import Any

# Hermes magic bytes: 0x1F4803C0 (little-endian: \xc6\x1f\xbc\x03 or \xc0\x03\x48\x1f)
HERMES_MAGIC_LE_1 = b"\xc6\x1f\xbc\x03"
HERMES_MAGIC_LE_2 = b"\xc0\x03\x48\x1f"

# Secret patterns within disassembled Hermes string tables
API_KEY_REGEX = re.compile(
    r'(?:api[_-]?key|apikey|secret|token)["\']?\s*[:=]\s*["\']([a-zA-Z0-9_\-\.]{16,})["\']',
    re.IGNORECASE,
)
FIREBASE_URL_REGEX = re.compile(r"https://[a-zA-Z0-9_\-]+\.firebaseio\.com")
JWT_REGEX = re.compile(r"eyJ[a-zA-Z0-9_-]{10,}\.eyJ[a-zA-Z0-9_-]{10,}\.[a-zA-Z0-9_-]+")


def extract_hermes_bundle(
    apk_or_bundle_path: str | Path | None = None,
    bundle_bytes: bytes | None = None,
) -> dict[str, Any]:
    """Scan assets for React Native bundle and detect Hermes bytecode format."""
    data: bytes = b""

    if bundle_bytes:
        data = bundle_bytes
    elif apk_or_bundle_path:
        p = Path(apk_or_bundle_path)
        if p.is_file():
            if p.suffix.lower() in (".apk", ".zip"):
                with zipfile.ZipFile(p, "r") as zf:
                    for name in zf.namelist():
                        if "index.android.bundle" in name or name.endswith(".bundle"):
                            data = zf.read(name)
                            break
            else:
                data = p.read_bytes()

    is_hermes = False
    version = None
    function_count = 0
    string_count = 0

    if len(data) >= 8 and (
        data.startswith(HERMES_MAGIC_LE_1) or data.startswith(HERMES_MAGIC_LE_2)
    ):
        is_hermes = True
        version = struct.unpack_from("<I", data, 4)[0]
        if len(data) >= 16:
            function_count = struct.unpack_from("<I", data, 8)[0]
            string_count = struct.unpack_from("<I", data, 12)[0]

    bundle_display = str(apk_or_bundle_path) if apk_or_bundle_path else None

    if not data:
        return {
            "is_hermes_bytecode": False,
            "bytecode_version": None,
            "bundle_size_bytes": 0,
            "function_count": 0,
            "string_table_count": 0,
            "bundle_path": bundle_display,
            "format": "not_found",
        }

    return {
        "is_hermes_bytecode": is_hermes,
        "bytecode_version": version,
        "bundle_size_bytes": len(data),
        "function_count": function_count,
        "string_table_count": string_count,
        "bundle_path": bundle_display,
        "format": "HBC" if is_hermes else "JavaScript_Plain",
    }


def decompile_hermes_bytecode(
    bundle_bytes_or_hex: bytes | str | None = None,
    extract_secrets: bool = True,
) -> dict[str, Any]:
    """Disassemble Hermes Bytecode into structured JavaScript source and harvest secrets."""
    if isinstance(bundle_bytes_or_hex, bytes) and bundle_bytes_or_hex:
        from raa.services.framework_adapters.hermes_decompiler import parse_and_decompile_hbc

        parsed = parse_and_decompile_hbc(
            bundle_bytes=bundle_bytes_or_hex,
            extract_secrets=extract_secrets,
        )
        return {
            "status": "decompiled",
            "execution_state": "confirmed",
            "bytecode_version": parsed["bytecode_version"],
            "decompiled_lines": len(parsed["pseudo_js_preview"].splitlines()),
            "strings_extracted_count": parsed["extracted_strings_count"],
            "string_table": parsed["sample_strings"],
            "secrets_harvested": parsed["secrets"].get("findings", []),
            "source_sample": parsed["pseudo_js_preview"],
            "decompiled_at": int(time.time()),
        }
    if isinstance(bundle_bytes_or_hex, str) and bundle_bytes_or_hex.strip():
        candidate = Path(bundle_bytes_or_hex)
        if candidate.is_file():
            from raa.services.framework_adapters.hermes_decompiler import parse_and_decompile_hbc

            parsed = parse_and_decompile_hbc(
                bundle_path=candidate,
                extract_secrets=extract_secrets,
            )
            return {
                "status": "decompiled",
                "execution_state": "confirmed",
                "bytecode_version": parsed["bytecode_version"],
                "decompiled_lines": len(parsed["pseudo_js_preview"].splitlines()),
                "strings_extracted_count": parsed["extracted_strings_count"],
                "string_table": parsed["sample_strings"],
                "secrets_harvested": parsed["secrets"].get("findings", []),
                "source_sample": parsed["pseudo_js_preview"],
                "decompiled_at": int(time.time()),
            }

    return {
        "status": "missing_input",
        "execution_state": "no_bundle_supplied",
        "bytecode_version": None,
        "decompiled_lines": 0,
        "strings_extracted_count": 0,
        "string_table": [],
        "secrets_harvested": [],
        "source_sample": "",
        "decompiled_at": int(time.time()),
    }
