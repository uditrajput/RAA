"""Pure-Python Hermes Bytecode (.hbc) Binary Parser & Pseudo-JS Decompiler.

Inspired by hermes-dec / hbctool: parses HBC file headers, string tables,
overflow string tables, and Small/Large function headers natively in Python
without requiring external binaries or downloads.
"""

from __future__ import annotations

import struct
import zipfile
from pathlib import Path
from typing import Any

from raa.errors import InvalidArgumentsError, InvalidArtifactError
from raa.services.security.secret_scanner import scan_verified_secrets

# Official Hermes 8-byte magic: 0x1F1903C103BC1FC6 (LE: c6 1f bc 03 c1 03 19 1f)
HERMES_MAGIC_8 = b"\xc6\x1f\xbc\x03\xc1\x03\x19\x1f"
# Legacy/compact 4-byte magics seen in RAA / older RN builds
HERMES_MAGIC_4_VARIANTS = (b"\xc6\x1f\xbc\x03", b"\xc0\x03\x48\x1f")

_HBC_HEADER_SIZE = 128
_MAX_HBC_BYTES = 64 * 1024 * 1024

# Subset of common Hermes opcodes (opcode -> (mnemonic, arg_spec))
# arg_spec characters: 'r' = uint8 reg, 's' = uint16/uint8 string/id, 'u' = uint8, 'i' = int32
_SIMPLE_OPCODES: dict[int, tuple[str, str]] = {
    0x00: ("Unreachable", ""),
    0x01: ("NewObjectWithBuffer", "ruuu"),
    0x04: ("NewObject", "r"),
    0x05: ("NewArray", "ru"),
    0x0E: ("LoadConstUInt8", "ru"),
    0x0F: ("LoadConstInt", "ri"),
    0x11: ("LoadConstString", "rs"),
    0x13: ("LoadConstUndefined", "r"),
    0x14: ("LoadConstNull", "r"),
    0x15: ("LoadConstTrue", "r"),
    0x16: ("LoadConstFalse", "r"),
    0x20: ("GetByIdShort", "rru"),
    0x21: ("GetById", "rrs"),
    0x25: ("PutById", "rrs"),
    0x30: ("Call1", "rr"),
    0x31: ("Call2", "rrr"),
    0x32: ("Call3", "rrrr"),
    0x33: ("Call4", "rrrrr"),
    0x34: ("Call", "rru"),
    0x38: ("CallDirect", "ruu"),
    0x40: ("Ret", "r"),
    0x41: ("Catch", "r"),
    0x42: ("Throw", "r"),
    0x50: ("CreateEnvironment", "r"),
    0x51: ("GetEnvironment", "ru"),
    0x56: ("GetGlobalObject", "r"),
}


def _read_hbc_bytes(bundle_path: str | Path) -> bytes:
    p = Path(bundle_path)
    if not p.is_file():
        raise InvalidArgumentsError(f"Hermes bundle or APK not found: {p}")
    if zipfile.is_zipfile(p):
        with zipfile.ZipFile(p, "r") as zf:
            for name in zf.namelist():
                if name.endswith("index.android.bundle") or name.endswith(".hbc"):
                    info = zf.getinfo(name)
                    if info.file_size > _MAX_HBC_BYTES:
                        raise InvalidArtifactError("Hermes bundle exceeds 64 MiB safety limit.")
                    return zf.read(name)
        raise InvalidArtifactError(f"No Hermes bundle found inside archive: {p.name}")
    if p.stat().st_size > _MAX_HBC_BYTES:
        raise InvalidArtifactError("Hermes bundle exceeds 64 MiB safety limit.")
    return p.read_bytes()


def _parse_string_tables(
    data: bytes,
    *,
    table_offset: int,
    string_count: int,
    overflow_count: int,
    storage_offset: int,
    storage_size: int,
) -> list[str]:
    strings: list[str] = []
    overflow_table_offset = table_offset + string_count * 4
    max_strings = min(string_count, 50000)
    storage_end = min(len(data), storage_offset + storage_size)

    for idx in range(max_strings):
        entry_off = table_offset + idx * 4
        if entry_off + 4 > len(data):
            break
        raw_entry = struct.unpack_from("<I", data, entry_off)[0]
        is_utf16 = bool(raw_entry & 0x1)
        str_off = (raw_entry >> 1) & 0x7FFFFF
        str_len = (raw_entry >> 24) & 0xFF

        if str_len == 0xFF and overflow_count > 0:
            ov_off = overflow_table_offset + str_off * 8
            if ov_off + 8 <= len(data):
                str_off, str_len = struct.unpack_from("<II", data, ov_off)
            else:
                strings.append("")
                continue

        abs_start = storage_offset + str_off
        byte_len = str_len * (2 if is_utf16 else 1)
        abs_end = abs_start + byte_len
        if abs_start >= storage_end or abs_end > storage_end:
            strings.append("")
            continue
        chunk = data[abs_start:abs_end]
        encoding = "utf-16-le" if is_utf16 else "utf-8"
        strings.append(chunk.decode(encoding, errors="replace"))
    return strings


def _disassemble_bytecode(
    bytecode: bytes,
    strings: list[str],
    max_insns: int = 80,
) -> tuple[list[str], list[str]]:
    lines: list[str] = []
    refs: list[str] = []
    pos = 0
    while pos < len(bytecode) and len(lines) < max_insns:
        op = bytecode[pos]
        pos += 1
        spec = _SIMPLE_OPCODES.get(op)
        if spec is None:
            lines.append(f"  // op_0x{op:02x}")
            continue
        mnemonic, arg_spec = spec
        args: list[str] = []
        for kind in arg_spec:
            if kind in {"r", "u"}:
                if pos + 1 > len(bytecode):
                    break
                val = bytecode[pos]
                pos += 1
                args.append(f"r{val}" if kind == "r" else str(val))
            elif kind == "s":
                if pos + 2 <= len(bytecode):
                    sid = struct.unpack_from("<H", bytecode, pos)[0]
                    pos += 2
                elif pos + 1 <= len(bytecode):
                    sid = bytecode[pos]
                    pos += 1
                else:
                    break
                if 0 <= sid < len(strings):
                    sval = strings[sid]
                    refs.append(sval)
                    args.append(repr(sval[:60]))
                else:
                    args.append(f"str#{sid}")
            elif kind == "i":
                if pos + 4 > len(bytecode):
                    break
                ival = struct.unpack_from("<i", bytecode, pos)[0]
                pos += 4
                args.append(str(ival))
        lines.append(f"  {mnemonic}({', '.join(args)});")
    return lines, list(dict.fromkeys(refs))


def parse_and_decompile_hbc(
    *,
    bundle_bytes: bytes | None = None,
    bundle_path: str | Path | None = None,
    max_functions: int = 50,
    extract_secrets: bool = True,
) -> dict[str, Any]:
    """Parse Hermes .hbc binary headers, string tables, and functions into pseudo-JS."""
    if max_functions < 1 or max_functions > 500:
        raise InvalidArgumentsError("max_functions must be between 1 and 500.")

    if bundle_bytes is not None:
        data = bundle_bytes
    elif bundle_path is not None:
        data = _read_hbc_bytes(bundle_path)
    else:
        raise InvalidArgumentsError("Either bundle_bytes or bundle_path must be provided.")

    if len(data) < 32 or not (
        data.startswith(HERMES_MAGIC_8)
        or data.startswith(HERMES_MAGIC_4_VARIANTS[0])
        or data.startswith(HERMES_MAGIC_4_VARIANTS[1])
    ):
        raise InvalidArtifactError(
            "Input does not start with valid Hermes bytecode (.hbc) magic bytes."
        )

    # Parse standard 128-byte HBC header when full header is present
    if len(data) >= _HBC_HEADER_SIZE and data.startswith(HERMES_MAGIC_8):
        version = struct.unpack_from("<I", data, 8)[0]
        source_hash = data[12:32].hex()
        (
            file_length,
            global_code_index,
            function_count,
            string_kind_count,
            identifier_count,
            string_count,
            overflow_string_count,
            string_storage_size,
        ) = struct.unpack_from("<IIIIIIII", data, 32)
        cursor = _HBC_HEADER_SIZE
        # Skip stringKind entries (4 bytes each) and identifier hashes (4 bytes each)
        cursor += string_kind_count * 4
        cursor += identifier_count * 4
        func_header_offset = cursor
        func_header_size = 16
        string_table_offset = func_header_offset + function_count * func_header_size
        overflow_offset = string_table_offset + string_count * 4
        storage_offset = overflow_offset + overflow_string_count * 8
    else:
        # Compact/minimal HBC header fallback
        version = struct.unpack_from("<I", data, 4)[0]
        source_hash = ""
        file_length = len(data)
        global_code_index = 0
        function_count = struct.unpack_from("<I", data, 8)[0] if len(data) >= 16 else 0
        string_count = struct.unpack_from("<I", data, 12)[0] if len(data) >= 16 else 0
        overflow_string_count = 0
        string_storage_size = max(0, len(data) - 32)
        func_header_offset = 32
        func_header_size = 16
        string_table_offset = func_header_offset + function_count * func_header_size
        storage_offset = string_table_offset + string_count * 4

    strings = _parse_string_tables(
        data,
        table_offset=string_table_offset,
        string_count=string_count,
        overflow_count=overflow_string_count,
        storage_offset=storage_offset,
        storage_size=string_storage_size,
    )

    decompiled_functions: list[dict[str, Any]] = []
    pseudo_js_blocks: list[str] = []
    for fidx in range(min(function_count, max_functions)):
        foff = func_header_offset + fidx * func_header_size
        if foff + 16 > len(data):
            break
        bc_offset, param_count, byte_size, func_name_idx = struct.unpack_from("<IIII", data, foff)
        # In Hermes SmallFuncHeader, upper bits may pack flags; mask cleanly if out of bounds
        bc_offset_clean = bc_offset & 0x01FFFFFF
        byte_size_clean = byte_size & 0x0000FFFF
        name_idx_clean = func_name_idx & 0x0001FFFF
        fname = strings[name_idx_clean] if name_idx_clean < len(strings) else f"func_{fidx}"
        if not fname:
            fname = f"func_{fidx}"

        if 0 < bc_offset_clean < len(data) and byte_size_clean > 0:
            bc_slice = data[bc_offset_clean : min(len(data), bc_offset_clean + byte_size_clean)]
            body_lines, str_refs = _disassemble_bytecode(bc_slice, strings)
        else:
            body_lines, str_refs = ["  // empty or large-header function"], []

        block = (
            f"function {fname}(/* params={param_count & 0xFF} */) {{\n"
            + "\n".join(body_lines)
            + "\n}"
        )
        pseudo_js_blocks.append(block)
        decompiled_functions.append(
            {
                "index": fidx,
                "name": fname,
                "param_count": param_count & 0xFF,
                "bytecode_offset": bc_offset_clean,
                "bytecode_size": byte_size_clean,
                "string_references": str_refs[:25],
            }
        )

    secret_report: dict[str, Any] = {"finding_count": 0, "findings": []}
    if extract_secrets and strings:
        secret_report = scan_verified_secrets(content_strings=strings, max_findings=100)

    return {
        "format": "HBC",
        "bytecode_version": version,
        "source_hash_sha1": source_hash,
        "file_length": file_length,
        "actual_size_bytes": len(data),
        "global_code_index": global_code_index,
        "function_count": function_count,
        "string_count": string_count,
        "extracted_strings_count": len(strings),
        "sample_strings": [s for s in strings[:100] if s],
        "decompiled_function_count": len(decompiled_functions),
        "functions": decompiled_functions,
        "pseudo_js_preview": "\n\n".join(pseudo_js_blocks[:15]),
        "secrets": secret_report,
    }
