"""Pure-Python read-only firmware container parsers for authorized analysis.

Supports:
- MediaTek LK bootloader images (magic 0x58881688, 512-byte partition headers)
- Huawei UPDATE.APP packages (magic 0x55AA5AA5 little-endian packet headers)
- Read-only oeminfo.img metadata string extraction

Strictly read-only: no patching, unlocking, certificate bypass, or flashing.
"""

from __future__ import annotations

import hashlib
import re
import struct
from pathlib import Path
from typing import Any

from raa.errors import InvalidArgumentsError

MTK_PART_MAGIC = 0x58881688
MTK_EXT_MAGIC = 0x58891689
MTK_HEADER_SIZE = 512

HUAWEI_UPDATE_MAGIC = b"\x55\xaa\x5a\xa5"
HUAWEI_FIXED_HEADER_SIZE = 98

_MAX_READ_BYTES = 512 * 1024 * 1024  # 512 MiB safety cap
_MAX_PARTITIONS = 128
_PRINTABLE_RE = re.compile(rb"[ -~]{4,128}")
_OEMINFO_HINT_RE = re.compile(
    r"(?:huawei|honor|kirin|hw/|cust|vendor|country|region|model|version|emui|harmony|build|c\d{2,3}[a-z]?\d*)",
    re.IGNORECASE,
)


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        while chunk := f.read(1024 * 1024):
            h.update(chunk)
    return h.hexdigest()


def _sanitize_name(raw: str) -> str:
    cleaned = re.sub(r"[^A-Za-z0-9._-]+", "_", Path(raw).name).strip("._")
    return cleaned or "partition.bin"


def inspect_mtk_lk_image(path: Path) -> dict[str, Any]:
    """Parse MediaTek LK image sub-partitions strictly read-only."""
    file_size = path.stat().st_size
    if file_size > _MAX_READ_BYTES:
        raise InvalidArgumentsError(f"Firmware image exceeds {_MAX_READ_BYTES} byte limit.")

    partitions: list[dict[str, Any]] = []
    policy_related: list[str] = []

    with path.open("rb") as f:
        offset = 0
        while offset + MTK_HEADER_SIZE <= file_size and len(partitions) < _MAX_PARTITIONS:
            f.seek(offset)
            hdr = f.read(MTK_HEADER_SIZE)
            if len(hdr) < MTK_HEADER_SIZE:
                break
            magic, data_size = struct.unpack_from("<II", hdr, 0)
            if magic != MTK_PART_MAGIC:
                break

            raw_name = hdr[8:40].split(b"\x00", 1)[0]
            name = raw_name.decode("ascii", errors="replace").strip() or f"part_{len(partitions)}"
            memory_addr, mode = struct.unpack_from("<Ii", hdr, 40)
            ext_magic = struct.unpack_from("<I", hdr, 48)[0]
            hdr_size = MTK_HEADER_SIZE
            align_size = 0
            if ext_magic == MTK_EXT_MAGIC:
                hdr_size, _, _, align_size = struct.unpack_from("<IIII", hdr, 52)
                if hdr_size < MTK_HEADER_SIZE:
                    hdr_size = MTK_HEADER_SIZE

            data_start = offset + hdr_size
            truncated = data_start + data_size > file_size
            readable_len = max(0, min(data_size, file_size - data_start))

            f.seek(data_start)
            payload = f.read(readable_len) if readable_len <= 16 * 1024 * 1024 else b""
            sha256 = _sha256_bytes(payload) if payload or readable_len == 0 else ""

            low_name = name.lower()
            is_cert_or_policy = any(k in low_name for k in ("cert", "policy", "lk", "sig", "ver"))
            if is_cert_or_policy:
                policy_related.append(name)

            partitions.append(
                {
                    "index": len(partitions),
                    "name": name,
                    "header_offset": offset,
                    "header_size": hdr_size,
                    "data_offset": data_start,
                    "data_size": data_size,
                    "memory_address": f"0x{memory_addr:08x}",
                    "mode": mode,
                    "ext_header": ext_magic == MTK_EXT_MAGIC,
                    "align_size": align_size,
                    "truncated": truncated,
                    "sha256": sha256,
                    "policy_or_cert_related": is_cert_or_policy,
                }
            )

            if truncated:
                break
            next_offset = data_start + data_size
            if align_size > 1 and next_offset % align_size != 0:
                next_offset += align_size - (next_offset % align_size)
            elif align_size == 0 and next_offset % 16 != 0:
                next_offset += 16 - (next_offset % 16)
            if next_offset <= offset:
                break
            offset = next_offset

    if not partitions:
        raise InvalidArgumentsError(
            "File does not contain valid MediaTek LK partition headers (0x58881688)."
        )

    return {
        "format": "mtk_lk",
        "path": str(path),
        "file_size": file_size,
        "file_sha256": _sha256_file(path),
        "partition_count": len(partitions),
        "policy_or_cert_partitions": policy_related,
        "partitions": partitions,
    }


def inspect_huawei_update_app(
    path: Path,
    *,
    extract_dir: Path | None = None,
    extract_names: list[str] | None = None,
) -> dict[str, Any]:
    """Parse Huawei UPDATE.APP container packets and optionally extract named entries safely."""
    file_size = path.stat().st_size
    if file_size > _MAX_READ_BYTES:
        raise InvalidArgumentsError(f"UPDATE.APP exceeds {_MAX_READ_BYTES} byte limit.")

    entries: list[dict[str, Any]] = []
    extracted_files: list[str] = []
    wanted = {n.strip().lower() for n in (extract_names or []) if n.strip()}

    if extract_dir is not None:
        extract_dir.mkdir(parents=True, exist_ok=True)

    with path.open("rb") as f:
        offset = 0
        while offset + HUAWEI_FIXED_HEADER_SIZE <= file_size and len(entries) < _MAX_PARTITIONS:
            f.seek(offset)
            # Align past zero padding if present
            probe = f.read(4)
            if probe != HUAWEI_UPDATE_MAGIC:
                break
            rest = f.read(HUAWEI_FIXED_HEADER_SIZE - 4)
            if len(rest) < HUAWEI_FIXED_HEADER_SIZE - 4:
                break
            hdr = probe + rest
            hdr_len, _, _, _, data_len = struct.unpack_from("<II8sII", hdr, 4)
            if hdr_len < HUAWEI_FIXED_HEADER_SIZE or offset + hdr_len > file_size:
                break

            date_str = hdr[28:44].split(b"\x00", 1)[0].decode("ascii", errors="replace").strip()
            time_str = hdr[44:60].split(b"\x00", 1)[0].decode("ascii", errors="replace").strip()
            file_type = hdr[60:76].split(b"\x00", 1)[0].decode("ascii", errors="replace").strip()
            if not file_type:
                file_type = f"entry_{len(entries)}"

            data_start = offset + hdr_len
            truncated = data_start + data_len > file_size
            readable_len = max(0, min(data_len, file_size - data_start))

            f.seek(data_start)
            payload = f.read(readable_len)
            sha256 = _sha256_bytes(payload)

            safe_name = _sanitize_name(file_type)
            entries.append(
                {
                    "index": len(entries),
                    "name": file_type,
                    "safe_filename": safe_name,
                    "header_offset": offset,
                    "header_size": hdr_len,
                    "data_offset": data_start,
                    "data_size": data_len,
                    "date": date_str,
                    "time": time_str,
                    "truncated": truncated,
                    "sha256": sha256,
                }
            )

            if extract_dir is not None and (not wanted or file_type.lower() in wanted):
                dest = (extract_dir / safe_name).resolve()
                if dest.parent != extract_dir.resolve():
                    raise InvalidArgumentsError(f"Unsafe extraction filename: {file_type}")
                dest.write_bytes(payload)
                extracted_files.append(str(dest))

            if truncated:
                break
            next_offset = data_start + data_len
            if next_offset + 4 <= file_size:
                f.seek(next_offset)
                if f.read(4) != HUAWEI_UPDATE_MAGIC and next_offset % 4 != 0:
                    next_offset += 4 - (next_offset % 4)
            if next_offset <= offset:
                break
            offset = next_offset

    if not entries:
        raise InvalidArgumentsError(
            "File does not contain valid Huawei UPDATE.APP packet headers (0x55AA5AA5)."
        )

    return {
        "format": "huawei_update_app",
        "path": str(path),
        "file_size": file_size,
        "file_sha256": _sha256_file(path),
        "entry_count": len(entries),
        "entries": entries,
        "extracted_files": extracted_files,
    }


def inspect_oeminfo_image(path: Path, *, max_strings: int = 80) -> dict[str, Any]:
    """Extract read-only printable metadata strings from an oeminfo.img dump."""
    file_size = path.stat().st_size
    if file_size > _MAX_READ_BYTES:
        raise InvalidArgumentsError(f"oeminfo image exceeds {_MAX_READ_BYTES} byte limit.")

    data = path.read_bytes()[: min(file_size, 8 * 1024 * 1024)]
    strings: list[dict[str, Any]] = []
    hinted: list[str] = []
    seen: set[str] = set()

    for match in _PRINTABLE_RE.finditer(data):
        text = match.group(0).decode("ascii", errors="ignore").strip()
        if not text or text in seen:
            continue
        seen.add(text)
        is_hint = bool(_OEMINFO_HINT_RE.search(text))
        if is_hint and len(hinted) < 40:
            hinted.append(text)
        if len(strings) < max_strings:
            strings.append(
                {
                    "offset": f"0x{match.start():x}",
                    "value": text,
                    "metadata_hint": is_hint,
                }
            )

    return {
        "format": "oeminfo",
        "path": str(path),
        "file_size": file_size,
        "file_sha256": _sha256_file(path),
        "metadata_hints": hinted,
        "string_count": len(strings),
        "strings": strings,
    }


def inspect_firmware_container(
    path: Path,
    *,
    format_hint: str = "auto",
    extract_dir: Path | None = None,
    extract_names: list[str] | None = None,
) -> dict[str, Any]:
    """Auto-detect and inspect MediaTek LK, Huawei UPDATE.APP, or oeminfo images read-only."""
    if not path.is_file():
        raise InvalidArgumentsError(f"Firmware file not found: {path}")

    hint = format_hint.strip().lower()
    if hint == "mtk_lk":
        return inspect_mtk_lk_image(path)
    if hint == "huawei_update_app":
        return inspect_huawei_update_app(path, extract_dir=extract_dir, extract_names=extract_names)
    if hint == "oeminfo":
        return inspect_oeminfo_image(path)

    with path.open("rb") as f:
        head = f.read(4)
    if head == HUAWEI_UPDATE_MAGIC:
        return inspect_huawei_update_app(path, extract_dir=extract_dir, extract_names=extract_names)
    if len(head) == 4 and struct.unpack("<I", head)[0] == MTK_PART_MAGIC:
        return inspect_mtk_lk_image(path)
    if "oeminfo" in path.name.lower():
        return inspect_oeminfo_image(path)

    raise InvalidArgumentsError(
        "Unrecognized firmware container format. Expected MTK LK (0x58881688), "
        "Huawei UPDATE.APP (0x55AA5AA5), or oeminfo image (pass format_hint to force)."
    )
