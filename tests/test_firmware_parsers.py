"""Tests for pure-Python read-only firmware parsers (MTK LK, Huawei UPDATE.APP, oeminfo)."""

from __future__ import annotations

import hashlib
import struct
from pathlib import Path

import pytest

from raa.errors import InvalidArgumentsError
from raa.runtime import Runtime
from raa.services.firmware_parsers import (
    HUAWEI_FIXED_HEADER_SIZE,
    HUAWEI_UPDATE_MAGIC,
    MTK_EXT_MAGIC,
    MTK_HEADER_SIZE,
    MTK_PART_MAGIC,
    inspect_firmware_container,
)


def _make_mtk_partition(name: str, payload: bytes, mem_addr: int = 0x41000000) -> bytes:
    hdr = bytearray(MTK_HEADER_SIZE)
    struct.pack_into("<II", hdr, 0, MTK_PART_MAGIC, len(payload))
    name_bytes = name.encode("ascii")[:31]
    hdr[8 : 8 + len(name_bytes)] = name_bytes
    struct.pack_into("<Ii", hdr, 40, mem_addr, 0)
    struct.pack_into("<IIIII", hdr, 48, MTK_EXT_MAGIC, MTK_HEADER_SIZE, 0, 0, 16)
    pad_len = (16 - (len(payload) % 16)) % 16
    return bytes(hdr) + payload + (b"\x00" * pad_len)


def _make_huawei_entry(file_type: str, payload: bytes, date: str = "2026.12.01") -> bytes:
    hdr = bytearray(HUAWEI_FIXED_HEADER_SIZE)
    hdr[0:4] = HUAWEI_UPDATE_MAGIC
    struct.pack_into("<II8sII", hdr, 4, HUAWEI_FIXED_HEADER_SIZE, 1, b"HW123456", 0, len(payload))
    d_bytes = date.encode("ascii")[:15]
    hdr[28 : 28 + len(d_bytes)] = d_bytes
    t_bytes = b"12.00.00"
    hdr[44 : 44 + len(t_bytes)] = t_bytes
    f_bytes = file_type.encode("ascii")[:15]
    hdr[60 : 60 + len(f_bytes)] = f_bytes
    pad_len = (4 - (len(payload) % 4)) % 4
    return bytes(hdr) + payload + (b"\x00" * pad_len)


@pytest.mark.asyncio
async def test_mtk_lk_image_inspection_exact_offsets_and_hashes(runtime: Runtime) -> None:
    p1_data = b"MTK_LK_CORE_BINARY_CONTENT" * 4
    p2_data = b"CERT_POLICY_BLOCK_DATA"
    lk_path = runtime.workspace.root / "lk.img"
    lk_path.write_bytes(
        _make_mtk_partition("lk", p1_data) + _make_mtk_partition("lk_cert1", p2_data)
    )

    res = await runtime.invoke(
        "iot_firmware_container_inspect",
        {"firmware_path": str(lk_path)},
        profile="core",
    )
    assert res.data["format"] == "mtk_lk"
    assert res.data["partition_count"] == 2
    assert res.data["policy_or_cert_partitions"] == ["lk", "lk_cert1"]
    assert res.data["partitions"][0]["data_size"] == len(p1_data)
    assert res.data["partitions"][0]["sha256"] == hashlib.sha256(p1_data).hexdigest()
    assert res.data["partitions"][1]["name"] == "lk_cert1"
    assert res.data["partitions"][1]["sha256"] == hashlib.sha256(p2_data).hexdigest()


@pytest.mark.asyncio
async def test_huawei_update_app_inspect_and_safe_extract(runtime: Runtime) -> None:
    e1 = b"BOOT_IMAGE_BYTES"
    e2 = b"SYSTEM_META_BYTES_123"
    app_path = runtime.workspace.root / "UPDATE.APP"
    app_path.write_bytes(_make_huawei_entry("BOOT", e1) + _make_huawei_entry("../evil_name", e2))

    res = await runtime.invoke(
        "iot_firmware_container_inspect",
        {"firmware_path": str(app_path), "extract_entries": True},
        profile="core",
    )
    assert res.data["format"] == "huawei_update_app"
    assert res.data["entry_count"] == 2
    assert res.data["entries"][0]["name"] == "BOOT"
    assert res.data["entries"][0]["sha256"] == hashlib.sha256(e1).hexdigest()
    assert len(res.data["extracted_files"]) == 2
    # Ensure traversal filename was sanitized inside workspace extraction directory
    for extracted in res.data["extracted_files"]:
        ep = Path(extracted).resolve()
        assert ep.is_file()
        assert str(ep).startswith(str((runtime.workspace.root / "firmware_extracted").resolve()))


def test_oeminfo_metadata_and_invalid_format(tmp_path: Path) -> None:
    oem = tmp_path / "oeminfo.img"
    oem.write_bytes(b"\x00\x00hw/eu\x00\x00C432\x00\x00HUAWEI P30\x00\x00random_junk\x00")
    out = inspect_firmware_container(oem)
    assert out["format"] == "oeminfo"
    assert any("HUAWEI" in h for h in out["metadata_hints"])

    bad = tmp_path / "unknown.bin"
    bad.write_bytes(b"\xde\xad\xbe\xef" * 8)
    with pytest.raises(InvalidArgumentsError):
        inspect_firmware_container(bad)
