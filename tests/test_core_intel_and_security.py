"""Tests and security audit checks for native core RAA intelligence & security tools."""

from __future__ import annotations

import base64
import json
import struct
import tempfile
import zipfile
from pathlib import Path

import httpx
import pytest

from raa.config import Settings
from raa.errors import (
    EngineUnavailableError,
    InvalidArgumentsError,
    InvalidArtifactError,
    PolicyDeniedError,
)
from raa.policy.scopes import PROJECT_READ, STATIC_READ
from raa.runtime import Runtime
from raa.services.framework_adapters.hermes_decompiler import (
    HERMES_MAGIC_8,
    parse_and_decompile_hbc,
)
from raa.services.security.osv_intel import (
    audit_dependencies_and_sdks,
    native_threat_intel_lookup,
    native_web_search,
    validate_external_https_url,
)
from raa.services.security.secret_scanner import redact_secret, scan_verified_secrets
from raa.services.security.taint_engine import analyze_dalvik_taint


def _build_synthetic_hbc(strings: list[str]) -> bytes:
    """Construct a valid minimal HBC v96 buffer with 1 function and N strings."""
    func_count = 1
    str_count = len(strings)
    header_size = 128
    func_table_size = func_count * 16
    str_table_size = str_count * 4

    str_storage = bytearray()
    str_entries = bytearray()
    for s in strings:
        encoded = s.encode("utf-8")
        off = len(str_storage)
        str_storage.extend(encoded)
        # SmallStringTableEntry: bit 0 = isUTF16 (0), bits 1..23 = offset, bits 24..31 = length
        entry = ((len(encoded) & 0xFF) << 24) | ((off & 0x7FFFFF) << 1)
        str_entries.extend(struct.pack("<I", entry))

    bytecode = bytes(
        [
            0x11,
            0x00,
            0x00,
            0x00,  # LoadConstString r0, str#0
            0x40,
            0x00,  # Ret r0
        ]
    )
    bc_offset = header_size + func_table_size + str_table_size + len(str_storage)
    total_len = bc_offset + len(bytecode)

    header = bytearray(header_size)
    header[0:8] = HERMES_MAGIC_8
    struct.pack_into("<I", header, 8, 96)  # version
    header[12:32] = b"\xaa" * 20  # sourceHash
    struct.pack_into(
        "<IIIIIIII",
        header,
        32,
        total_len,
        0,
        func_count,
        0,
        0,
        str_count,
        0,
        len(str_storage),
    )
    func_header = struct.pack("<IIII", bc_offset, 1, len(bytecode), 0)
    return bytes(header) + func_header + bytes(str_entries) + bytes(str_storage) + bytecode


def test_dalvik_taint_interprocedural_and_sanitizer() -> None:
    methods = [
        {
            "class_name": "Lcom/example/DeepLinkActivity;",
            "method_name": "onCreate()V",
            "body": "val uri = getIntent().getDataString(); helper(uri);",
            "calls": ["Lcom/example/Helper;->load(Ljava/lang/String;)V"],
        },
        {
            "class_name": "Lcom/example/Helper;",
            "method_name": "load(Ljava/lang/String;)V",
            "body": "webView.loadUrl(url);",
            "calls": ["Lcom/example/DeepLinkActivity;->onCreate()V"],  # cyclic back-edge
        },
        {
            "class_name": "Lcom/example/SafeActivity;",
            "method_name": "onCreate()V",
            "body": "val i = IntentSanitizer.sanitize(getIntent()); startActivity(i);",
        },
    ]
    res = analyze_dalvik_taint(methods=methods, max_depth=4)
    assert res["methods_analyzed"] == 3
    assert res["finding_count"] == 2
    assert res["inter_procedural_count"] == 2
    finding = res["findings"][0]
    assert finding["category"] == "WEBVIEW_LOAD_URL"
    assert finding["hop_count"] == 1
    assert finding["call_chain"] == [
        "Lcom/example/DeepLinkActivity;->onCreate()V",
        "Lcom/example/Helper;->load(Ljava/lang/String;)V",
    ]

    res_with_sanitized = analyze_dalvik_taint(methods=methods, include_sanitized=True)
    assert res_with_sanitized["finding_count"] == 3


def test_verified_secret_scanner_and_redaction(tmp_path: Path) -> None:
    jwt_hdr = (
        base64.urlsafe_b64encode(json.dumps({"alg": "HS256", "typ": "JWT"}).encode())
        .decode()
        .rstrip("=")
    )
    jwt_pay = base64.urlsafe_b64encode(json.dumps({"sub": "user123"}).encode()).decode().rstrip("=")
    fake_jwt = f"{jwt_hdr}.{jwt_pay}.sigvalue123456"
    fake_aws = "AKIAIOSFODNN7EXAMPLE"
    fake_gcp = "AIzaSyD" + ("A" * 32)

    apk_path = tmp_path / "sample.apk"
    with zipfile.ZipFile(apk_path, "w") as zf:
        zf.writestr("res/values/strings.xml", f"<string name='k'>{fake_aws}</string>\n{fake_jwt}")
        zf.writestr("assets/config.json", json.dumps({"gcp_key": fake_gcp}))

    res = scan_verified_secrets(apk_or_file_path=apk_path)
    assert res["files_scanned"] == 2
    assert res["finding_count"] >= 3
    assert res["verified_count"] >= 3
    serialized = json.dumps(res)
    # Security audit: raw secrets must never appear unredacted in output
    assert fake_aws not in serialized
    assert fake_gcp not in serialized
    assert fake_jwt not in serialized
    assert redact_secret(fake_aws) == "AKIA...MPLE"


def test_hermes_native_decompiler_real_hbc() -> None:
    fake_aws = "AKIAIOSFODNN7EXAMPLE"
    hbc = _build_synthetic_hbc(["renderLogin", f"aws_key={fake_aws}"])
    res = parse_and_decompile_hbc(bundle_bytes=hbc)
    assert res["format"] == "HBC"
    assert res["bytecode_version"] == 96
    assert res["function_count"] == 1
    assert res["string_count"] == 2
    assert "renderLogin" in res["pseudo_js_preview"]
    assert "LoadConstString" in res["pseudo_js_preview"]
    assert res["secrets"]["finding_count"] >= 1
    assert fake_aws not in json.dumps(res["secrets"])

    with pytest.raises(InvalidArtifactError):
        parse_and_decompile_hbc(bundle_bytes=b"NOT_A_HERMES_BUNDLE_0000000000000000")


def test_ssrf_validation_blocks_internal_targets() -> None:
    assert (
        validate_external_https_url("https://api.osv.dev/v1/querybatch")
        == "https://api.osv.dev/v1/querybatch"
    )
    for bad in (
        "http://api.osv.dev/v1/querybatch",
        "https://localhost/search",
        "https://127.0.0.1/admin",
        "https://169.254.169.254/latest/meta-data/",
        "https://10.0.0.1/internal",
        "https://service.internal/api",
    ):
        with pytest.raises(InvalidArgumentsError):
            validate_external_https_url(bad)


@pytest.mark.asyncio
async def test_osv_audit_and_osint_mocked_transports(tmp_path: Path) -> None:
    apk_path = tmp_path / "deps.apk"
    with zipfile.ZipFile(apk_path, "w") as zf:
        zf.writestr("META-INF/com.squareup.okhttp3_okhttp.version", "4.9.0\n")

    offline_res = await audit_dependencies_and_sdks(apk_path=apk_path, online=False)
    assert offline_res["dependencies_discovered"] == 1
    assert offline_res["finding_count"] == 1
    assert offline_res["findings"][0]["source"] == "offline_play_sdk_index"

    osv_transport = httpx.MockTransport(
        lambda request: httpx.Response(
            200,
            json={"results": [{"vulns": [{"id": "GHSA-test-1234", "summary": "Test OSV vuln"}]}]},
        )
    )
    online_res = await audit_dependencies_and_sdks(
        apk_path=apk_path,
        online=True,
        transport=osv_transport,
    )
    assert online_res["osv_online_queried"] is True
    assert any(f["cve"] == "GHSA-test-1234" for f in online_res["findings"])

    ddg_html = (
        '<a class="result__a" href="https://example.org/cve">CVE Details</a>'
        '<a class="result__snippet">Sample vulnerability summary</a>'
    )
    search_transport = httpx.MockTransport(lambda req: httpx.Response(200, text=ddg_html))
    search_res = await native_web_search(query="CVE-2023-3635 okhttp", transport=search_transport)
    assert search_res["result_count"] == 1
    assert search_res["results"][0]["title"] == "CVE Details"

    mb_transport = httpx.MockTransport(
        lambda req: httpx.Response(
            200, json={"query_status": "ok", "data": [{"sha256_hash": "a" * 64}]}
        )
    )
    cti_res = await native_threat_intel_lookup(
        indicator="a" * 64,
        transport=mb_transport,
    )
    assert cti_res["malicious_match"] is True
    assert cti_res["provider"] == "abuse_ch_malwarebazaar"

    failing_transport = httpx.MockTransport(lambda req: httpx.Response(503, text="down"))
    with pytest.raises(EngineUnavailableError):
        await native_web_search(query="android cve", transport=failing_transport)


@pytest.mark.asyncio
async def test_core_intel_mcp_runtime_integration(tmp_path: Path) -> None:
    ws_dir = tmp_path / "ws"
    ws_dir.mkdir(parents=True, exist_ok=True)
    settings = Settings(workspace_root=ws_dir, db_path=ws_dir / "raa.db")
    runtime = Runtime(settings=settings)
    try:
        proj = runtime.projects.create(
            name="CoreIntelProj",
            scopes=[PROJECT_READ, STATIC_READ],
        )

        # Path traversal outside workspace & cwd must fail cleanly with PolicyDeniedError
        with tempfile.TemporaryDirectory() as outside_dir:
            outside_file = Path(outside_dir) / "outside.txt"
            outside_file.write_text("sensitive", encoding="utf-8")
            with pytest.raises(PolicyDeniedError):
                await runtime.invoke(
                    "sec_verified_secrets_scan",
                    {"project_id": proj.id, "target_path": str(outside_file)},
                    profile="full",
                )

        # Online OSV audit without network.osint scope must fail with PolicyDeniedError
        with pytest.raises(PolicyDeniedError):
            await runtime.invoke(
                "sec_osv_sdk_audit",
                {
                    "project_id": proj.id,
                    "dependencies": [
                        {"group": "com.squareup.okhttp3", "artifact": "okhttp", "version": "4.9.0"}
                    ],
                    "online": True,
                },
                profile="full",
            )

        # Offline OSV audit succeeds and records evidence
        osv_out = await runtime.invoke(
            "sec_osv_sdk_audit",
            {
                "project_id": proj.id,
                "dependencies": [
                    {"group": "com.squareup.okhttp3", "artifact": "okhttp", "version": "4.9.0"}
                ],
                "online": False,
            },
            profile="full",
        )
        assert osv_out.data["finding_count"] == 1

        # Native Hermes decompile via MCP runtime
        hbc_hex = _build_synthetic_hbc(["initApp"]).hex()
        hbc_out = await runtime.invoke(
            "rn_hermes_native_decompile",
            {"project_id": proj.id, "bundle_hex": hbc_hex},
            profile="full",
        )
        assert hbc_out.data["bytecode_version"] == 96
        assert len(runtime.evidence.list(proj.id)) == 2
    finally:
        await runtime.aclose()
