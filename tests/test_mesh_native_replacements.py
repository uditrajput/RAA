"""Tests, CLI verification, and security audit for native MCP Mesh & Tool Manager replacements."""

from __future__ import annotations

import json
import plistlib
import struct
import zipfile
from pathlib import Path

import httpx
import pytest
from typer.testing import CliRunner

from raa.cli.main import app
from raa.config import Settings
from raa.errors import EngineUnavailableError, InvalidArgumentsError, PolicyDeniedError
from raa.policy.scopes import PROJECT_READ, STATIC_READ
from raa.runtime import Runtime
from raa.services.security.http_scanner import replay_and_fuzz_http, scan_http_templates
from raa.services.security.network_audit import (
    audit_port_services,
    osint_domain_recon,
    validate_public_hostname,
)
from raa.services.security.store_compliance import audit_store_compliance


@pytest.mark.asyncio
async def test_http_template_scanner_and_ssrf_guard() -> None:
    def _handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/":
            return httpx.Response(
                200,
                text="ok",
                headers={
                    "Access-Control-Allow-Origin": "*",
                    "Access-Control-Allow-Credentials": "true",
                },
            )
        if request.url.path == "/.env":
            return httpx.Response(200, text="APP_KEY=12345\nDB_PASSWORD=secret")
        if request.url.path == "/graphql":
            return httpx.Response(200, json={"data": {"__schema": {"types": []}}})
        return httpx.Response(404, text="not found")

    transport = httpx.MockTransport(_handler)
    res = await scan_http_templates(
        base_url="https://api.example.org",
        transport=transport,
    )
    ids = {f["template_id"] for f in res["findings"]}
    assert "cors-arbitrary-origin-credentials" in ids
    assert "missing-security-headers" in ids
    assert "exposed-env-file" in ids
    assert "graphql-introspection" in ids

    with pytest.raises(InvalidArgumentsError):
        await scan_http_templates(base_url="http://127.0.0.1:8080", transport=transport)


@pytest.mark.asyncio
async def test_http_replay_and_fuzz_anomalies() -> None:
    def _handler(request: httpx.Request) -> httpx.Response:
        q = str(request.url.query)
        if "id=2" in q:
            return httpx.Response(200, text='{"user": "admin", "email": "a@b.com"}' * 10)
        if "X-Original-URL" in request.headers:
            return httpx.Response(403, text="forbidden")
        if "raa-probe-xss" in q:
            return httpx.Response(200, text="echo <raa-probe-xss>")
        return httpx.Response(200, text='{"ok": true}')

    res = await replay_and_fuzz_http(
        url="https://api.example.org/v1/profile",
        query_params={"id": "1"},
        transport=httpx.MockTransport(_handler),
    )
    assert res["mutations_tested"] == 4
    assert res["anomaly_count"] >= 3
    by_name = {r["mutation"]: r for r in res["results"]}
    assert by_name["xss_reflection"]["xss_reflected"] is True
    assert by_name["admin_bypass_header"]["status_changed"] is True


@pytest.mark.asyncio
async def test_network_audit_ssrf_and_osint_recon() -> None:
    for blocked in ("localhost", "127.0.0.1", "10.0.0.5", "169.254.169.254", "db.internal"):
        with pytest.raises(InvalidArgumentsError):
            validate_public_hostname(blocked, resolve_dns=False)
        with pytest.raises(InvalidArgumentsError):
            await audit_port_services(host=blocked, ports=[80], resolve_dns=False)

    def _osint_handler(request: httpx.Request) -> httpx.Response:
        if "cloudflare-dns.com" in str(request.url):
            return httpx.Response(
                200,
                json={
                    "Answer": [
                        {"name": "example.org", "type": 1, "data": "93.184.216.34", "TTL": 300}
                    ]
                },
            )
        if "rdap.org" in str(request.url):
            return httpx.Response(
                200, json={"handle": "DOM-1", "ldhName": "EXAMPLE.ORG", "status": ["active"]}
            )
        if "crt.sh" in str(request.url):
            return httpx.Response(200, json=[{"name_value": "api.example.org\n*.cdn.example.org"}])
        return httpx.Response(404)

    recon = await osint_domain_recon(
        domain="example.org",
        transport=httpx.MockTransport(_osint_handler),
    )
    assert len(recon["dns_a_records"]) == 1
    assert recon["rdap"]["ldhName"] == "EXAMPLE.ORG"
    assert "api.example.org" in recon["subdomains"]
    assert "cdn.example.org" in recon["subdomains"]

    with pytest.raises(EngineUnavailableError):
        await osint_domain_recon(
            domain="example.org",
            transport=httpx.MockTransport(
                lambda req: (_ for _ in ()).throw(httpx.ConnectError("offline"))
            ),
        )


def test_store_compliance_audit_android_and_ios(tmp_path: Path) -> None:
    # Build minimal ELF64 header with 4096-byte (non-16KB) PT_LOAD alignment
    elf = bytearray(128)
    elf[0:4] = b"\x7fELF"
    elf[4] = 2  # ELF64
    struct.pack_into("<Q", elf, 32, 64)  # e_phoff
    struct.pack_into("<HH", elf, 54, 56, 1)  # e_phentsize, e_phnum
    struct.pack_into("<I", elf, 64, 1)  # PT_LOAD
    struct.pack_into("<Q", elf, 64 + 48, 4096)  # p_align < 16384

    manifest = (
        '<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.test.app">'
        '<uses-sdk android:targetSdkVersion="33" />'
        '<uses-permission android:name="android.permission.READ_SMS" />'
        '<application android:debuggable="true" android:usesCleartextTraffic="true" />'
        "</manifest>"
    )
    apk = tmp_path / "noncompliant.apk"
    with zipfile.ZipFile(apk, "w") as zf:
        zf.writestr("AndroidManifest.xml", manifest)
        zf.writestr("lib/arm64-v8a/libnative.so", bytes(elf))

    res = audit_store_compliance(artifact_path=apk, min_target_sdk=34)
    assert res["platform"] == "android"
    assert res["compliant"] is False
    rules = {f["rule_id"] for f in res["findings"]}
    assert {
        "PLAY_TARGET_SDK_TOO_LOW",
        "PLAY_DEBUGGABLE_ENABLED",
        "PLAY_CLEARTEXT_TRAFFIC",
        "PLAY_RESTRICTED_PERMISSION",
        "PLAY_16KB_ELF_ALIGNMENT",
    } <= rules

    ipa = tmp_path / "sample.ipa"
    with zipfile.ZipFile(ipa, "w") as zf:
        zf.writestr(
            "Payload/Demo.app/Info.plist", plistlib.dumps({"CFBundleIdentifier": "com.test.ios"})
        )

    ios_res = audit_store_compliance(artifact_path=ipa)
    assert ios_res["platform"] == "ios"
    ios_rules = {f["rule_id"] for f in ios_res["findings"]}
    assert "APPSTORE_EXPORT_COMPLIANCE_KEY" in ios_rules
    assert "APPSTORE_MISSING_PRIVACY_DESCRIPTIONS" in ios_rules


@pytest.mark.asyncio
async def test_mcp_runtime_mesh_replacements(tmp_path: Path) -> None:
    apk = tmp_path / "mcp_test.apk"
    manifest = (
        '<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.cli.app">'
        '<uses-sdk android:targetSdkVersion="35" />'
        '<application android:debuggable="false" />'
        "</manifest>"
    )
    with zipfile.ZipFile(apk, "w") as zf:
        zf.writestr("AndroidManifest.xml", manifest)
        zf.writestr("META-INF/com.squareup.okhttp3_okhttp.version", "4.9.0\n")
        zf.writestr("res/values/strings.xml", "AKIAIOSFODNN7EXAMPLE")

    settings = Settings(
        workspace_root=tmp_path, db_path=tmp_path / "raa.db", allowed_input_roots=[str(tmp_path)]
    )
    runtime = Runtime(settings=settings)
    try:
        proj = runtime.projects.create(name="MeshReplace", scopes=[PROJECT_READ, STATIC_READ])
        out = await runtime.invoke(
            "sec_store_compliance_audit",
            {"project_id": proj.id, "artifact_path": str(apk)},
            profile="core",
        )
        assert out.data["compliant"] is True

        # Network tool without network.osint scope must be denied
        with pytest.raises(PolicyDeniedError):
            await runtime.invoke(
                "sec_http_template_scan",
                {"project_id": proj.id, "base_url": "https://api.example.org"},
                profile="api",
            )
    finally:
        await runtime.aclose()


def test_cli_commands_native_replacements(tmp_path: Path) -> None:
    apk = tmp_path / "cli_test.apk"
    manifest = (
        '<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.cli.app">'
        '<uses-sdk android:targetSdkVersion="35" />'
        '<application android:debuggable="false" />'
        "</manifest>"
    )
    with zipfile.ZipFile(apk, "w") as zf:
        zf.writestr("AndroidManifest.xml", manifest)
        zf.writestr("META-INF/com.squareup.okhttp3_okhttp.version", "4.9.0\n")
        zf.writestr("res/values/strings.xml", "AKIAIOSFODNN7EXAMPLE")

    runner = CliRunner()
    ws_args = ["--workspace", str(tmp_path), "--json"]

    r_proj = runner.invoke(app, [*ws_args, "project", "create", "CliProj"])
    assert r_proj.exit_code == 0, r_proj.output
    proj_json = json.loads(r_proj.stdout)
    pid = proj_json.get("id") or proj_json["data"]["id"]

    r_comp = runner.invoke(app, [*ws_args, "sec-store-compliance", str(apk), "--project", pid])
    assert r_comp.exit_code == 0, r_comp.output
    comp_data = json.loads(r_comp.stdout).get("data") or json.loads(r_comp.stdout)
    assert comp_data["compliant"] is True

    r_sec = runner.invoke(app, [*ws_args, "sec-verified-secrets", str(apk), "--project", pid])
    assert r_sec.exit_code == 0, r_sec.output
    sec_json = json.loads(r_sec.stdout).get("data") or json.loads(r_sec.stdout)
    assert sec_json["verified_count"] >= 1
    assert "AKIAIOSFODNN7EXAMPLE" not in r_sec.stdout

    r_osv = runner.invoke(app, [*ws_args, "sec-osv-audit", str(apk), "--project", pid])
    assert r_osv.exit_code == 0, r_osv.output
    osv_data = json.loads(r_osv.stdout).get("data") or json.loads(r_osv.stdout)
    assert osv_data["finding_count"] == 1
