"""Tests for native core replacements: SQLite FTS5 source search, Postman v2.1 runner,
and expanded packer/compiler/obfuscator fingerprinting.
"""

from __future__ import annotations

import zipfile
from pathlib import Path

import httpx
import pytest

from raa.errors import InvalidArgumentsError
from raa.runtime import Runtime
from raa.services.android.packer_detector import detect_packers_and_protectors
from raa.services.api.collection_runner import run_postman_collection
from raa.services.mcp_mesh import CATALOGUED_CONNECTORS
from raa.services.tool_manager import SUPPORTED_TOOLS


@pytest.mark.asyncio
async def test_native_fts5_source_index_search_and_passage(runtime: Runtime) -> None:
    src_dir = runtime.workspace.root / "decompiled_sample"
    src_dir.mkdir(parents=True, exist_ok=True)
    java_file = src_dir / "AuthClient.java"
    java_file.write_text(
        "\n".join(
            [
                "package com.example.auth;",
                "public class AuthClient {",
                '    private static final String ENDPOINT = "https://api.example.org/v2/token";',
                "    public String exchangeRefreshToken(String token) {",
                "        return callBackend(ENDPOINT, token);",
                "    }",
                "}",
            ]
        ),
        encoding="utf-8",
    )
    smali_file = src_dir / "Billing.smali"
    smali_file.write_text(
        ".class public Lcom/example/billing/Billing;\n"
        ".method public verifyPurchase()Z\n"
        "    const/4 v0, 0x1\n"
        "    return v0\n"
        ".end method\n",
        encoding="utf-8",
    )

    proj = runtime.projects.create(name="search-native-test")
    idx = await runtime.invoke(
        "source_index_build",
        {"scope_id": proj.id, "project_id": proj.id, "directory": str(src_dir)},
        profile="core",
    )
    assert idx.data["files_indexed"] == 2
    assert idx.data["chunks_created"] >= 2

    res = await runtime.invoke(
        "source_hybrid_search",
        {"query": "exchangeRefreshToken", "project_id": proj.id, "limit": 5},
        profile="core",
    )
    assert res.data["backend"] in {"native_sqlite_fts5", "native_sqlite_like"}
    assert res.data["hit_count"] >= 1
    assert res.data["hits"][0]["file_path"] == "AuthClient.java"
    assert res.data["hits"][0]["matched_line"] == 4

    passage = await runtime.invoke(
        "source_get_passage",
        {"file_path": str(java_file), "project_id": proj.id, "start_line": 2, "end_line": 5},
        profile="core",
    )
    assert passage.data["line_count"] == 4
    assert "2: public class AuthClient {" in passage.data["passage"]
    assert "4:     public String exchangeRefreshToken" in passage.data["passage"]


@pytest.mark.asyncio
async def test_source_index_rejects_outside_workspace(
    runtime: Runtime, monkeypatch: pytest.MonkeyPatch
) -> None:
    proj = runtime.projects.create(name="escape-test")
    monkeypatch.setattr(type(runtime.settings), "resolved_input_roots", lambda _self: ())
    with pytest.raises(InvalidArgumentsError):
        await runtime.invoke(
            "source_index_build",
            {
                "scope_id": proj.id,
                "project_id": proj.id,
                "directory": str(runtime.workspace.root.parent.parent),
            },
            profile="core",
        )


@pytest.mark.asyncio
async def test_native_postman_v21_collection_runner() -> None:
    def _handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/v2/login" and request.method == "POST":
            return httpx.Response(
                200,
                json={"data": {"token": "tok_ok", "user": {"role": "admin"}}},
                headers={"X-Request-Id": "req-123"},
            )
        if request.url.path == "/v2/profile":
            return httpx.Response(403, json={"error": "forbidden"})
        return httpx.Response(404)

    collection = {
        "info": {"name": "MobileAuthSuite"},
        "variable": [{"key": "base_url", "value": "https://api.example.org"}],
        "item": [
            {
                "name": "Auth",
                "item": [
                    {
                        "name": "Login",
                        "request": {
                            "method": "POST",
                            "url": "{{base_url}}/v2/login",
                            "header": [{"key": "Content-Type", "value": "application/json"}],
                            "body": {"mode": "raw", "raw": '{"user":"{{test_user}}"}'},
                        },
                    }
                ],
            },
            {
                "name": "Profile",
                "request": {"method": "GET", "url": "{{base_url}}/v2/profile"},
            },
            {
                "name": "BlockedLocal",
                "request": {"method": "GET", "url": "http://127.0.0.1:8080/internal"},
            },
        ],
    }

    report = await run_postman_collection(
        collection=collection,
        environment={"test_user": "alice"},
        assertions=[
            {
                "request": "Auth/Login",
                "name": "login_contract",
                "expected_status": 200,
                "required_header": "x-request-id",
                "json_path_exists": "data.token",
                "json_path_equals": {"data.user.role": "admin"},
                "max_latency_ms": 5000,
            },
            {
                "request": "Profile",
                "name": "profile_requires_auth",
                "expected_status": 401,
            },
        ],
        transport=httpx.MockTransport(_handler),
    )
    assert report["collection_name"] == "MobileAuthSuite"
    assert report["total_requests"] == 3
    assert report["passed_requests"] == 1
    assert report["failed_requests"] == 2
    by_name = {r["name"]: r for r in report["results"]}
    assert by_name["Auth/Login"]["ok"] is True
    assert by_name["Profile"]["ok"] is False
    assert "Blocked by URL security guard" in by_name["BlockedLocal"]["error"]


def test_expanded_packer_compiler_obfuscator_detection(tmp_path: Path) -> None:
    apk = tmp_path / "packed_sample.apk"
    with zipfile.ZipFile(apk, "w") as zf:
        zf.writestr("lib/arm64-v8a/libexecmain.so", b"\x7fELF" + b"\x00" * 64)
        zf.writestr("assets/ijiami.dat", b"fake-ijiami")
        zf.writestr(
            "classes.dex",
            b'dex\n035\x00~~R8{"min-api":26}Lkotlin/Metadata;ALLATORIxDEMOLcom/netease/nis/wrapper/MyApplication;',
        )

    report = detect_packers_and_protectors(apk, artifact_id="art_packed")
    assert report.is_packed is True
    packer_names = {p.name for p in report.packers}
    assert "Ijiami" in packer_names
    assert "SecNeo Mini / Bangcle v2" in packer_names
    compiler_names = {c.name for c in report.compilers}
    assert "Android R8 Compiler" in compiler_names
    assert "Kotlin Compiler" in compiler_names
    obf_names = {o.name for o in report.obfuscators}
    assert "Allatori Obfuscator" in obf_names

    # Ensure generic 'd8'/'dx' substrings do NOT cause false-positive compiler hits
    clean_apk = tmp_path / "clean_sample.apk"
    with zipfile.ZipFile(clean_apk, "w") as zf:
        zf.writestr("classes.dex", b"dex\n035\x00random_id8_index_dx_text")
    clean_report = detect_packers_and_protectors(clean_apk, artifact_id="art_clean")
    assert clean_report.is_packed is False
    assert clean_report.compilers == []


def test_xerj_and_postman_removed_from_catalogs() -> None:
    assert "xerj" not in CATALOGUED_CONNECTORS
    assert "postman" not in CATALOGUED_CONNECTORS
    assert "xerj" not in SUPPORTED_TOOLS
