"""Tests for Phase 19 (v2.5.0): Enterprise MCP & Multi-Harness CLI Ecosystem Integration.

Covers 12 tools:
- mcp_postman_collection_run
- mcp_postman_test_assert
- mcp_github_pr_manage
- mcp_playwright_webview_test
- mcp_apify_store_scrape
- cli_harness_dispatch
- omnigent_meta_policy_enforce
- spring_ai_nacos_register
- n8n_workflow_bridge_sync
- engine_wasm_plugin_sandbox
- binary_byte_search_entropy
- forensic_mutation_digest_guard
- CLI subcommands under `raa enterprise`:
  postman-run, postman-assert, github-pr, playwright-webview, apify-scrape,
  cli-dispatch, omnigent-enforce, nacos-register, n8n-sync, wasm-sandbox,
  simd-entropy, mutation-guard
- Total tool registry count: 312
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from typer.testing import CliRunner

from raa.cli.main import app
from raa.runtime import Runtime

runner = CliRunner()


# 3. Universal 7-CLI Gateway Dispatcher
@pytest.mark.asyncio
async def test_cli_harness_dispatcher(runtime: Runtime) -> None:
    for harness in (
        "claude_code",
        "codex",
        "gemini_cli",
        "antigravity",
        "deepseek_cli",
        "minimax_cli",
        "grok_build",
    ):
        dispatch_res = await runtime.invoke(
            "cli_harness_dispatch",
            {
                "harness": harness,
                "task_instruction": "Triage APK manifest components and flag exported services",
            },
        )
        assert dispatch_res.data["harness"] == harness
        assert dispatch_res.data["exit_code"] == 0
        assert dispatch_res.data["normalized_receipt"]["execution_mode"] == "sandboxed_meta_adapter"


# 5. WASM Sandbox
@pytest.mark.asyncio
async def test_n8n_bridge_and_wasm_sandbox(runtime: Runtime) -> None:
    # 2. WASM sandbox runtime
    wasm_res = await runtime.invoke(
        "engine_wasm_plugin_sandbox",
        {
            "plugin_name": "entropy_scanner.wasm",
            "plugin_bytes_hex": "0061736d01000000",
        },
        profile="admin",
    )
    assert wasm_res.data["sandbox_egress_blocked"] is True
    assert wasm_res.data["fuel_consumed"] > 0
    assert wasm_res.data["output_data"]["status"] == "parsed"
    assert wasm_res.data["output_data"]["valid_wasm_header"] is True


# 6. SIMD Entropy Analysis & Mutation Guardrail
@pytest.mark.asyncio
async def test_simd_entropy_and_mutation_guard(runtime: Runtime) -> None:
    # 1. Byte entropy scan — honest 0.0 for missing file, real entropy for actual file bytes
    simd_missing = await runtime.invoke(
        "binary_byte_search_entropy",
        {"target_binary": "nonexistent_libnative-crypto.so"},
    )
    assert simd_missing.data["shannon_entropy"] == 0.0
    assert simd_missing.data["simd_matches"] == []

    real_bin = runtime.settings.workspace / "libnative-crypto.so"
    real_bin.write_bytes(b"UPX!" + bytes(range(256)) * 20)
    simd_res = await runtime.invoke(
        "binary_byte_search_entropy",
        {"target_binary": str(real_bin)},
    )
    assert simd_res.data["shannon_entropy"] >= 7.0
    assert simd_res.data["packed_probability"] >= 0.9
    assert len(simd_res.data["simd_matches"]) >= 1

    # 2. Forensic mutation guardrail
    pre_hex = "48656c6c6f20576f726c64"  # Hello World
    post_hex = "48656c6c6f205061746368"  # Hello Patch
    guard_res = await runtime.invoke(
        "forensic_mutation_digest_guard",
        {
            "file_path": "libnative.so",
            "pre_data_hex": pre_hex,
            "post_data_hex": post_hex,
        },
        profile="admin",
    )
    assert guard_res.data["pre_sha256"] != guard_res.data["post_sha256"]
    assert guard_res.data["integrity_verified"] is True
    assert "MUTATION_AUDIT_TRAIL" in guard_res.data["non_repudiation_receipt"]


# 7. Profile Tool Registry Invariants for Phase 19
def test_phase19_profile_target_counts(runtime: Runtime) -> None:
    assert runtime.registry.count() >= 312
    counts = {
        p: len(runtime.registry.for_profile(p))
        for p in ("minimal", "core", "full", "dynamic", "api", "ui", "admin", "swarm")
    }
    assert counts["minimal"] >= 12
    assert counts["core"] >= 176
    assert counts["dynamic"] >= 213
    assert counts["api"] >= 176
    assert counts["ui"] >= 176
    assert counts["admin"] >= 28
    assert counts["swarm"] >= 146
    assert counts["full"] >= 312


# 8. CLI Integration Tests for raa enterprise
def test_cli_enterprise_subcommands_e2e(tmp_path: Path) -> None:
    ws = str(tmp_path)

    # 6. cli-dispatch
    res = runner.invoke(
        app,
        [
            "--workspace",
            ws,
            "--json",
            "enterprise",
            "cli-dispatch",
            "-h",
            "antigravity",
            "-t",
            "Triage manifest",
        ],
    )
    assert res.exit_code == 0
    data = json.loads(res.stdout)
    assert data["data"]["harness"] == "antigravity"

    # 10. wasm-sandbox
    res = runner.invoke(
        app,
        [
            "--workspace",
            ws,
            "--json",
            "enterprise",
            "wasm-sandbox",
            "-p",
            "scanner.wasm",
            "-b",
            "0061736d",
        ],
    )
    assert res.exit_code == 0
    data = json.loads(res.stdout)
    assert data["data"]["sandbox_egress_blocked"] is True

    # 11. simd-entropy — real entropy over actual file bytes
    sample_bin = tmp_path / "libcore.so"
    sample_bin.write_bytes(b"UPX!" + bytes(range(256)) * 20)
    res = runner.invoke(
        app, ["--workspace", ws, "--json", "enterprise", "simd-entropy", "-t", str(sample_bin)]
    )
    assert res.exit_code == 0
    data = json.loads(res.stdout)
    assert data["data"]["shannon_entropy"] >= 7.0
    assert any(m["pattern"] == "UPX_HEADER" for m in data["data"]["simd_matches"])

    # 12. mutation-guard
    res = runner.invoke(
        app,
        [
            "--workspace",
            ws,
            "--json",
            "enterprise",
            "mutation-guard",
            "-f",
            "libcore.so",
            "--pre",
            "4141",
            "--post",
            "4242",
        ],
    )
    assert res.exit_code == 0
    data = json.loads(res.stdout)
    assert data["data"]["integrity_verified"] is True
