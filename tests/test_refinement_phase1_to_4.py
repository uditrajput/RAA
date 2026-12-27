"""Regression tests for RAA Tool Refinement Matrix (Phase 1-4)."""

from __future__ import annotations

import re
from pathlib import Path

import pytest

from raa.errors import EngineUnavailableError
from raa.services.android.adb import AdbService
from raa.services.android.rasp_bypass import generate_rasp_bypass
from raa.services.api.ip_rotator import create_rotating_proxy_session
from raa.services.security.taint_engine import analyze_dalvik_taint
from raa.services.source.wasm_decompiler import decompile_wasm
from raa.tools import build_registry
from raa.version import PLANNED_TOOL_COUNT


def test_adb_require_live_and_execution_state() -> None:
    adb = AdbService(adb_path="nonexistent_adb_binary_xyz")
    assert adb.execution_state() == "dry_run_simulated"
    with pytest.raises(EngineUnavailableError):
        adb.shell("id", require_live=True)
    with pytest.raises(EngineUnavailableError):
        adb.push("a.txt", "/sdcard/a.txt", require_live=True)


def test_rasp_and_ip_rotator_report_dry_run_execution_state() -> None:
    rasp = generate_rasp_bypass(target_package="com.example.app", auto_inject=False)
    assert rasp["execution_state"] == "dry_run_template"

    rot = create_rotating_proxy_session(target_url="https://api.example.org")
    assert rot["execution_state"] == "dry_run_template"
    assert rot["live_deployed"] is False


def test_wasm_decompiler_rejects_empty_input_honestly() -> None:
    res = decompile_wasm(b"")
    assert res["is_valid_wasm"] is False
    assert res["execution_state"] == "invalid_or_empty"


def test_taint_engine_exported_component_correlation() -> None:
    methods = [
        {
            "class_name": "Lcom/example/DeepLinkActivity;",
            "method_name": "onCreate()V",
            "body": "val u = getIntent().getDataString(); webView.loadUrl(u);",
        }
    ]
    res = analyze_dalvik_taint(
        methods=methods,
        exported_components=["com.example.DeepLinkActivity"],
    )
    assert res["finding_count"] >= 1
    assert res["findings"][0]["exported_surface_reachable"] is True
    assert res["findings"][0]["confidence"] == "observed"


def test_registry_and_cli_docs_drift_gate() -> None:
    reg = build_registry()
    assert len(reg.all()) == PLANNED_TOOL_COUNT == 392
    cli_src = Path("src/raa/cli/main.py").read_text(encoding="utf-8")
    cli_count = len(re.findall(r"@\w+\.command\(", cli_src))
    assert cli_count >= 338


def test_apkleaks_and_ax_pruner_refinements() -> None:
    from raa.services.ax_tree_pruner import prune_ax_tree
    from raa.services.security.apkleaks_scanner import scan_apkleaks_secrets

    res = scan_apkleaks_secrets(content_strings=["AKIAIOSFODNN7EXAMPLE"])
    assert res["secrets_found_count"] >= 1
    assert "AKIAIOSFODNN7EXAMPLE" not in str(res["secrets"])

    ax = prune_ax_tree(
        hierarchy_xml='<hierarchy><node class="android.widget.Button" text="Pay" clickable="true" bounds="[0,0][100,40]" /></hierarchy>'
    )
    assert ax["interactive_elements"][0]["handle"] == "@e1"


def test_wireless_gateway_real_socket_and_missing_apk_guard(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import contextlib
    import socket

    from raa.errors import InvalidArgumentsError
    from raa.services.mcp_mesh import CATALOGUED_CONNECTORS
    from raa.services.wireless_gateway import WirelessGatewayService

    wg = WirelessGatewayService(tmp_path)
    with pytest.raises(InvalidArgumentsError):
        wg.push_apk_resilient(str(tmp_path / "does_not_exist.apk"))

    monkeypatch.setattr(socket, "create_connection", lambda *_a, **_kw: contextlib.nullcontext())
    open_res = wg.check_port_closed("127.0.0.1", port=5555)
    assert open_res["is_closed"] is False
    assert open_res["security_state"] == "exposed"

    def _raise_refused(*_a: object, **_kw: object) -> None:
        raise ConnectionRefusedError("refused")

    monkeypatch.setattr(socket, "create_connection", _raise_refused)
    closed_res = wg.check_port_closed("127.0.0.1", port=5555)
    assert closed_res["is_closed"] is True
    assert closed_res["security_state"] == "safe"

    for removed in ("filesystem", "memory", "android-tv", "cleanyourtv", "rea"):
        assert removed not in CATALOGUED_CONNECTORS
