"""Phase 13H Integration & Unit Tests.

Covers:
- Flutter Dart AOT Snapshot & BoringSSL TLS Pinning Reverser:
  - flutter_dart_snapshot_inspect
  - flutter_ssl_pinning_bypass_gen
  - flutter_engine_proxy_patch
- React Native Hermes Bytecode (.hbc) Decompiler & String Harvester:
  - rn_hermes_bundle_extract
  - rn_hermes_decompile
- Ultra-Low-Latency Scrcpy Fast Input Injection & Screen Streamer:
  - dyn_scrcpy_inject_fast
  - dyn_scrcpy_frame_capture
- Deterministic Mobile State Verification & Agent Simulation:
  - dyn_gui_state_verify
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from typer.testing import CliRunner

from raa.cli.main import app
from raa.runtime import Runtime
from raa.services.android.scrcpy_fast import capture_scrcpy_frame, inject_scrcpy_fast_action
from raa.services.android.state_verifier import verify_gui_state
from raa.services.framework_adapters.flutter_reverser import (
    generate_flutter_ssl_bypass,
    inspect_dart_snapshot,
    patch_flutter_engine_proxy,
)
from raa.services.framework_adapters.hermes_reverser import (
    decompile_hermes_bytecode,
    extract_hermes_bundle,
)

runner = CliRunner()


# =====================================================================
# Unit Tests: Service Layer
# =====================================================================


def test_service_flutter_reverser(tmp_path: Path) -> None:
    # 1. Dart snapshot inspect — honest empty result when no snapshot supplied
    empty_snap = inspect_dart_snapshot(architecture="arm64")
    assert empty_snap["snapshot_magic_valid"] is False
    assert empty_snap["status"] == "missing_input"

    # Real Dart AOT snapshot bytes with magic, Dart identifier, and endpoint URL
    dart_blob = (
        b"\xf5\xf5\xdc\xdc"
        + b"\x00" * 16
        + b"package:real_app/services/auth_service.dart\x00"
        + b"https://api.real-app.internal/v1/login\x00"
    )
    snapshot = inspect_dart_snapshot(snapshot_bytes_or_path=dart_blob, architecture="arm64")
    assert snapshot["snapshot_magic_valid"] is True
    assert snapshot["architecture"] == "arm64"
    assert snapshot["class_count"] == 1
    assert snapshot["api_endpoints_count"] == 1

    # 2. SSL pinning bypass generator — dynamic script without binary, offset with binary
    arm64_bypass = generate_flutter_ssl_bypass(architecture="arm64")
    assert arm64_bypass["architecture"] == "arm64"
    assert arm64_bypass["target_symbol"] == "session_verify_cert_chain"
    assert arm64_bypass["target_offset"] is None
    assert "mov x0, #1; ret" in arm64_bypass["patch_disassembly"]
    assert "enumerateSymbols" in arm64_bypass["frida_script"]

    libflutter = tmp_path / "libflutter.so"
    libflutter.write_bytes(b"\x7fELF" + b"\x00" * 32 + b"session_verify_cert_chain\x00")
    located = generate_flutter_ssl_bypass(architecture="arm64", libflutter_path=str(libflutter))
    assert located["status"] == "offset_found"
    assert located["target_offset"] == hex(36)
    assert "Interceptor.replace" in located["frida_script"]

    x86_bypass = generate_flutter_ssl_bypass(architecture="x86_64")
    assert "mov rax, 1; ret" in x86_bypass["patch_disassembly"]

    # 3. Engine proxy patch — honest missing_input without file, real patch with file
    missing_patch = patch_flutter_engine_proxy(proxy_host="192.168.1.100", proxy_port=8888)
    assert missing_patch["status"] == "missing_input"

    out_so = tmp_path / "libflutter_patched.so"
    patched = patch_flutter_engine_proxy(
        libflutter_path=libflutter,
        proxy_host="192.168.1.100",
        proxy_port=8888,
        output_path=out_so,
    )
    assert patched["status"] == "patched"
    assert patched["proxy_endpoint"] == "192.168.1.100:8888"
    assert out_so.is_file()
    assert "http" in patched["rerouted_protocols"]


def test_service_hermes_reverser() -> None:
    # 1. Hermes bundle extraction — honest not_found without input, real parse with magic
    empty_info = extract_hermes_bundle()
    assert empty_info["is_hermes_bytecode"] is False
    assert empty_info["format"] == "not_found"

    import struct

    hbc_bytes = b"\xc6\x1f\xbc\x03" + struct.pack("<III", 96, 42, 128)
    bundle_info = extract_hermes_bundle(bundle_bytes=hbc_bytes)
    assert bundle_info["is_hermes_bytecode"] is True
    assert bundle_info["format"] == "HBC"
    assert bundle_info["bytecode_version"] == 96
    assert bundle_info["function_count"] == 42

    # 2. Hermes decompilation — never fabricates fake API keys when no bundle supplied
    decomp = decompile_hermes_bytecode(extract_secrets=True)
    assert decomp["status"] == "missing_input"
    assert decomp["secrets_harvested"] == []
    assert decomp["string_table"] == []


def test_service_scrcpy_fast() -> None:
    # 1. Fast action packet encoding (never claims injected without a live socket)
    touch_res = inject_scrcpy_fast_action(
        action_type="touch",
        x=500,
        y=1000,
        action="down",
    )
    assert touch_res["status"] == "payload_encoded"
    assert touch_res["executed"] is False
    assert touch_res["action_type"] == "touch"
    assert touch_res["target_coordinates"] == {"x": 500, "y": 1000}
    assert touch_res["binary_wire_hex"].startswith("0200")

    # Keycode packet encoding
    key_res = inject_scrcpy_fast_action(action_type="keycode", keycode=4)
    assert key_res["status"] == "payload_encoded"
    assert key_res["scrcpy_control_msg_type"] == 0

    # 2. Frame capture — honest no_active_stream without a live stream
    frame = capture_scrcpy_frame(width=1080, height=2400)
    assert frame["status"] == "no_active_stream"
    assert frame["resolution"] == "1080x2400"
    assert frame["fps"] == 0
    assert "SurfaceControl" in frame["frame_source"]


def test_service_state_verifier() -> None:
    curr = {
        "activity": "LoginActivity",
        "visible_elements": ["btn_submit", "txt_user", "txt_pass"],
        "screen_title": "Login",
    }
    exp = {
        "activity": "LoginActivity",
        "visible_elements": ["btn_submit", "txt_user", "txt_pass"],
        "screen_title": "Login",
    }
    res = verify_gui_state(current_state=curr, expected_state=exp, match_tolerance=0.9)
    assert res["verified"] is True
    assert res["parity_score"] == 1.0
    assert res["activity_matches"] is True
    assert res["title_matches"] is True
    assert res["missing_elements"] == []

    # Mismatch test
    curr_diff = {
        "activity": "HomeActivity",
        "visible_elements": ["btn_logout"],
        "screen_title": "Home",
    }
    res_diff = verify_gui_state(current_state=curr_diff, expected_state=exp, match_tolerance=0.9)
    assert res_diff["verified"] is False
    assert res_diff["parity_score"] < 0.5
    assert len(res_diff["missing_elements"]) > 0


# =====================================================================
# Integration Tests: Runtime Invocations & Profile Checks
# =====================================================================


@pytest.mark.asyncio
async def test_phase13h_runtime_tools(runtime: Runtime) -> None:
    # 1. flutter_dart_snapshot_inspect
    r1 = await runtime.invoke("flutter_dart_snapshot_inspect", {"architecture": "arm64"})
    assert r1.data["snapshot_magic_valid"] is False
    assert r1.data["status"] == "missing_input"

    # 2. flutter_ssl_pinning_bypass_gen
    r2 = await runtime.invoke("flutter_ssl_pinning_bypass_gen", {"architecture": "arm64"})
    assert r2.data["target_symbol"] == "session_verify_cert_chain"

    # 3. flutter_engine_proxy_patch
    r3 = await runtime.invoke(
        "flutter_engine_proxy_patch",
        {"proxy_host": "127.0.0.1", "proxy_port": 8080},
    )
    assert r3.data["status"] == "missing_input"
    assert r3.data["proxy_endpoint"] == "127.0.0.1:8080"

    # 4. rn_hermes_bundle_extract
    r4 = await runtime.invoke("rn_hermes_bundle_extract", {})
    assert r4.data["is_hermes_bytecode"] is False
    assert r4.data["format"] == "not_found"

    # 6. dyn_scrcpy_inject_fast
    r6 = await runtime.invoke(
        "dyn_scrcpy_inject_fast",
        {"action_type": "touch", "x": 540, "y": 1200, "action": "down"},
        profile="dynamic",
    )
    assert r6.data["status"] == "payload_encoded"
    assert r6.data["executed"] is False

    # 7. dyn_scrcpy_frame_capture
    r7 = await runtime.invoke(
        "dyn_scrcpy_frame_capture",
        {"width": 1080, "height": 2400},
        profile="dynamic",
    )
    assert r7.data["status"] == "no_active_stream"

    # 8. dyn_gui_state_verify (honestly False when no states supplied)
    r8 = await runtime.invoke(
        "dyn_gui_state_verify",
        {"match_tolerance": 0.8},
        profile="dynamic",
    )
    assert r8.data["verified"] is False


@pytest.mark.asyncio
async def test_phase13h_profile_target_counts(runtime: Runtime) -> None:
    caps = await runtime.invoke("capabilities_get", {})
    data = caps.data

    assert data["implemented_tools"] >= 210
    assert data["planned_tools"] >= 210

    profiles = data["profiles"]
    assert profiles["minimal"] == 12
    assert profiles["core"] >= 119
    assert profiles["dynamic"] >= 150
    assert profiles["api"] >= 139
    assert profiles["ui"] >= 138
    assert profiles["admin"] >= 18
    assert profiles["full"] >= 210


# =====================================================================
# CLI Tests: Subcommand Execution
# =====================================================================


def test_cli_flutter_commands(tmp_path: Path) -> None:
    # flutter snapshot
    r1 = runner.invoke(
        app,
        ["--workspace", str(tmp_path), "--json", "flutter", "snapshot", "--arch", "arm64"],
    )
    assert r1.exit_code == 0
    p1 = json.loads(r1.stdout)
    assert p1["data"]["snapshot_magic_valid"] is False

    # flutter ssl-bypass
    r2 = runner.invoke(
        app,
        ["--workspace", str(tmp_path), "--json", "flutter", "ssl-bypass", "--arch", "arm64"],
    )
    assert r2.exit_code == 0
    p2 = json.loads(r2.stdout)
    assert p2["data"]["target_symbol"] == "session_verify_cert_chain"

    # flutter proxy-patch
    r3 = runner.invoke(
        app,
        [
            "--workspace",
            str(tmp_path),
            "--json",
            "flutter",
            "proxy-patch",
            "--host",
            "10.0.2.2",
            "--port",
            "8888",
        ],
    )
    assert r3.exit_code == 0
    p3 = json.loads(r3.stdout)
    assert p3["data"]["proxy_endpoint"] == "10.0.2.2:8888"


def test_cli_react_native_commands(tmp_path: Path) -> None:
    # hermes-extract
    r1 = runner.invoke(
        app,
        ["--workspace", str(tmp_path), "--json", "react-native", "hermes-extract"],
    )
    assert r1.exit_code == 0
    p1 = json.loads(r1.stdout)
    assert p1["data"]["is_hermes_bytecode"] is False


def test_cli_dynamic_commands(tmp_path: Path) -> None:
    # scrcpy-inject
    r1 = runner.invoke(
        app,
        [
            "--workspace",
            str(tmp_path),
            "--profile",
            "dynamic",
            "--json",
            "dynamic",
            "scrcpy-inject",
            "-x",
            "540",
            "-y",
            "1200",
        ],
    )
    assert r1.exit_code == 0
    p1 = json.loads(r1.stdout)
    assert p1["data"]["status"] == "payload_encoded"

    # scrcpy-frame
    r2 = runner.invoke(
        app,
        [
            "--workspace",
            str(tmp_path),
            "--profile",
            "dynamic",
            "--json",
            "dynamic",
            "scrcpy-frame",
            "-w",
            "1080",
            "-h",
            "2400",
        ],
    )
    assert r2.exit_code == 0
    p2 = json.loads(r2.stdout)
    assert p2["data"]["status"] == "no_active_stream"

    # state-verify
    r3 = runner.invoke(
        app,
        [
            "--workspace",
            str(tmp_path),
            "--profile",
            "dynamic",
            "--json",
            "dynamic",
            "state-verify",
            "--action",
            "tap_login",
        ],
    )
    assert r3.exit_code == 0
    p3 = json.loads(r3.stdout)
    assert p3["data"]["verified"] is False
