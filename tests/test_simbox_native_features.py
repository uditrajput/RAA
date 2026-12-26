"""Tests, CLI verification, and security audit for simbox-inspired native RAA features."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from typer.testing import CliRunner

from raa.cli.main import app
from raa.config import Settings
from raa.errors import InvalidArgumentsError, InvalidArtifactError, PolicyDeniedError
from raa.policy.scopes import EXPORT_WRITE, PROJECT_READ, STATIC_READ
from raa.runtime import Runtime
from raa.services.host_doctor import inspect_host_capabilities
from raa.services.trace_bundle import export_trace_bundle, verify_trace_bundle
from raa.services.ui_snapshot import build_compact_ui_snapshot, resolve_element_handle


def test_compact_ui_snapshot_xml_and_json_and_xxe_guard() -> None:
    xml = (
        "<hierarchy>"
        '<node class="android.widget.FrameLayout" bounds="[0,0][1080,2400]" clickable="false" />'
        '<node class="android.widget.EditText" resource-id="com.app:id/email" text="user@test.com" '
        'editable="true" clickable="true" bounds="[100,400][980,520]" />'
        '<node class="android.widget.Button" resource-id="com.app:id/login_btn" text="Sign In" '
        'clickable="true" bounds="[100,600][980,720]" />'
        "</hierarchy>"
    )
    snap = build_compact_ui_snapshot(hierarchy_xml=xml)
    assert snap["element_count"] == 2
    assert "@e1 [EditText]" in snap["snapshot_text"]
    assert "@e2 [Button]" in snap["snapshot_text"]
    resolved = resolve_element_handle(handle="e2", handles=snap["handles"])
    assert resolved["center"] == [540, 660]

    # iOS/SwiftUI JSON tree support
    ios_tree = {
        "type": "Window",
        "children": [
            {
                "type": "Button",
                "label": "Continue",
                "identifier": "continueBtn",
                "enabled": True,
                "frame": {"x": 20, "y": 500, "width": 300, "height": 44},
            }
        ],
    }
    ios_snap = build_compact_ui_snapshot(ui_tree_json=ios_tree)
    assert ios_snap["element_count"] == 1
    assert ios_snap["handles"]["@e1"]["center"] == [170, 522]

    # Security audit: reject XML DOCTYPE/ENTITY (XXE mitigation)
    with pytest.raises(InvalidArtifactError):
        build_compact_ui_snapshot(hierarchy_xml="<!DOCTYPE foo><hierarchy />")


def test_trace_bundle_export_verify_tamper_and_xss_escaping(tmp_path: Path) -> None:
    exported = export_trace_bundle(
        project={
            "id": "prj_1",
            "name": '<script>alert("xss")</script>',
            "scopes": ["project.read"],
        },
        artifacts=[{"id": "art_1", "filename": "app.apk", "sha256": "a" * 64, "kind": "apk"}],
        evidence=[
            {
                "id": "ev_1",
                "kind": "taint",
                "source_tool": "sec_dalvik_taint_analyze",
                "summary": "<img src=x onerror=alert(1)>",
                "authority": "shipped_artifact",
                "confidence": "observed",
            }
        ],
        output_dir=tmp_path,
        bundle_name="audit.raatrace",
        include_html=True,
    )
    bundle_path = Path(exported["bundle_path"])
    html_path = Path(exported["html_report_path"])
    assert bundle_path.is_file()
    assert html_path.is_file()

    # Security audit: raw <script> / <img must be HTML-escaped
    html_text = html_path.read_text(encoding="utf-8")
    assert "<script>" not in html_text
    assert "&lt;script&gt;" in html_text
    assert "<img src=x" not in html_text

    verified = verify_trace_bundle(bundle_path)
    assert verified["valid"] is True
    assert verified["tampered"] is False

    # Tampering with bundle body must fail seal verification
    data = json.loads(bundle_path.read_text(encoding="utf-8"))
    data["body"]["project"]["name"] = "TamperedName"
    bundle_path.write_text(json.dumps(data), encoding="utf-8")
    tampered = verify_trace_bundle(bundle_path)
    assert tampered["valid"] is False
    assert tampered["tampered"] is True

    # Path traversal in bundle_name must be rejected
    with pytest.raises(InvalidArgumentsError):
        export_trace_bundle(
            project={"id": "prj_1", "name": "Test"},
            artifacts=[],
            evidence=[],
            output_dir=tmp_path,
            bundle_name="../escape",
        )


def test_host_doctor_report(tmp_path: Path) -> None:
    report = inspect_host_capabilities(tmp_path)
    assert report["core_ready"] is True
    assert report["workspace_free_gb"] >= 0.25
    assert isinstance(report["checks"], list) and len(report["checks"]) >= 4


@pytest.mark.asyncio
async def test_simbox_features_mcp_runtime(tmp_path: Path) -> None:
    settings = Settings(
        workspace_root=tmp_path,
        db_path=tmp_path / "raa.db",
        allowed_input_roots=[str(tmp_path)],
    )
    runtime = Runtime(settings=settings)
    try:
        proj = runtime.projects.create(
            name="SimboxNative",
            scopes=[PROJECT_READ, STATIC_READ, EXPORT_WRITE],
        )

        ui_out = await runtime.invoke(
            "ui_compact_snapshot",
            {
                "project_id": proj.id,
                "hierarchy_xml": '<hierarchy><node class="android.widget.Button" text="Go" clickable="true" bounds="[0,0][100,50]" /></hierarchy>',
                "resolve_handle": "@e1",
            },
            profile="ui",
        )
        assert ui_out.data["resolved"]["center"] == [50, 25]

        exp_out = await runtime.invoke(
            "evidence_trace_bundle_export",
            {"project_id": proj.id, "bundle_name": "mcp.raatrace"},
            profile="core",
        )
        assert Path(exp_out.data["bundle_path"]).is_file()

        ver_out = await runtime.invoke(
            "evidence_trace_bundle_verify",
            {"project_id": proj.id, "bundle_path": exp_out.data["bundle_path"]},
            profile="core",
        )
        assert ver_out.data["valid"] is True

        doc_out = await runtime.invoke(
            "platform_host_doctor",
            {"project_id": proj.id},
            profile="core",
        )
        assert doc_out.data["core_ready"] is True

        # Security audit: export outside workspace must be denied
        with pytest.raises(PolicyDeniedError):
            await runtime.invoke(
                "evidence_trace_bundle_export",
                {"project_id": proj.id, "output_dir": "C:/Windows/Temp"},
                profile="core",
            )
    finally:
        await runtime.aclose()


def test_simbox_features_cli(tmp_path: Path) -> None:
    xml_file = tmp_path / "screen.xml"
    xml_file.write_text(
        '<hierarchy><node class="android.widget.Button" text="OK" clickable="true" bounds="[10,10][110,60]" /></hierarchy>',
        encoding="utf-8",
    )

    runner = CliRunner()
    ws_args = ["--workspace", str(tmp_path), "--json"]

    r_proj = runner.invoke(app, [*ws_args, "project", "create", "SimboxCLI"])
    assert r_proj.exit_code == 0, r_proj.output
    proj_json = json.loads(r_proj.stdout)
    pid = proj_json.get("id") or proj_json["data"]["id"]

    r_ui = runner.invoke(app, [*ws_args, "ui-compact-snapshot", str(xml_file), "--project", pid])
    assert r_ui.exit_code == 0, r_ui.output
    ui_data = json.loads(r_ui.stdout).get("data") or json.loads(r_ui.stdout)
    assert ui_data["element_count"] == 1

    r_exp = runner.invoke(app, [*ws_args, "trace-export", pid, "--name", "cli.raatrace"])
    assert r_exp.exit_code == 0, r_exp.output
    exp_data = json.loads(r_exp.stdout).get("data") or json.loads(r_exp.stdout)

    r_ver = runner.invoke(
        app, [*ws_args, "trace-verify", exp_data["bundle_path"], "--project", pid]
    )
    assert r_ver.exit_code == 0, r_ver.output
    ver_data = json.loads(r_ver.stdout).get("data") or json.loads(r_ver.stdout)
    assert ver_data["valid"] is True

    r_doc = runner.invoke(app, [*ws_args, "host-doctor", "--project", pid])
    assert r_doc.exit_code == 0, r_doc.output
    doc_data = json.loads(r_doc.stdout).get("data") or json.loads(r_doc.stdout)
    assert doc_data["core_ready"] is True
