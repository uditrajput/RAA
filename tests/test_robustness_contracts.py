"""Regression tests for MCP tool contracts, path containment, error wrapping, and robustness."""

from __future__ import annotations

import tempfile
from pathlib import Path

import pytest

from raa.config import Settings
from raa.errors import InvalidArgumentsError, NotFoundError, PolicyDeniedError, RAAError
from raa.registry.models import ToolInput
from raa.runtime import Runtime
from raa.services.tool_manager import ToolManagerService
from tests.conftest import make_apk


def test_all_registered_tools_inherit_tool_input(runtime: Runtime) -> None:
    non_conforming = [
        spec.name
        for spec in runtime.registry.all()
        if not issubclass(spec.input_model, ToolInput)
    ]
    assert non_conforming == []


@pytest.mark.asyncio
async def test_unknown_tool_arguments_rejected_with_invalid_arguments(runtime: Runtime) -> None:
    with pytest.raises(InvalidArgumentsError):
        await runtime.invoke("tool_manager_list", {"unexpected_extra_field": True})


@pytest.mark.asyncio
async def test_required_project_tools_enforce_policy_scopes(runtime: Runtime) -> None:
    proj = await runtime.invoke(
        "project_create",
        {"name": "Restricted", "scopes": ["project.write"]},
    )
    project_id = proj.data["id"]

    with pytest.raises(PolicyDeniedError):
        await runtime.invoke(
            "stitch_ui_modernize",
            {
                "project_id": project_id,
                "layout_xml": "<LinearLayout/>",
                "target_framework": "jetpack_compose",
            },
        )


@pytest.mark.asyncio
async def test_platform_and_unpacking_paths_enforce_root_containment(tmp_path: Path) -> None:
    allowed_dir = tmp_path / "allowed"
    allowed_dir.mkdir()
    outside_dir = tmp_path / "outside"
    outside_dir.mkdir()

    scoped_runtime = Runtime(
        Settings(workspace=allowed_dir / "ws", allowed_input_roots=(allowed_dir,))
    )
    with tempfile.NamedTemporaryFile(suffix=".ipa", delete=False) as tf:
        outside_path = Path(tf.name)
    try:
        with pytest.raises(PolicyDeniedError):
            await scoped_runtime.invoke("ios_ipa_inspect", {"ipa_path": str(outside_path)})

        proj = await scoped_runtime.invoke("project_create", {"name": "UnpackScope"})
        project_id = proj.data["id"]
        apk = make_apk(allowed_dir / "sample.apk")
        await scoped_runtime.invoke(
            "artifact_ingest", {"project_id": project_id, "path": str(apk)}
        )

        with pytest.raises(PolicyDeniedError):
            await scoped_runtime.invoke(
                "unpack_extract",
                {"project_id": project_id, "output_dir": str(outside_dir / "escape_dir")},
            )
    finally:
        outside_path.unlink(missing_ok=True)
        await scoped_runtime.aclose()


@pytest.mark.asyncio
async def test_service_boundaries_raise_structured_raa_errors(
    runtime: Runtime, tmp_path: Path
) -> None:
    bad_bundle = tmp_path / "not_a_bundle.apk"
    bad_bundle.write_bytes(b"PK\x03\x04invalid")
    with pytest.raises(RAAError):
        await runtime.invoke(
            "admin_backup_restore",
            {"bundle_path": str(bad_bundle)},
            profile="full",
        )

    with pytest.raises(InvalidArgumentsError):
        await runtime.invoke(
            "forensic_mutation_digest_guard",
            {
                "file_path": "lib/arm64-v8a/libtest.so",
                "pre_data_hex": "ZZZZ",
                "post_data_hex": "00",
            },
            profile="full",
        )

    with pytest.raises(InvalidArgumentsError):
        await runtime.invoke("warp_block_session_manage", {"action": "invalid_action"})

    with pytest.raises(NotFoundError):
        await runtime.invoke("skills_procedure_read", {"name": "missing_recipe"})

    with pytest.raises(InvalidArgumentsError):
        await runtime.invoke("tool_manager_verify", {"tool_name": "nonexistent_tool"})

    with pytest.raises(NotFoundError):
        await runtime.invoke("mcp_mesh_inspect", {"name": "nonexistent_server"})

    with pytest.raises(NotFoundError):
        await runtime.invoke(
            "vault_secret_inject",
            {"key_name": "missing_key", "target_template": "Bearer {{missing_key}}"},
        )

    with pytest.raises(InvalidArgumentsError):
        await runtime.invoke(
            "device_list",
            {"device_type": "invalid_type"},
            profile="dynamic",
        )


def test_tool_manager_auto_path_normalizes_and_validates(tmp_path: Path) -> None:
    tm = ToolManagerService(tmp_path)
    tm.download_tool("jadx")
    res = tm.auto_path("JADX")
    assert res["status"] == "success"
    with pytest.raises(ValueError, match="Unknown tool"):
        tm.auto_path("unknown_engine")


@pytest.mark.asyncio
async def test_additional_service_boundaries_and_output_path_guards(
    runtime: Runtime, tmp_path: Path
) -> None:
    with pytest.raises(InvalidArgumentsError):
        await runtime.invoke(
            "channel_message_dispatch",
            {"channel": "irc", "recipient": "user1", "text": "hello"},
        )

    with pytest.raises(InvalidArgumentsError):
        await runtime.invoke(
            "channel_intensity_configure",
            {"mode": "invalid_mode"},
        )

    with pytest.raises(InvalidArgumentsError):
        await runtime.invoke(
            "dyn_httptoolkit_vpn_intercept",
            {"action": "inject_ca"},
            profile="dynamic",
        )

    with pytest.raises(NotFoundError):
        await runtime.invoke(
            "sec_rasp_signature_scan",
            {"target_path": str(tmp_path / "does_not_exist.apk")},
        )

    proj = await runtime.invoke(
        "project_create",
        {"name": "OutputGuard", "scopes": ["project.read", "project.write", "export.write"]},
    )
    project_id = proj.data["id"]

    with pytest.raises(PolicyDeniedError):
        await runtime.invoke(
            "admin_backup_create",
            {"project_id": project_id, "output_path": str(tmp_path / "escape_backup.tar.gz")},
            profile="full",
        )

    with pytest.raises(PolicyDeniedError):
        await runtime.invoke(
            "api_generate_client",
            {"project_id": project_id, "output_dir": str(tmp_path / "escape_client")},
            profile="api",
        )
