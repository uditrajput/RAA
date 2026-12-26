"""Integration tests for DeDex as RAA's core zero-config code decompiler."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from typer.testing import CliRunner

from raa.cli.main import app as cli_app
from raa.errors import EngineUnavailableError, InvalidArgumentsError, PolicyDeniedError
from raa.registry.models import ToolInput
from raa.runtime import Runtime
from tests.conftest import make_apk

runner = CliRunner()


def test_dedex_tools_registered_and_inherit_tool_input(runtime: Runtime) -> None:
    expected = {
        "dedex_status",
        "dedex_inspect_package",
        "dedex_search_classes",
        "dedex_decompile_class",
        "dedex_decompile_method",
        "dedex_verify_method",
        "dedex_emulate_decrypt",
        "dedex_jni_xrefs",
        "dedex_decompile_native",
        "dedex_analyze_billing",
        "dedex_decode_arsc",
        "dedex_inspect_hybrid",
        "dedex_agent_scan",
        "dedex_learn_rules",
        "dedex_export_project",
        "dedex_find_xrefs",
    }
    names = set(runtime.registry.names())
    assert expected.issubset(names)
    for name in expected:
        spec = runtime.registry.get(name)
        assert issubclass(spec.input_model, ToolInput)


@pytest.mark.asyncio
async def test_dedex_unavailable_raises_structured_engine_error(
    runtime: Runtime, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("raa.services.dedex_service._load_pyo3_dedex", lambda: None)
    monkeypatch.setattr("raa.services.dedex_service.shutil.which", lambda _cmd: None)

    st = await runtime.invoke("dedex_status", {})
    assert st.data["available"] is False
    assert st.data["mode"] == "unavailable"

    proj = await runtime.invoke("project_create", {"name": "DeDex Unavailable"})
    pid = proj.data["id"]
    apk = make_apk(tmp_path / "unavail.apk")
    art = await runtime.invoke("artifact_ingest", {"project_id": pid, "path": str(apk)})
    aid = art.data["id"]

    with pytest.raises(EngineUnavailableError):
        await runtime.invoke("dedex_inspect_package", {"project_id": pid, "artifact_id": aid})


@pytest.mark.asyncio
async def test_dedex_core_decompiler_powers_source_tools_and_native_tools(
    runtime: Runtime, tmp_path: Path
) -> None:
    status_res = await runtime.invoke("dedex_status", {})
    if not status_res.data["available"]:
        pytest.skip("DeDex binary/PyO3 extension not installed in this environment")

    proj = await runtime.invoke("project_create", {"name": "DeDex Integration"})
    pid = proj.data["id"]
    apk = make_apk(tmp_path / "sample_dedex.apk")
    art = await runtime.invoke("artifact_ingest", {"project_id": pid, "path": str(apk)})
    aid = art.data["id"]

    job = await runtime.invoke("analysis_start", {"project_id": pid, "artifact_id": aid})
    job_id = job.data["id"]
    for _ in range(50):
        st = await runtime.invoke("analysis_get_status", {"project_id": pid, "job_id": job_id})
        if st.data["status"] in ("completed", "failed"):
            break

    # 1. Existing source_get_class uses DeDex natively without JADX
    cls_src = await runtime.invoke(
        "source_get_class",
        {
            "project_id": pid,
            "job_id": job_id,
            "class_name": "com.example.demo.MainActivity",
            "include_source": True,
        },
    )
    assert cls_src.data["source"]["engine"] == "dedex"
    assert cls_src.data["source"]["available"] is True

    # 2. Existing source_get_method uses DeDex natively
    m_src = await runtime.invoke(
        "source_get_method",
        {
            "project_id": pid,
            "job_id": job_id,
            "class_name": "com.example.demo.MainActivity",
            "method_name": "onCreate",
            "include_source": True,
        },
    )
    assert m_src.data["source"]["engine"] == "dedex"
    assert m_src.data["source"]["available"] is True

    # 3. Native DeDex MCP tools
    insp = await runtime.invoke("dedex_inspect_package", {"project_id": pid, "artifact_id": aid})
    assert insp.data["dex_count"] >= 1
    assert insp.evidence_ids

    search = await runtime.invoke(
        "dedex_search_classes", {"project_id": pid, "artifact_id": aid, "query": "MainActivity"}
    )
    assert any("MainActivity" in m for m in search.data["matches"])

    decomp = await runtime.invoke(
        "dedex_decompile_class",
        {"project_id": pid, "artifact_id": aid, "class_name": "com.example.demo.MainActivity"},
    )
    assert len(decomp.data["classes"]) >= 1

    # Missing class returns empty classes cleanly rather than crashing
    missing_cls = await runtime.invoke(
        "dedex_decompile_class",
        {"project_id": pid, "artifact_id": aid, "class_name": "com.example.DoesNotExist"},
    )
    assert missing_cls.data["classes"] == []

    verify = await runtime.invoke(
        "dedex_verify_method",
        {
            "project_id": pid,
            "artifact_id": aid,
            "class_name": "com.example.demo.MainActivity",
            "method_name": "onCreate",
        },
    )
    assert len(verify.data["classes"]) >= 1

    jni = await runtime.invoke("dedex_jni_xrefs", {"project_id": pid, "artifact_id": aid})
    assert "xrefs" in jni.data

    billing = await runtime.invoke("dedex_analyze_billing", {"project_id": pid, "artifact_id": aid})
    assert isinstance(billing.data, dict)

    hybrid = await runtime.invoke("dedex_inspect_hybrid", {"project_id": pid, "artifact_id": aid})
    assert isinstance(hybrid.data, dict)

    agent = await runtime.invoke("dedex_agent_scan", {"project_id": pid, "artifact_id": aid})
    assert agent.data["total_methods"] >= 1

    learn = await runtime.invoke("dedex_learn_rules", {})
    assert "rules_count" in learn.data

    xrefs = await runtime.invoke(
        "dedex_find_xrefs",
        {"project_id": pid, "artifact_id": aid, "query": "MainActivity"},
    )
    assert isinstance(xrefs.data, dict)


@pytest.mark.asyncio
async def test_dedex_policy_and_path_guards(runtime: Runtime, tmp_path: Path) -> None:
    with pytest.raises(InvalidArgumentsError):
        await runtime.invoke("dedex_status", {"extra_arg": 1})

    proj = await runtime.invoke(
        "project_create",
        {"name": "Restricted", "scopes": ["project.read", "project.write", "static.read"]},
    )
    pid = proj.data["id"]
    apk = make_apk(tmp_path / "restricted.apk")
    await runtime.invoke("artifact_ingest", {"project_id": pid, "path": str(apk)})

    with pytest.raises(PolicyDeniedError):
        await runtime.invoke("dedex_export_project", {"project_id": pid})


def test_dedex_cli_commands(tmp_path: Path) -> None:
    ws = tmp_path / "cli_ws"
    st = runner.invoke(cli_app, ["--workspace", str(ws), "--json", "dedex", "status"])
    assert st.exit_code == 0
    payload = json.loads(st.stdout)
    assert "available" in payload["data"]
