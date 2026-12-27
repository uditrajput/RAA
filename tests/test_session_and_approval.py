"""Tests for cross-harness session handoffs, action approval queue, channel approve/reject,
and orchestrator independent reviewer_gate.
"""

from __future__ import annotations

import contextlib
import json
import sqlite3
import time

import pytest
from typer.testing import CliRunner

from raa.cli.main import app as cli_app
from raa.domain.models import Confidence
from raa.runtime import Runtime
from raa.services.orchestrator import SmartOrchestratorService

runner = CliRunner()


@pytest.mark.asyncio
async def test_cross_harness_session_handoff_roundtrip(runtime: Runtime) -> None:
    proj = runtime.projects.create(name="HandoffApp")
    runtime.evidence.add(
        project_id=proj.id,
        kind="taint_flow",
        summary="Observed IMEI read sent over HTTPS",
        payload={"sink": "OkHttp"},
        source_tool="sec_dalvik_taint_analyze",
        confidence=Confidence.OBSERVED,
    )

    created = await runtime.invoke(
        "session_handoff_create",
        {
            "project_id": proj.id,
            "source_harness": "codex",
            "target_harness": "claude_code",
            "summary": "Initial static triage complete; ready for Frida dynamic hook.",
            "next_steps": ["Verify SSL pinning bypass", "Dump OkHttp payload"],
        },
        profile="core",
    )
    assert created.data["source_harness"] == "codex"
    assert created.data["target_harness"] == "claude_code"
    assert created.data["evidence_count"] == 1
    assert created.data["session_context"]["project_id"] == proj.id
    assert len(created.data["bundle_sha256"]) == 64

    loaded = await runtime.invoke(
        "session_handoff_get",
        {"project_id": proj.id, "handoff_id": created.data["handoff_id"]},
        profile="core",
    )
    assert loaded.data["integrity_verified"] is True
    assert loaded.data["summary"].startswith("Initial static triage")


@pytest.mark.asyncio
async def test_action_approval_lifecycle_redaction_and_expiry(runtime: Runtime) -> None:
    req = await runtime.invoke(
        "action_approval_request",
        {
            "action_name": "apk_rebuild_resign",
            "target": "sample.apk",
            "payload_preview": "Inject token AKIAIOSFODNN7EXAMPLE before rebuild",
            "risk_level": "critical",
            "ttl_seconds": 300,
        },
        profile="core",
    )
    apr_id = req.data["approval_id"]
    assert req.data["status"] == "pending"
    assert "AKIAIOSFODNN7EXAMPLE" not in req.data["payload_preview"]
    assert "[REDACTED]" in req.data["payload_preview"]

    decided = await runtime.invoke(
        "action_approval_decide",
        {"approval_id": apr_id, "decision": "approve", "decided_by": "operator", "reason": "ok"},
        profile="core",
    )
    assert decided.data["status"] == "approved"
    assert decided.data["decided_by"] == "operator"

    # Expiry check
    req2 = await runtime.invoke(
        "action_approval_request",
        {
            "action_name": "debloat_uninstall",
            "target": "com.vendor.bloat",
            "payload_preview": "pm uninstall --user 0 com.vendor.bloat",
            "ttl_seconds": 30,
        },
        profile="core",
    )
    apr2 = req2.data["approval_id"]
    db_path = runtime.workspace.root / "approvals.db"
    with contextlib.closing(sqlite3.connect(str(db_path))) as conn, conn:
        conn.execute(
            "UPDATE action_approvals SET expires_at_epoch = ? WHERE approval_id = ?",
            (time.time() - 10, apr2),
        )
    status = await runtime.invoke(
        "action_approval_decide",
        {"approval_id": apr2, "decision": "status"},
        profile="core",
    )
    assert status.data["status"] == "expired"


@pytest.mark.asyncio
async def test_channel_inbound_approve_and_reject(runtime: Runtime) -> None:
    runtime.channels.whatsapp.pair_device(phone="+15550001234", device_name="Phone")
    req = await runtime.invoke(
        "action_approval_request",
        {
            "action_name": "dyn_frida_attach",
            "target": "com.example.app",
            "payload_preview": "Attach SSL unpinning script",
        },
        profile="core",
    )
    apr_id = req.data["approval_id"]
    res = runtime.channels.process_inbound_message(
        channel="whatsapp",
        sender_id="+15550001234",
        text=f"approve {apr_id} verified target",
        runtime=runtime,
        auto_reply=False,
    )
    assert res["accepted"] is True
    assert res["intent"] == "action_approval_decision"
    assert res["approval"]["status"] == "approved"
    assert res["approval"]["decision_reason"] == "verified target"


def test_orchestrator_isolated_plan_includes_reviewer_gate() -> None:
    plan = SmartOrchestratorService().build_execution_plan(
        "triage apk and inspect api endpoints",
        target_path="app.apk",
        isolated_tasks=True,
    )
    gate = plan["reviewer_gate"]
    assert gate["completion_gate_tool"] == "workflow_completion_gate_verify"
    assert gate["adversarial_review_tool"] == "audit_goldfish_adversarial_review"
    assert gate["requires_observed_evidence"] is True


def test_approval_cli_roundtrip(tmp_path: object) -> None:
    ws = str(tmp_path)
    r1 = runner.invoke(
        cli_app,
        [
            "--workspace",
            ws,
            "--json",
            "approval",
            "request",
            "apk_patch",
            "demo.apk",
            "--preview",
            "patch flag",
        ],
    )
    assert r1.exit_code == 0
    apr_id = json.loads(r1.stdout)["data"]["approval_id"]

    r2 = runner.invoke(
        cli_app,
        ["--workspace", ws, "--json", "approval", "decide", apr_id, "reject", "--reason", "nope"],
    )
    assert r2.exit_code == 0
    assert json.loads(r2.stdout)["data"]["status"] == "rejected"
