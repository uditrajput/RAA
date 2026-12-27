"""Tests for native workflow rigor features (completion gate, debug session, two-stage review,
condition-based waiting, parallel read-only triage, isolated task plans, and skill validator).
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from typer.testing import CliRunner

from raa.cli.main import app as cli_app
from raa.domain.models import Confidence
from raa.runtime import Runtime
from raa.services.orchestrator import SmartOrchestratorService
from raa.services.workflow_rigor import run_two_stage_review, wait_for_condition

runner = CliRunner()


@pytest.mark.asyncio
async def test_completion_gate_blocks_and_approves(runtime: Runtime) -> None:
    proj = runtime.projects.create(name="GateTest")

    # Blocked when no evidence provided
    blocked = await runtime.invoke(
        "workflow_completion_gate_verify",
        {
            "project_id": proj.id,
            "claim_summary": "APK SSL pinning bypass verified",
            "evidence_ids": [],
        },
        profile="core",
    )
    assert blocked.data["approved"] is False
    assert blocked.data["verdict"] == "blocked"
    assert len(blocked.data["blockers"]) >= 1

    # Blocked when only inferred evidence is supplied and require_observed_confidence=True
    ev_inf = runtime.evidence.add(
        project_id=proj.id,
        kind="heuristic",
        summary="Inferred SSL helper method",
        payload={"ok": True},
        source_tool="test",
        confidence=Confidence.INFERRED,
    )
    blocked_inf = await runtime.invoke(
        "workflow_completion_gate_verify",
        {
            "project_id": proj.id,
            "claim_summary": "SSL bypass confirmed",
            "evidence_ids": [ev_inf.id],
            "require_observed_confidence": True,
        },
        profile="core",
    )
    assert blocked_inf.data["approved"] is False

    # Approved when observed evidence + passing check supplied
    ev_obs = runtime.evidence.add(
        project_id=proj.id,
        kind="dynamic_probe",
        summary="Observed TLS handshake succeeded through local proxy",
        payload={"status": 200},
        source_tool="test",
        confidence=Confidence.OBSERVED,
    )
    approved = await runtime.invoke(
        "workflow_completion_gate_verify",
        {
            "project_id": proj.id,
            "claim_summary": "SSL pinning bypass verified on device",
            "evidence_ids": [ev_obs.id],
            "required_checks": [{"name": "proxy_traffic_seen", "passed": True, "detail": "200 OK"}],
        },
        profile="core",
    )
    assert approved.data["approved"] is True
    assert approved.data["verdict"] == "approved"
    assert len(approved.data["verification_digest"]) == 64


@pytest.mark.asyncio
async def test_systematic_debug_session_4_phases_and_dedupe(runtime: Runtime) -> None:
    proj = runtime.projects.create(name="DebugSessionTest")

    # Phase 1 requires evidence notes
    p1_blocked = await runtime.invoke(
        "workflow_debug_session_step",
        {
            "project_id": proj.id,
            "phase": "root_cause_trace",
            "symptom": "SIGSEGV on app launch",
            "hypothesis": "Frida hook conflicts with libguard.so init_array",
            "evidence_notes": [],
        },
        profile="core",
    )
    assert p1_blocked.data["can_advance"] is False
    assert p1_blocked.data["next_phase"] == "root_cause_trace"

    # Phase 1 with evidence advances to pattern_comparison
    p1_ok = await runtime.invoke(
        "workflow_debug_session_step",
        {
            "project_id": proj.id,
            "phase": "root_cause_trace",
            "symptom": "SIGSEGV on app launch",
            "hypothesis": "Frida hook conflicts with libguard.so init_array",
            "evidence_notes": ["Crash tombstone points to libguard.so+0x4120"],
            "outcome": "failed",
        },
        profile="core",
    )
    assert p1_ok.data["can_advance"] is True
    assert p1_ok.data["next_phase"] == "pattern_comparison"

    # Repeating similar failed hypothesis in phase 3 triggers duplicate_failure_warning
    p3_dup = await runtime.invoke(
        "workflow_debug_session_step",
        {
            "project_id": proj.id,
            "phase": "hypothesis_test",
            "symptom": "SIGSEGV on app launch",
            "hypothesis": "Frida hook conflicts with libguard.so init_array",
            "evidence_notes": ["Retrying same hypothesis"],
            "record_step": False,
        },
        profile="core",
    )
    assert p3_dup.data["duplicate_failure_warning"] is True
    assert len(p3_dup.data["similar_prior_failures"]) >= 1

    # Phase 4 requires explicit passed/failed outcome
    p4_blocked = await runtime.invoke(
        "workflow_debug_session_step",
        {
            "project_id": proj.id,
            "phase": "fix_verification",
            "symptom": "SIGSEGV on app launch",
            "hypothesis": "Delay attach until after Application.onCreate",
            "evidence_notes": ["App launched cleanly"],
        },
        profile="core",
    )
    assert p4_blocked.data["can_advance"] is False


def test_two_stage_review_separates_spec_and_quality() -> None:
    # Stage 1 fails on missing terms
    r1 = run_two_stage_review(
        claim_id="c1",
        claim_text="Hardcoded AES key in config",
        isolated_evidence=["Found string reference in classes.dex"],
        required_terms=["AES/CBC/PKCS5Padding"],
    )
    assert r1["stage1_spec_compliance"]["passed"] is False
    assert r1["stage2_quality_risk"]["ran"] is False
    assert r1["verdict"] == "inconclusive"

    # Stage 1 passes, Stage 2 flags secret exposure & brief remediation
    r2 = run_two_stage_review(
        claim_id="c2",
        claim_text="AWS key exposed in assets",
        isolated_evidence=["AKIAIOSFODNN7EXAMPLE found in assets/config.json line 12"],
        severity="high",
        remediation="fix it",
    )
    assert r2["stage1_spec_compliance"]["passed"] is True
    assert r2["stage2_quality_risk"]["ran"] is True
    assert r2["stage2_quality_risk"]["secret_exposure_detected"] is True
    assert r2["stage2_quality_risk"]["passed"] is False

    # Both stages pass cleanly
    r3 = run_two_stage_review(
        claim_id="c3",
        claim_text="Cleartext HTTP endpoint in login flow",
        isolated_evidence=[
            "Manifest sets usesCleartextTraffic=true in AndroidManifest.xml",
            "LoginService.smali calls http://api.example.org/v1/login",
        ],
        severity="high",
        remediation="Set usesCleartextTraffic=false and enforce HTTPS with certificate pinning.",
    )
    assert r3["stage1_spec_compliance"]["passed"] is True
    assert r3["stage2_quality_risk"]["passed"] is True
    assert r3["verdict"] == "confirmed"


@pytest.mark.asyncio
async def test_wait_for_condition_success_and_timeout() -> None:
    counter = {"n": 0}

    def _ready() -> tuple[bool, int]:
        counter["n"] += 1
        return (counter["n"] >= 3, counter["n"])

    ok = await wait_for_condition(
        _ready,
        timeout_seconds=1.0,
        poll_interval_seconds=0.01,
        description="ready after 3 attempts",
    )
    assert ok["satisfied"] is True
    assert ok["attempts"] == 3
    assert ok["state"] == 3

    timed_out = await wait_for_condition(
        lambda: (False, "still_booting"),
        timeout_seconds=0.05,
        poll_interval_seconds=0.01,
        description="never ready",
    )
    assert timed_out["satisfied"] is False
    assert timed_out["last_state"] == "still_booting"


@pytest.mark.asyncio
async def test_parallel_read_only_triage_and_isolated_plan(runtime: Runtime) -> None:
    plan = SmartOrchestratorService().build_execution_plan(
        "triage apk and inspect api endpoints",
        target_path="sample.apk",
        runtime=runtime,
        isolated_tasks=True,
    )
    assert "isolated_tasks" in plan
    assert len(plan["isolated_tasks"]) >= 2
    assert all(t["fresh_context_required"] is True for t in plan["isolated_tasks"])

    batch = await runtime.invoke(
        "workflow_parallel_triage_run",
        {
            "tasks": [
                {"tool": "capabilities_get", "arguments": {}, "label": "caps"},
                {"tool": "project_create", "arguments": {"name": "Blocked"}, "label": "mutating"},
            ],
            "max_concurrency": 2,
        },
        profile="core",
    )
    assert batch.data["total_tasks"] == 2
    assert batch.data["succeeded"] == 1
    assert batch.data["failed"] == 1
    by_label = {r["label"]: r for r in batch.data["results"]}
    assert by_label["caps"]["ok"] is True
    assert by_label["mutating"]["ok"] is False
    assert "non-read-only" in by_label["mutating"]["error"]


@pytest.mark.asyncio
async def test_skill_validate_all(runtime: Runtime) -> None:
    res = await runtime.invoke("skill_validate_all", {}, profile="core")
    assert res.data["total_skills"] >= 1
    assert "valid_skills" in res.data
    assert "skills" in res.data


def test_skill_validate_cli(tmp_path: Path) -> None:
    ws = str(tmp_path)
    cli_res = runner.invoke(cli_app, ["--workspace", ws, "--json", "skill", "validate"])
    assert cli_res.exit_code == 0
    payload = json.loads(cli_res.stdout)
    assert payload["data"]["total_skills"] >= 1
