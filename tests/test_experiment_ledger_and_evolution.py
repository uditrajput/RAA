"""Tests for tokenized lesson ranking and SQLite Hypothesis & Experiment Tree Ledger."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from typer.testing import CliRunner

from raa.cli.main import app
from raa.config import Settings
from raa.errors import InvalidArgumentsError
from raa.policy.scopes import PROJECT_READ, PROJECT_WRITE
from raa.runtime import Runtime
from raa.services.experiment_ledger import ExperimentLedgerService
from raa.services.self_evolution import SelfEvolutionService


def test_self_evolution_tokenized_lesson_ranking(tmp_path: Path) -> None:
    svc = SelfEvolutionService(tmp_path)
    svc.learn_lesson("SSL Unpinning", "Hook OkHttp CertificatePinner with Frida", category="frida")
    svc.learn_lesson("Manifest Flag", "Check android:debuggable attribute", category="static")

    # Non-contiguous multi-word query now matches and ranks accurately
    res = svc.query_lessons("frida certificatepinner")
    assert res["total_matches"] == 1
    assert "SSL Unpinning" in res["matched_lessons"][0]


def test_experiment_ledger_branching_and_validation(tmp_path: Path) -> None:
    ledger = ExperimentLedgerService(tmp_path / "experiments.db")

    root = ledger.record(
        project_id="prj_1",
        hypothesis="Hook TrustManagerImpl.verifyChain to bypass pinning",
        action_type="frida_hook",
        outcome="failed",
        notes="App uses BoringSSL native pinning",
    )
    child = ledger.record(
        project_id="prj_1",
        parent_id=root["experiment_id"],
        hypothesis="Patch libflutter.so ssl_crypto_x509_session_verify_cert_chain",
        action_type="smali_patch",
        outcome="passed",
        metrics={"bypassed_endpoints": 5},
    )

    tree = ledger.query_tree(project_id="prj_1")
    assert tree["total_recorded"] == 2
    assert tree["outcome_summary"] == {"passed": 1, "failed": 1, "inconclusive": 0}
    by_id = {e["experiment_id"]: e for e in tree["experiments"]}
    assert by_id[root["experiment_id"]]["depth"] == 0
    assert by_id[child["experiment_id"]]["depth"] == 1

    passed_only = ledger.query_tree(
        project_id="prj_1", outcome="passed", hypothesis_query="libflutter"
    )
    assert passed_only["matched_count"] == 1

    with pytest.raises(InvalidArgumentsError):
        ledger.record(
            project_id="prj_1",
            parent_id="exp_nonexistent",
            hypothesis="Orphan branch",
            action_type="general",
            outcome="failed",
        )

    with pytest.raises(InvalidArgumentsError):
        ledger.record(
            project_id="prj_1",
            hypothesis="Bad outcome",
            action_type="general",
            outcome="bogus",
        )


@pytest.mark.asyncio
async def test_experiment_ledger_mcp_runtime_and_cli(tmp_path: Path) -> None:
    settings = Settings(workspace_root=tmp_path, db_path=tmp_path / "raa.db")
    runtime = Runtime(settings=settings)
    try:
        proj = runtime.projects.create(name="ExpProj", scopes=[PROJECT_READ, PROJECT_WRITE])
        rec = await runtime.invoke(
            "experiment_record",
            {
                "project_id": proj.id,
                "hypothesis": "Test X-Original-URL header bypass",
                "action_type": "http_bypass",
                "outcome": "passed",
            },
            profile="core",
        )
        assert rec.data["outcome"] == "passed"

        tree = await runtime.invoke(
            "experiment_tree_query",
            {"project_id": proj.id, "outcome": "passed"},
            profile="core",
        )
        assert tree.data["matched_count"] == 1
    finally:
        await runtime.aclose()


def test_experiment_ledger_cli(tmp_path: Path) -> None:
    runner = CliRunner()
    ws_args = ["--workspace", str(tmp_path), "--json"]
    r_proj = runner.invoke(app, [*ws_args, "project", "create", "ExpCLI"])
    assert r_proj.exit_code == 0, r_proj.output
    pid = (json.loads(r_proj.stdout).get("data") or json.loads(r_proj.stdout))["id"]

    r_rec = runner.invoke(
        app,
        [
            *ws_args,
            "experiment-record",
            pid,
            "Try Frida SSL hook",
            "--outcome",
            "failed",
            "--type",
            "frida_hook",
        ],
    )
    assert r_rec.exit_code == 0, r_rec.output

    r_tree = runner.invoke(app, [*ws_args, "experiment-tree", pid, "--outcome", "failed"])
    assert r_tree.exit_code == 0, r_tree.output
    t_data = json.loads(r_tree.stdout).get("data") or json.loads(r_tree.stdout)
    assert t_data["matched_count"] == 1
