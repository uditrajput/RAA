"""Tests for multi-language API client synthesis and HAR-to-OpenAPI synthesizer."""

from __future__ import annotations

import json
import tempfile
from pathlib import Path

import pytest
from typer.testing import CliRunner

from raa.cli.main import app
from raa.config import Settings
from raa.domain.api import OpenAPISpec
from raa.errors import InvalidArgumentsError, PolicyDeniedError
from raa.policy.scopes import EXPORT_RAW, PROJECT_READ, STATIC_READ
from raa.runtime import Runtime
from raa.services.api.client_gen import generate_client_for_language
from raa.services.api.har_synthesizer import ingest_har_and_synthesize
from raa.utils.time import utc_now


def _sample_spec() -> OpenAPISpec:
    return OpenAPISpec(
        spec_id="spec_1",
        project_id="prj_1",
        title="Sample Mobile API",
        version="1.0.0",
        servers=[{"url": "https://api.example.org"}],
        paths={
            "/v1/users/{id}": {
                "get": {
                    "operationId": "get_v1_users_id",
                    "parameters": [{"name": "id", "in": "path", "required": True}],
                    "responses": {"200": {"description": "ok"}},
                }
            }
        },
        components={},
        raw_yaml="openapi: 3.1.0",
        generated_at=utc_now(),
    )


def test_multilanguage_client_generation(tmp_path: Path) -> None:
    spec = _sample_spec()
    for lang, expected_file in (
        ("python", "client.py"),
        ("typescript", "client.ts"),
        ("go", "client.go"),
        ("kotlin", "ApiClient.kt"),
    ):
        out_dir = tmp_path / lang
        res = generate_client_for_language(spec, out_dir, language=lang)
        assert res.language == lang
        assert res.compiles is True
        assert res.smoke_test_passed is True
        assert (out_dir / expected_file).is_file()

    with pytest.raises(InvalidArgumentsError):
        generate_client_for_language(spec, tmp_path / "bad", language="cobol")


def test_har_ingest_filters_noise_and_redacts_auth() -> None:
    har = {
        "log": {
            "entries": [
                {
                    "request": {
                        "method": "GET",
                        "url": "https://cdn.example.org/logo.png",
                        "headers": [],
                    },
                    "response": {"status": 200},
                },
                {
                    "request": {
                        "method": "GET",
                        "url": "https://api.example.org/v1/orders/12345?page=2&limit=20",
                        "headers": [
                            {"name": "Authorization", "value": "Bearer supersecrettoken123456"}
                        ],
                    },
                    "response": {"status": 200},
                },
            ]
        }
    }
    res = ingest_har_and_synthesize(har_data=har, project_id="prj_har")
    assert res["noise_filtered"] == 1
    assert res["entries_kept"] == 1
    assert "/v1/orders/{id}" in res["spec"].paths
    assert "page" in res["pagination_params_detected"]
    assert "limit" in res["pagination_params_detected"]
    assert "supersecrettoken123456" not in json.dumps(res["auth_patterns_detected"])


@pytest.mark.asyncio
async def test_har_ingest_chains_into_multilang_client_and_cli(tmp_path: Path) -> None:
    har_file = tmp_path / "capture.har"
    har_file.write_text(
        json.dumps(
            {
                "log": {
                    "entries": [
                        {
                            "request": {
                                "method": "GET",
                                "url": "https://api.example.org/v1/items?cursor=abc",
                                "headers": [{"name": "X-API-Key", "value": "key_1234567890abcdef"}],
                            },
                            "response": {"status": 200},
                        }
                    ]
                }
            }
        ),
        encoding="utf-8",
    )

    settings = Settings(
        workspace_root=tmp_path, db_path=tmp_path / "raa.db", allowed_input_roots=[str(tmp_path)]
    )
    runtime = Runtime(settings=settings)
    try:
        proj = runtime.projects.create(
            name="HarProj", scopes=[PROJECT_READ, STATIC_READ, EXPORT_RAW]
        )
        har_out = await runtime.invoke(
            "api_har_ingest_synthesize",
            {"project_id": proj.id, "har_path": str(har_file)},
            profile="api",
        )
        assert har_out.data["endpoint_count"] == 1

        # Now api_generate_client uses the synthesized spec for TypeScript!
        client_out = await runtime.invoke(
            "api_generate_client",
            {"project_id": proj.id, "language": "typescript"},
            profile="api",
        )
        assert client_out.data["language"] == "typescript"
        assert client_out.data["compiles"] is True

        with tempfile.TemporaryDirectory() as outside_dir:
            outside_har = Path(outside_dir) / "outside.har"
            outside_har.write_text("{}", encoding="utf-8")
            with pytest.raises(PolicyDeniedError):
                await runtime.invoke(
                    "api_har_ingest_synthesize",
                    {"project_id": proj.id, "har_path": str(outside_har)},
                    profile="api",
                )
    finally:
        await runtime.aclose()


def test_har_cli_command(tmp_path: Path) -> None:
    har_file = tmp_path / "cli.har"
    har_file.write_text(
        json.dumps(
            {
                "log": {
                    "entries": [
                        {
                            "request": {"method": "GET", "url": "https://api.example.org/v1/ping"},
                            "response": {"status": 200},
                        }
                    ]
                }
            }
        ),
        encoding="utf-8",
    )
    runner = CliRunner()
    ws_args = ["--workspace", str(tmp_path), "--json"]
    r_proj = runner.invoke(app, [*ws_args, "project", "create", "HarCLI"])
    assert r_proj.exit_code == 0, r_proj.output
    pid = (json.loads(r_proj.stdout).get("data") or json.loads(r_proj.stdout))["id"]

    r_har = runner.invoke(app, [*ws_args, "api-har-synthesize", str(har_file), "--project", pid])
    assert r_har.exit_code == 0, r_har.output
    data = json.loads(r_har.stdout).get("data") or json.loads(r_har.stdout)
    assert data["endpoint_count"] == 1
