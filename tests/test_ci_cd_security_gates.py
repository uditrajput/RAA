"""CI/CD contract, CLI, and security gate regression tests for RAA v4.0.1+."""

from __future__ import annotations

import inspect

import pytest
from typer.testing import CliRunner

from raa.cli.main import app
from raa.errors import InvalidArgumentsError
from raa.registry.models import ToolInput
from raa.services.mcp_mesh import CATALOGUED_CONNECTORS
from raa.services.security.network_audit import validate_public_hostname
from raa.services.security.osv_intel import validate_external_https_url
from raa.services.tool_manager import SUPPORTED_TOOLS
from raa.tools import build_registry
from raa.version import PLANNED_TOOL_COUNT


def test_ci_all_410_mcp_tool_contracts() -> None:
    """Every registered MCP tool must use ToolInput, async handler, and valid metadata."""
    reg = build_registry()
    specs = reg.all()
    assert len(specs) == PLANNED_TOOL_COUNT == 392
    for spec in specs:
        assert issubclass(spec.input_model, ToolInput), f"{spec.name} must inherit ToolInput"
        assert inspect.iscoroutinefunction(spec.handler), f"{spec.name} handler must be async"
        assert spec.title.strip(), f"{spec.name} missing title"
        assert spec.description.strip(), f"{spec.name} missing description"
        assert isinstance(spec.scopes, frozenset), f"{spec.name} scopes must be frozenset"


def test_ci_redundant_external_tools_removed() -> None:
    """Tools implemented natively in RAA core must not appear in external catalogs."""
    for conn in ("burp", "nuclei", "openosint", "burpsuite-mcp-bridge", "kali-burp-mcp-bridge"):
        assert conn not in CATALOGUED_CONNECTORS
    for tool_id in ("hetty", "app-store-compliance", "smap", "nmap-vulners"):
        assert tool_id not in SUPPORTED_TOOLS


@pytest.mark.parametrize(
    "cmd",
    [
        "sec-dalvik-taint",
        "sec-verified-secrets",
        "sec-osv-audit",
        "sec-store-compliance",
        "sec-http-scan",
        "api-replay-fuzz",
        "net-port-audit",
        "net-osint-recon",
        "net-web-search",
        "net-threat-intel",
        "ui-compact-snapshot",
        "trace-export",
        "trace-verify",
        "host-doctor",
        "api-har-synthesize",
        "experiment-record",
        "experiment-tree",
    ],
)
def test_ci_native_cli_commands_help(cmd: str) -> None:
    """Every native v4.0.1 CLI command must be wired and respond to --help."""
    runner = CliRunner()
    res = runner.invoke(app, [cmd, "--help"])
    assert res.exit_code == 0, f"{cmd} --help failed: {res.output}"


def test_ci_ssrf_guards_block_internal_targets() -> None:
    """SSRF validators must block non-HTTPS, loopback, private, and link-local targets."""
    for bad_url in (
        "http://example.org",
        "https://localhost/api",
        "https://127.0.0.1/admin",
        "https://169.254.169.254/latest/meta-data/",
        "https://10.0.0.1/internal",
        "https://192.168.1.1/router",
        "https://metadata.internal/computeMetadata",
    ):
        with pytest.raises(InvalidArgumentsError):
            validate_external_https_url(bad_url)

    for bad_host in ("localhost", "127.0.0.1", "10.0.0.5", "169.254.169.254", "svc.local"):
        with pytest.raises(InvalidArgumentsError):
            validate_public_hostname(bad_host, resolve_dns=False)
