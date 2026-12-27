"""AST-based architecture invariants CI gate for RAA."""

from __future__ import annotations

import ast
import inspect
from pathlib import Path

from raa.registry.models import ToolInput
from raa.tools import build_registry

_SRC_ROOT = Path(__file__).resolve().parents[1] / "src" / "raa"
_SERVICES_ROOT = _SRC_ROOT / "services"
_FORBIDDEN_SERVICE_PREFIXES = ("raa.cli", "raa.mcp", "raa.api")


def test_services_do_not_import_surface_layers() -> None:
    """Core service modules must not depend on CLI, MCP, or REST API surfaces."""
    violations: list[str] = []
    for path in sorted(_SERVICES_ROOT.rglob("*.py")):
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    if alias.name.startswith(_FORBIDDEN_SERVICE_PREFIXES):
                        violations.append(f"{path}:{node.lineno}: import {alias.name}")
            elif (
                isinstance(node, ast.ImportFrom)
                and node.module
                and node.module.startswith(_FORBIDDEN_SERVICE_PREFIXES)
            ):
                violations.append(f"{path}:{node.lineno}: from {node.module} import ...")

    assert not violations, "Layer boundary violations found:\n" + "\n".join(violations)


def test_no_os_system_or_shell_true_in_src() -> None:
    """Production code must avoid os.system and subprocess(..., shell=True)."""
    violations: list[str] = []
    for path in sorted(_SRC_ROOT.rglob("*.py")):
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        for node in ast.walk(tree):
            if not isinstance(node, ast.Call):
                continue
            if (
                isinstance(node.func, ast.Attribute)
                and node.func.attr == "system"
                and isinstance(node.func.value, ast.Name)
                and node.func.value.id == "os"
            ):
                violations.append(f"{path}:{node.lineno}: forbidden os.system() call")
            for kw in node.keywords:
                if (
                    kw.arg == "shell"
                    and isinstance(kw.value, ast.Constant)
                    and kw.value.value is True
                ):
                    violations.append(f"{path}:{node.lineno}: forbidden shell=True argument")

    assert not violations, "Unsafe shell execution found:\n" + "\n".join(violations)


def test_all_registered_tools_are_unique_and_well_formed() -> None:
    """Every registered MCP tool must have a unique name, ToolInput schema, and async handler."""
    specs = build_registry().all()
    names = [s.name for s in specs]
    assert len(names) == len(set(names)), "Duplicate MCP tool names detected"
    for spec in specs:
        assert issubclass(spec.input_model, ToolInput), f"{spec.name} must inherit ToolInput"
        assert inspect.iscoroutinefunction(spec.handler), f"{spec.name} handler must be async"
        assert spec.title.strip(), f"{spec.name} missing title"
        assert spec.description.strip(), f"{spec.name} missing description"
