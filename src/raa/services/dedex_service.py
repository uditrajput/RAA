"""Native DeDex pure-Rust decompiler and analysis service.

Uses the in-process PyO3 extension (``import dedex``) when available and
automatically falls back to the ``dedex`` CLI binary (``dedex mcp`` JSON-RPC
or subcommands) when only the CLI is present on ``PATH``.
"""

from __future__ import annotations

import contextlib
import importlib
import json
import re
import shutil
import subprocess
import zipfile
from pathlib import Path
from typing import TYPE_CHECKING, Any

from raa.domain.models import Authority, Confidence, Representation
from raa.errors import EngineUnavailableError, InvalidArgumentsError

if TYPE_CHECKING:
    from raa.services.artifacts import ArtifactService
    from raa.services.engine_runner import EngineRunner
    from raa.services.evidence import EvidenceService
    from raa.services.workspace import Workspace


def _load_pyo3_dedex() -> Any | None:
    try:
        return importlib.import_module("dedex")
    except ImportError:
        return None


def _normalize_class_query(class_name: str) -> str:
    """Convert Java dot-notation (com.example.Main) to Dalvik descriptor substring."""
    cleaned = class_name.strip()
    if cleaned.startswith("L") and cleaned.endswith(";"):
        return cleaned
    return cleaned.replace(".", "/")


_CUSTOM_SAAS_URL_RE = re.compile(
    r"https://[a-z0-9-]{3,63}\.(?:supabase\.co|firebaseio\.com|stripe\.com|paddle\.com|lemonsqueezy\.com|gumroad\.com)(?:/[A-Za-z0-9._~:/?#\[\]@!$&'()*+,;=-]*)?",
    re.IGNORECASE,
)
_CUSTOM_CHECKOUT_URL_RE = re.compile(
    r"https://[A-Za-z0-9.-]+/(?:buy|purchase|checkout|subscribe|upgrade|pricing|license|activate)(?:[/?#][A-Za-z0-9._~:/?#\[\]@!$&'()*+,;=-]*)?",
    re.IGNORECASE,
)
_TRIAL_LIMIT_RE = re.compile(
    r"\b(?:trial[_\s-]?(?:limit|days|expired|count|left)|move[_\s-]?limit|free[_\s-]?(?:tier|trial|limit)|max[_\s-]?free|unlock[_\s-]?pro|is[_\s-]?(?:pro|premium|licensed))\b",
    re.IGNORECASE,
)
_REGION_LOCK_RE = re.compile(
    r"\b(?:country[_\s-]?lock|region[_\s-]?lock|geo[_\s-]?block|unsupported[_\s-]?country|not[_\s-]?available[_\s-]?in[_\s-]?your[_\s-]?country)\b",
    re.IGNORECASE,
)


def _scan_custom_billing_signals(path: Path) -> dict[str, Any]:
    """Scan APK DEX bytes for custom non-Play-Billing paywall, licensing & SaaS URLs."""
    saas_urls: list[str] = []
    checkout_urls: list[str] = []
    trial_markers: list[str] = []
    region_markers: list[str] = []
    seen_saas: set[str] = set()
    seen_checkout: set[str] = set()
    seen_trial: set[str] = set()
    seen_region: set[str] = set()

    if path.is_file():
        with contextlib.suppress(zipfile.BadZipFile, OSError), zipfile.ZipFile(path, "r") as zf:
            for name in zf.namelist():
                if not name.endswith(".dex"):
                    continue
                with contextlib.suppress(OSError, KeyError):
                    text = zf.read(name).decode("latin1", errors="replace")
                    for m in _CUSTOM_SAAS_URL_RE.finditer(text):
                        u = m.group(0)[:180]
                        if u not in seen_saas and len(seen_saas) < 20:
                            seen_saas.add(u)
                            saas_urls.append(u)
                    for m in _CUSTOM_CHECKOUT_URL_RE.finditer(text):
                        u = m.group(0)[:180]
                        if u not in seen_checkout and len(seen_checkout) < 20:
                            seen_checkout.add(u)
                            checkout_urls.append(u)
                    for m in _TRIAL_LIMIT_RE.finditer(text):
                        tok = m.group(0).lower()
                        if tok not in seen_trial and len(seen_trial) < 25:
                            seen_trial.add(tok)
                            trial_markers.append(tok)
                    for m in _REGION_LOCK_RE.finditer(text):
                        tok = m.group(0).lower()
                        if tok not in seen_region and len(seen_region) < 15:
                            seen_region.add(tok)
                            region_markers.append(tok)

    has_signals = bool(saas_urls or checkout_urls or trial_markers or region_markers)
    return {
        "has_custom_signals": has_signals,
        "saas_or_purchase_urls": saas_urls + checkout_urls,
        "trial_and_entitlement_markers": trial_markers,
        "region_lock_markers": region_markers,
    }


class DeDexService:
    """Core zero-config Rust decompiler service backed by DeDex."""

    def __init__(
        self,
        *,
        workspace: Workspace,
        artifacts: ArtifactService,
        evidence: EvidenceService,
        engine_runner: EngineRunner | None = None,
    ) -> None:
        self.workspace = workspace
        self.artifacts = artifacts
        self.evidence = evidence
        self.engine_runner = engine_runner

    def availability(self) -> dict[str, Any]:
        mod = _load_pyo3_dedex()
        cli_path = shutil.which("dedex")
        has_call_tool = bool(mod is not None and hasattr(mod, "call_tool_json"))
        mode = "pyo3" if has_call_tool else ("cli" if cli_path else "unavailable")
        return {
            "available": has_call_tool or bool(cli_path),
            "mode": mode,
            "pyo3_loaded": mod is not None,
            "pyo3_call_tool": has_call_tool,
            "cli_path": cli_path,
        }

    def _call_mcp_tool(self, tool_name: str, arguments: dict[str, Any]) -> dict[str, Any]:
        mod = _load_pyo3_dedex()
        if mod is not None and hasattr(mod, "call_tool_json"):
            try:
                raw = mod.call_tool_json(tool_name, json.dumps(arguments))
                parsed = json.loads(raw)
                return parsed if isinstance(parsed, dict) else {"result": parsed}
            except Exception as exc:
                raise InvalidArgumentsError(
                    f"DeDex tool '{tool_name}' failed: {exc}",
                    hint="Verify the target artifact and class/method arguments.",
                ) from exc

        cli_path = shutil.which("dedex")
        if cli_path is None:
            raise EngineUnavailableError(
                "DeDex is not available (neither PyO3 'dedex' module nor 'dedex' CLI found).",
                hint="Install the DeDex PyO3 extension or add 'dedex' to PATH.",
            )

        req_line = json.dumps(
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": {"name": tool_name, "arguments": arguments},
            }
        )
        try:
            proc = subprocess.run(
                [cli_path, "mcp"],
                input=req_line + "\n",
                text=True,
                capture_output=True,
                timeout=60,
                check=False,
            )
        except (OSError, subprocess.TimeoutExpired) as exc:
            raise EngineUnavailableError(f"DeDex CLI invocation failed: {exc}") from exc

        for line in proc.stdout.splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                msg = json.loads(line)
            except ValueError:
                continue
            if msg.get("error"):
                raise InvalidArgumentsError(f"DeDex MCP error: {msg['error']}")
            content = (msg.get("result") or {}).get("content") or []
            if content and isinstance(content[0], dict):
                text = content[0].get("text", "{}")
                try:
                    parsed = json.loads(text)
                except ValueError as exc:
                    raise EngineUnavailableError(
                        f"DeDex CLI returned invalid JSON payload: {exc}"
                    ) from exc
                return parsed if isinstance(parsed, dict) else {"result": parsed}

        raise EngineUnavailableError(
            f"DeDex CLI returned no valid MCP response (exit={proc.returncode}): {proc.stderr[:300]}"
        )

    def _record_evidence(
        self,
        *,
        project_id: str | None,
        artifact_id: str | None,
        kind: str,
        summary: str,
        payload: dict[str, Any],
        source_tool: str,
        authority: Authority = Authority.ANALYST_INFERENCE,
        confidence: Confidence = Confidence.DERIVED,
    ) -> list[str]:
        if not project_id:
            return []
        ev = self.evidence.add(
            project_id=project_id,
            artifact_id=artifact_id,
            kind=kind,
            summary=summary,
            payload=payload,
            source_tool=source_tool,
            authority=authority,
            representation=Representation.DECOMPILED,
            confidence=confidence,
        )
        return [ev.id]

    def inspect_package(
        self,
        path: Path,
        *,
        project_id: str | None = None,
        artifact_id: str | None = None,
    ) -> tuple[dict[str, Any], list[str]]:
        data = self._call_mcp_tool("dedex_inspect_package", {"path": str(path)})
        ev_ids = self._record_evidence(
            project_id=project_id,
            artifact_id=artifact_id,
            kind="dedex.package_inspect",
            summary=f"DeDex inspected package {path.name}",
            payload={
                "dex_count": data.get("dex_count", 0),
                "native_lib_count": data.get("native_lib_count", 0),
            },
            source_tool="dedex_inspect_package",
            authority=Authority.SHIPPED_ARTIFACT,
            confidence=Confidence.OBSERVED,
        )
        return data, ev_ids

    def search_classes(self, path: Path, query: str) -> dict[str, Any]:
        return self._call_mcp_tool(
            "dedex_search_classes",
            {"path": str(path), "query": _normalize_class_query(query)},
        )

    def decompile_class(
        self,
        path: Path,
        class_name: str,
        *,
        project_id: str | None = None,
        artifact_id: str | None = None,
    ) -> tuple[dict[str, Any], list[str]]:
        data = self._call_mcp_tool(
            "dedex_decompile_class",
            {"path": str(path), "class": _normalize_class_query(class_name)},
        )
        ev_ids = self._record_evidence(
            project_id=project_id,
            artifact_id=artifact_id,
            kind="dedex.decompile_class",
            summary=f"DeDex decompiled class matching {class_name}",
            payload={"class_query": class_name, "matched": len(data.get("classes", []))},
            source_tool="dedex_decompile_class",
        )
        return data, ev_ids

    def decompile_method(
        self,
        path: Path,
        class_name: str,
        method_name: str,
        *,
        project_id: str | None = None,
        artifact_id: str | None = None,
    ) -> tuple[dict[str, Any], list[str]]:
        data = self._call_mcp_tool(
            "dedex_decompile_method",
            {
                "path": str(path),
                "class": _normalize_class_query(class_name),
                "method": method_name,
            },
        )
        ev_ids = self._record_evidence(
            project_id=project_id,
            artifact_id=artifact_id,
            kind="dedex.decompile_method",
            summary=f"DeDex decompiled {class_name}.{method_name}",
            payload={"class_query": class_name, "method": method_name},
            source_tool="dedex_decompile_method",
        )
        return data, ev_ids

    def verify_method(
        self,
        path: Path,
        class_name: str,
        method_name: str | None = None,
        *,
        project_id: str | None = None,
        artifact_id: str | None = None,
    ) -> tuple[dict[str, Any], list[str]]:
        args: dict[str, Any] = {"path": str(path), "class": _normalize_class_query(class_name)}
        if method_name:
            args["method"] = method_name
        data = self._call_mcp_tool("dedex_verify_method", args)
        ev_ids = self._record_evidence(
            project_id=project_id,
            artifact_id=artifact_id,
            kind="dedex.verify_method",
            summary=f"DeDex Before/After verified {class_name}",
            payload={"class_query": class_name, "method": method_name},
            source_tool="dedex_verify_method",
            authority=Authority.CONTROLLED_REPLAY,
        )
        return data, ev_ids

    def emulate_decrypt(
        self,
        path: Path,
        class_name: str,
        method_name: str,
        seed: int = 0,
        *,
        project_id: str | None = None,
        artifact_id: str | None = None,
    ) -> tuple[dict[str, Any], list[str]]:
        data = self._call_mcp_tool(
            "dedex_emulate_decrypt",
            {
                "path": str(path),
                "class": _normalize_class_query(class_name),
                "method": method_name,
                "seed": seed,
            },
        )
        ev_ids = self._record_evidence(
            project_id=project_id,
            artifact_id=artifact_id,
            kind="dedex.emulate_decrypt",
            summary=f"DeDex micro-emulated {class_name}.{method_name}",
            payload={"class_query": class_name, "method": method_name, "seed": seed},
            source_tool="dedex_emulate_decrypt",
            authority=Authority.CONTROLLED_REPLAY,
        )
        return data, ev_ids

    def jni_xrefs(
        self,
        path: Path,
        *,
        project_id: str | None = None,
        artifact_id: str | None = None,
    ) -> tuple[dict[str, Any], list[str]]:
        data = self._call_mcp_tool("dedex_jni_xrefs", {"path": str(path)})
        ev_ids = self._record_evidence(
            project_id=project_id,
            artifact_id=artifact_id,
            kind="dedex.jni_xrefs",
            summary=f"DeDex resolved {len(data.get('xrefs', []))} JNI xrefs",
            payload={"xref_count": len(data.get("xrefs", []))},
            source_tool="dedex_jni_xrefs",
        )
        return data, ev_ids

    def decompile_native(
        self,
        path: Path,
        symbol: str = "",
        lib: str = "",
        mode: str = "auto",
        *,
        project_id: str | None = None,
        artifact_id: str | None = None,
    ) -> tuple[dict[str, Any], list[str]]:
        data = self._call_mcp_tool(
            "dedex_decompile_native",
            {"path": str(path), "symbol": symbol, "lib": lib, "mode": mode},
        )
        ev_ids = self._record_evidence(
            project_id=project_id,
            artifact_id=artifact_id,
            kind="dedex.decompile_native",
            summary=f"DeDex lifted {len(data.get('functions', []))} native function(s)",
            payload={"symbol": symbol, "lib": lib, "mode": mode},
            source_tool="dedex_decompile_native",
        )
        return data, ev_ids

    def analyze_billing(
        self,
        path: Path,
        *,
        project_id: str | None = None,
        artifact_id: str | None = None,
    ) -> tuple[dict[str, Any], list[str]]:
        data = self._call_mcp_tool("dedex_analyze_billing", {"path": str(path)})
        custom_signals = _scan_custom_billing_signals(path)
        if custom_signals["has_custom_signals"]:
            data["custom_monetization_signals"] = custom_signals
        ev_ids = self._record_evidence(
            project_id=project_id,
            artifact_id=artifact_id,
            kind="dedex.billing_audit",
            summary="DeDex billing and entitlement audit",
            payload={
                "symbol_count": len(data.get("symbols", [])),
                "has_custom_signals": custom_signals["has_custom_signals"],
                "saas_url_count": len(custom_signals["saas_or_purchase_urls"]),
            },
            source_tool="dedex_analyze_billing",
            authority=Authority.CONTROLLED_REPLAY,
        )
        return data, ev_ids

    def decode_arsc(
        self,
        path: Path,
        limit: int = 500,
        *,
        project_id: str | None = None,
        artifact_id: str | None = None,
    ) -> tuple[dict[str, Any], list[str]]:
        data = self._call_mcp_tool("dedex_decode_arsc", {"path": str(path), "limit": limit})
        ev_ids = self._record_evidence(
            project_id=project_id,
            artifact_id=artifact_id,
            kind="dedex.arsc_decode",
            summary=f"DeDex decoded {data.get('total_entries', 0)} ARSC resource entries",
            payload={"total_entries": data.get("total_entries", 0)},
            source_tool="dedex_decode_arsc",
            authority=Authority.SHIPPED_ARTIFACT,
            confidence=Confidence.OBSERVED,
        )
        return data, ev_ids

    def inspect_hybrid(
        self,
        path: Path,
        *,
        project_id: str | None = None,
        artifact_id: str | None = None,
    ) -> tuple[dict[str, Any], list[str]]:
        data = self._call_mcp_tool("dedex_inspect_hybrid", {"path": str(path)})
        ev_ids = self._record_evidence(
            project_id=project_id,
            artifact_id=artifact_id,
            kind="dedex.hybrid_inspect",
            summary=f"DeDex inspected hybrid frameworks in {path.name}",
            payload={"frameworks": list(data.keys())},
            source_tool="dedex_inspect_hybrid",
            authority=Authority.SHIPPED_ARTIFACT,
            confidence=Confidence.OBSERVED,
        )
        return data, ev_ids

    def agent_scan(
        self,
        path: Path,
        corpus_path: Path | None = None,
        *,
        project_id: str | None = None,
        artifact_id: str | None = None,
    ) -> tuple[dict[str, Any], list[str]]:
        args: dict[str, Any] = {"path": str(path)}
        if corpus_path is not None:
            args["corpus_path"] = str(corpus_path)
        data = self._call_mcp_tool("dedex_agent_scan", args)
        ev_ids = self._record_evidence(
            project_id=project_id,
            artifact_id=artifact_id,
            kind="dedex.agent_scan",
            summary=f"DeDex security triage scan on {path.name}",
            payload={
                "total_methods": data.get("total_methods", 0),
                "findings": len(data.get("security_findings", [])),
            },
            source_tool="dedex_agent_scan",
        )
        return data, ev_ids

    def learn_rules(self, corpus_path: Path | None = None) -> dict[str, Any]:
        args: dict[str, Any] = {}
        if corpus_path is not None:
            args["corpus_path"] = str(corpus_path)
        return self._call_mcp_tool("dedex_learn_rules", args)

    def find_xrefs(
        self,
        path: Path,
        query: str,
        limit: int = 100,
        *,
        project_id: str | None = None,
        artifact_id: str | None = None,
    ) -> tuple[dict[str, Any], list[str]]:
        data = self._call_mcp_tool(
            "dedex_find_xrefs",
            {"path": str(path), "query": query, "limit": limit},
        )
        ev_ids = self._record_evidence(
            project_id=project_id,
            artifact_id=artifact_id,
            kind="dedex.find_xrefs",
            summary=f"DeDex xrefs search for '{query}'",
            payload={"query": query, "limit": limit},
            source_tool="dedex_find_xrefs",
        )
        return data, ev_ids

    def export_project(
        self,
        path: Path,
        output_dir: Path,
        *,
        project_id: str | None = None,
        artifact_id: str | None = None,
    ) -> tuple[dict[str, Any], list[str]]:
        self.workspace.ensure_within(output_dir, self.workspace.root)
        cli_path = shutil.which("dedex")
        if cli_path is None:
            raise EngineUnavailableError(
                "dedex CLI is required on PATH for full project export (build.gradle/pom.xml).",
                hint="Build or install dedex-cli from E:\\MCP_Workspace\\DeDex.",
            )
        output_dir.mkdir(parents=True, exist_ok=True)
        try:
            proc = subprocess.run(
                [cli_path, "decomp", str(path), "--out", str(output_dir)],
                text=True,
                capture_output=True,
                timeout=120,
                check=False,
            )
        except (OSError, subprocess.TimeoutExpired) as exc:
            raise EngineUnavailableError(f"DeDex project export failed: {exc}") from exc
        if proc.returncode != 0:
            raise EngineUnavailableError(
                f"DeDex project export exited with {proc.returncode}: {proc.stderr[:300]}"
            )
        files = [p for p in output_dir.rglob("*") if p.is_file()]
        data = {
            "output_dir": str(output_dir),
            "file_count": len(files),
            "has_gradle": (output_dir / "app" / "build.gradle").is_file(),
            "has_pom": (output_dir / "pom.xml").is_file(),
            "has_classpath_report": (output_dir / "classpath_report.json").is_file(),
        }
        ev_ids = self._record_evidence(
            project_id=project_id,
            artifact_id=artifact_id,
            kind="dedex.export_project",
            summary=f"DeDex exported {len(files)} project file(s) to {output_dir.name}",
            payload=data,
            source_tool="dedex_export_project",
        )
        return data, ev_ids
