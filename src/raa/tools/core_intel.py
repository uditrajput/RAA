"""Native Core RAA Security, Taint, Hermes Decompiler, OSV, and OSINT MCP Tools.

All tools in this module run natively inside RAA using pure-Python engines
without requiring external plugin downloads or external MCP connectors.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any, Literal

from pydantic import Field

from raa.domain.models import Authority, Confidence, Representation
from raa.errors import InvalidArgumentsError, PolicyDeniedError
from raa.policy.scopes import EXPORT_WRITE, NETWORK_OSINT, PROJECT_READ, PROJECT_WRITE, STATIC_READ
from raa.registry.models import (
    CapabilityRegistry,
    ToolAnnotations,
    ToolContext,
    ToolInput,
    ToolOutcome,
    ToolSpec,
)
from raa.registry.profiles import API, CORE, CORE_AND_ADMIN, UI
from raa.services.api.har_synthesizer import ingest_har_and_synthesize
from raa.services.experiment_ledger import ExperimentLedgerService
from raa.services.framework_adapters.hermes_decompiler import parse_and_decompile_hbc
from raa.services.host_doctor import inspect_host_capabilities
from raa.services.security.http_scanner import replay_and_fuzz_http, scan_http_templates
from raa.services.security.network_audit import audit_port_services, osint_domain_recon
from raa.services.security.osv_intel import (
    audit_dependencies_and_sdks,
    native_threat_intel_lookup,
    native_web_search,
)
from raa.services.security.secret_scanner import scan_verified_secrets
from raa.services.security.store_compliance import audit_store_compliance
from raa.services.security.taint_engine import analyze_dalvik_taint
from raa.services.trace_bundle import export_trace_bundle, verify_trace_bundle
from raa.services.ui_snapshot import build_compact_ui_snapshot, resolve_element_handle


class HttpTemplateScanInput(ToolInput):
    """Parameters for native Nuclei-style HTTP template vulnerability scanning."""

    base_url: str = Field(min_length=8, max_length=512, description="Target HTTPS base URL.")
    custom_templates: list[dict[str, Any]] | None = Field(
        default=None,
        description="Optional custom template definitions (<= 25).",
    )
    check_security_headers: bool = Field(
        default=True,
        description="Check CORS and HTTP security headers on the root path.",
    )
    project_id: str | None = Field(default=None, description="Optional project ID.")


class HttpReplayFuzzInput(ToolInput):
    """Parameters for native Burp/Hetty-style HTTP replay, diffing, and parameter fuzzing."""

    url: str = Field(min_length=8, max_length=512, description="Target HTTPS URL.")
    method: str = Field(default="GET", description="HTTP method.")
    headers: dict[str, str] | None = Field(default=None, description="Baseline HTTP headers.")
    query_params: dict[str, str] | None = Field(default=None, description="Baseline query params.")
    json_body: dict[str, Any] | None = Field(default=None, description="Optional JSON body.")
    fuzz_payloads: list[dict[str, Any]] | None = Field(
        default=None,
        description="Optional mutation definitions (<= 25).",
    )
    project_id: str | None = Field(default=None, description="Optional project ID.")


class PortServiceAuditInput(ToolInput):
    """Parameters for native smap/nmap-vulners TCP port, TLS & banner CVE audit."""

    host: str = Field(min_length=1, max_length=253, description="Public target hostname or IP.")
    ports: list[int] | None = Field(default=None, description="Optional TCP ports (<= 32).")
    timeout_seconds: float = Field(default=2.0, ge=0.2, le=10.0, description="Per-port timeout.")
    project_id: str | None = Field(default=None, description="Optional project ID.")


class OsintDomainReconInput(ToolInput):
    """Parameters for native OpenOSINT-style DoH, RDAP & CT-log domain recon."""

    domain: str = Field(min_length=3, max_length=253, description="Public domain name.")
    include_subdomains: bool = Field(default=True, description="Query crt.sh for subdomains.")
    project_id: str | None = Field(default=None, description="Optional project ID.")


class StoreComplianceAuditInput(ToolInput):
    """Parameters for native Google Play & Apple App Store compliance audit."""

    project_id: str | None = Field(default=None, description="Optional project ID.")
    artifact_id: str | None = Field(default=None, description="Optional artifact ID.")
    artifact_path: str | None = Field(default=None, description="Optional APK or IPA path.")
    manifest_xml: str | None = Field(default=None, description="Optional AndroidManifest XML.")
    min_target_sdk: int = Field(default=34, ge=21, le=36, description="Minimum targetSdkVersion.")


class UiCompactSnapshotInput(ToolInput):
    """Parameters for compact @eN UI snapshot generation and handle resolution."""

    hierarchy_xml: str | None = Field(default=None, description="Android UIAutomator XML.")
    ui_tree_json: dict[str, Any] | list[dict[str, Any]] | None = Field(
        default=None,
        description="iOS/generic JSON UI hierarchy.",
    )
    max_elements: int = Field(default=100, ge=1, le=500, description="Maximum elements.")
    resolve_handle: str | None = Field(
        default=None,
        description="Optional @eN handle to resolve to tap coordinates.",
    )
    project_id: str | None = Field(default=None, description="Optional project ID.")


class TraceBundleExportInput(ToolInput):
    """Parameters for exporting a tamper-evident .raatrace.json & HTML bundle."""

    project_id: str = Field(min_length=1, description="Target project ID.")
    output_dir: str | None = Field(
        default=None,
        description="Output directory within workspace (defaults to workspace exports).",
    )
    bundle_name: str = Field(default="verification.raatrace", description="Bundle base name.")
    include_html: bool = Field(default=True, description="Also write offline HTML report.")


class TraceBundleVerifyInput(ToolInput):
    """Parameters for verifying a .raatrace.json integrity seal."""

    bundle_path: str = Field(min_length=1, description="Path to .raatrace.json bundle.")
    project_id: str | None = Field(default=None, description="Optional project ID.")


class PlatformHostDoctorInput(ToolInput):
    """Parameters for enhanced host & virtualization prerequisite checks."""

    project_id: str | None = Field(default=None, description="Optional project ID.")


class DalvikTaintAnalyzeInput(ToolInput):
    """Parameters for native inter-procedural Dalvik/Smali taint analysis."""

    project_id: str | None = Field(default=None, description="Optional project ID.")
    artifact_id: str | None = Field(default=None, description="Optional artifact ID.")
    apk_path: str | None = Field(default=None, description="Optional APK file path.")
    smali_dir: str | None = Field(default=None, description="Optional decoded Smali directory.")
    methods: list[dict[str, Any]] | None = Field(
        default=None,
        description="Optional structured methods list ({class_name, method_name, body, calls}).",
    )
    max_depth: int = Field(default=5, ge=1, le=15, description="Maximum call-graph depth.")
    max_paths: int = Field(default=100, ge=1, le=500, description="Maximum taint paths returned.")
    include_sanitized: bool = Field(
        default=False,
        description="Include flows where a sanitizer was detected.",
    )


class VerifiedSecretsScanInput(ToolInput):
    """Parameters for pure-Python verified secret and high-entropy scanning."""

    project_id: str | None = Field(default=None, description="Optional project ID.")
    artifact_id: str | None = Field(default=None, description="Optional artifact ID.")
    target_path: str | None = Field(default=None, description="Optional APK or file path.")
    content_strings: list[str] | None = Field(
        default=None,
        description="Optional inline strings to scan.",
    )
    min_entropy: float = Field(
        default=3.6,
        ge=0.0,
        le=8.0,
        description="Minimum Shannon entropy for generic secret assignments.",
    )
    max_findings: int = Field(default=200, ge=1, le=1000, description="Max findings to return.")


class HermesNativeDecompileInput(ToolInput):
    """Parameters for pure-Python Hermes .hbc binary parsing and pseudo-JS decompilation."""

    project_id: str | None = Field(default=None, description="Optional project ID.")
    artifact_id: str | None = Field(default=None, description="Optional artifact ID.")
    bundle_path: str | None = Field(
        default=None,
        description="Path to an .hbc bundle or APK containing assets/index.android.bundle.",
    )
    bundle_hex: str | None = Field(
        default=None,
        description="Optional hex-encoded Hermes .hbc bytes.",
    )
    max_functions: int = Field(
        default=50,
        ge=1,
        le=500,
        description="Maximum number of HBC functions to disassemble.",
    )
    extract_secrets: bool = Field(
        default=True,
        description="Scan extracted HBC string table for verified/high-entropy secrets.",
    )


class OsvSdkAuditInput(ToolInput):
    """Parameters for Maven/Gradle OSV & Google Play SDK Index audit."""

    project_id: str | None = Field(default=None, description="Optional project ID.")
    artifact_id: str | None = Field(default=None, description="Optional artifact ID.")
    apk_path: str | None = Field(default=None, description="Optional APK file path.")
    dependencies: list[dict[str, str]] | None = Field(
        default=None,
        description="Optional list of {group, artifact, version} dicts.",
    )
    online: bool = Field(
        default=False,
        description="Query https://api.osv.dev/v1/querybatch (requires network.osint scope).",
    )


class NetWebSearchInput(ToolInput):
    """Parameters for native HTTPS web search (no external MCP connector required)."""

    query: str = Field(min_length=2, max_length=300, description="Search query.")
    max_results: int = Field(default=5, ge=1, le=20, description="Maximum search results.")
    searxng_url: str | None = Field(
        default=None,
        description="Optional custom HTTPS SearXNG endpoint URL.",
    )
    project_id: str | None = Field(
        default=None,
        description="Optional project ID to record search evidence.",
    )


class NetThreatIntelLookupInput(ToolInput):
    """Parameters for native Abuse.ch MalwareBazaar / URLhaus IOC lookup."""

    indicator: str = Field(
        min_length=3,
        max_length=512,
        description="SHA256/MD5 hash, HTTPS URL, or domain name.",
    )
    indicator_type: Literal["auto", "hash", "url", "domain"] = Field(
        default="auto",
        description="Indicator type (auto-detected if omitted).",
    )
    project_id: str | None = Field(
        default=None,
        description="Optional project ID to record threat-intel evidence.",
    )


class HarIngestSynthesizeInput(ToolInput):
    """Parameters to ingest a HAR capture and synthesize an OpenAPI spec + auth/pagination map."""

    project_id: str | None = Field(default=None, description="Optional project ID.")
    har_path: str | None = Field(default=None, description="Optional path to .har JSON file.")
    har_data: dict[str, Any] | None = Field(default=None, description="Optional inline HAR dict.")
    title: str = Field(default="Synthesized HAR API", description="OpenAPI spec title.")
    version: str = Field(default="1.0.0", description="OpenAPI spec version.")


class ExperimentRecordInput(ToolInput):
    """Parameters to record a reversing hypothesis and experiment outcome."""

    project_id: str = Field(min_length=1, description="Target project ID.")
    hypothesis: str = Field(min_length=3, max_length=500, description="Hypothesis tested.")
    action_type: str = Field(
        default="general",
        description="Trial category (frida_hook, smali_patch, http_bypass, poc_probe).",
    )
    outcome: Literal["passed", "failed", "inconclusive"] = Field(description="Trial outcome.")
    parent_id: str | None = Field(default=None, description="Optional parent experiment ID.")
    parameters: dict[str, Any] | None = Field(default=None, description="Parameters used.")
    metrics: dict[str, Any] | None = Field(default=None, description="Observed metrics.")
    notes: str = Field(default="", description="Concise observation notes.")


class ExperimentTreeQueryInput(ToolInput):
    """Parameters to query the project's hypothesis and experiment branch history."""

    project_id: str = Field(min_length=1, description="Target project ID.")
    outcome: Literal["passed", "failed", "inconclusive"] | None = Field(
        default=None,
        description="Optional outcome filter.",
    )
    action_type: str | None = Field(default=None, description="Optional action_type filter.")
    hypothesis_query: str = Field(default="", description="Optional keyword filter.")
    limit: int = Field(default=100, ge=1, le=500, description="Max experiments returned.")


def _resolve_safe_input_path(ctx: ToolContext, raw_path: str) -> Path:
    allowed_roots = [ctx.runtime.workspace.root, *ctx.runtime.settings.resolved_input_roots()]
    return Path(ctx.runtime.workspace.check_input_path(raw_path, allowed_roots))


def _resolve_artifact_file(
    ctx: ToolContext,
    *,
    project_id: str | None,
    artifact_id: str | None,
    explicit_path: str | None,
) -> Path | None:
    if explicit_path:
        return _resolve_safe_input_path(ctx, explicit_path)
    if project_id and artifact_id:
        art = ctx.runtime.artifacts.get_or_raise(project_id, artifact_id)
        return Path(ctx.runtime.artifacts.path_for(art))
    return None


async def _sec_dalvik_taint_analyze(ctx: ToolContext, args: DalvikTaintAnalyzeInput) -> ToolOutcome:
    apk_file = _resolve_artifact_file(
        ctx,
        project_id=args.project_id,
        artifact_id=args.artifact_id,
        explicit_path=args.apk_path,
    )
    smali_path = _resolve_safe_input_path(ctx, args.smali_dir) if args.smali_dir else None
    result = analyze_dalvik_taint(
        methods=args.methods,
        smali_dir=smali_path,
        apk_path=apk_file,
        max_depth=args.max_depth,
        max_paths=args.max_paths,
        include_sanitized=args.include_sanitized,
    )
    if args.project_id:
        ctx.runtime.evidence.add(
            project_id=args.project_id,
            artifact_id=args.artifact_id,
            kind="dalvik_taint_analysis",
            summary=f"Dalvik taint scan found {result['finding_count']} source-to-sink flows",
            payload={
                "methods_analyzed": result["methods_analyzed"],
                "finding_count": result["finding_count"],
                "inter_procedural_count": result.get("inter_procedural_count", 0),
                "findings": result["findings"][:25],
            },
            source_tool="sec_dalvik_taint_analyze",
            authority=Authority.SHIPPED_ARTIFACT,
            representation=Representation.INFERRED,
            confidence=Confidence.DERIVED,
        )
    return ToolOutcome(data=result)


async def _sec_verified_secrets_scan(
    ctx: ToolContext, args: VerifiedSecretsScanInput
) -> ToolOutcome:
    target_file = _resolve_artifact_file(
        ctx,
        project_id=args.project_id,
        artifact_id=args.artifact_id,
        explicit_path=args.target_path,
    )
    if target_file is None and not args.content_strings:
        raise InvalidArgumentsError(
            "Provide target_path, (project_id + artifact_id), or content_strings."
        )
    result = scan_verified_secrets(
        apk_or_file_path=target_file,
        content_strings=args.content_strings,
        min_entropy=args.min_entropy,
        max_findings=args.max_findings,
    )
    if args.project_id:
        ctx.runtime.evidence.add(
            project_id=args.project_id,
            artifact_id=args.artifact_id,
            kind="verified_secrets_scan",
            summary=(
                f"Verified secret scan found {result['finding_count']} redacted matches "
                f"({result['verified_count']} structurally verified)"
            ),
            payload={
                "files_scanned": result["files_scanned"],
                "finding_count": result["finding_count"],
                "verified_count": result["verified_count"],
                "findings": result["findings"][:25],
            },
            source_tool="sec_verified_secrets_scan",
            authority=Authority.SHIPPED_ARTIFACT,
            representation=Representation.ORIGINAL,
            confidence=Confidence.OBSERVED,
        )
    return ToolOutcome(data=result)


async def _rn_hermes_native_decompile(
    ctx: ToolContext, args: HermesNativeDecompileInput
) -> ToolOutcome:
    bundle_file = _resolve_artifact_file(
        ctx,
        project_id=args.project_id,
        artifact_id=args.artifact_id,
        explicit_path=args.bundle_path,
    )
    raw_bytes: bytes | None = None
    if args.bundle_hex:
        try:
            raw_bytes = bytes.fromhex(args.bundle_hex.strip())
        except ValueError as exc:
            raise InvalidArgumentsError("bundle_hex must be valid hexadecimal bytes.") from exc

    result = parse_and_decompile_hbc(
        bundle_bytes=raw_bytes,
        bundle_path=bundle_file,
        max_functions=args.max_functions,
        extract_secrets=args.extract_secrets,
    )
    if args.project_id:
        ctx.runtime.evidence.add(
            project_id=args.project_id,
            artifact_id=args.artifact_id,
            kind="hermes_native_decompile",
            summary=(
                f"Parsed HBC v{result['bytecode_version']} "
                f"({result['function_count']} functions, {result['string_count']} strings)"
            ),
            payload={
                "bytecode_version": result["bytecode_version"],
                "function_count": result["function_count"],
                "string_count": result["string_count"],
                "secret_findings": result["secrets"].get("finding_count", 0),
            },
            source_tool="rn_hermes_native_decompile",
            authority=Authority.SHIPPED_ARTIFACT,
            representation=Representation.DECOMPILED,
            confidence=Confidence.OBSERVED,
        )
    return ToolOutcome(data=result)


async def _sec_osv_sdk_audit(ctx: ToolContext, args: OsvSdkAuditInput) -> ToolOutcome:
    if args.online and args.project_id:
        project = ctx.runtime.projects.get_or_raise(args.project_id)
        if NETWORK_OSINT not in project.scopes:
            raise PolicyDeniedError(
                "Online OSV lookup requires the 'network.osint' scope on the project.",
                hint="Grant 'network.osint' or run with online=False for offline SDK/CVE analysis.",
            )
    apk_file = _resolve_artifact_file(
        ctx,
        project_id=args.project_id,
        artifact_id=args.artifact_id,
        explicit_path=args.apk_path,
    )
    if apk_file is None and not args.dependencies:
        raise InvalidArgumentsError(
            "Provide apk_path, (project_id + artifact_id), or dependencies."
        )
    result = await audit_dependencies_and_sdks(
        apk_path=apk_file,
        dependencies=args.dependencies,
        online=args.online,
    )
    if args.project_id:
        ctx.runtime.evidence.add(
            project_id=args.project_id,
            artifact_id=args.artifact_id,
            kind="osv_sdk_audit",
            summary=(
                f"Audited {result['dependencies_discovered']} dependencies; "
                f"found {result['finding_count']} advisories"
            ),
            payload={
                "dependencies_discovered": result["dependencies_discovered"],
                "osv_online_queried": result["osv_online_queried"],
                "finding_count": result["finding_count"],
                "findings": result["findings"][:25],
            },
            source_tool="sec_osv_sdk_audit",
            authority=Authority.EXTERNAL_SERVICE if args.online else Authority.SHIPPED_ARTIFACT,
            representation=Representation.INFERRED,
            confidence=Confidence.DERIVED,
        )
    return ToolOutcome(data=result)


async def _net_web_search(ctx: ToolContext, args: NetWebSearchInput) -> ToolOutcome:
    result = await native_web_search(
        query=args.query,
        max_results=args.max_results,
        searxng_url=args.searxng_url,
    )
    if args.project_id:
        ctx.runtime.evidence.add(
            project_id=args.project_id,
            kind="osint_web_search",
            summary=f"Web search for '{args.query}' returned {result['result_count']} results",
            payload=result,
            source_tool="net_web_search",
            authority=Authority.EXTERNAL_SERVICE,
            representation=Representation.ORIGINAL,
            confidence=Confidence.OBSERVED,
        )
    return ToolOutcome(data=result)


async def _net_threat_intel_lookup(
    ctx: ToolContext, args: NetThreatIntelLookupInput
) -> ToolOutcome:
    result = await native_threat_intel_lookup(
        indicator=args.indicator,
        indicator_type=args.indicator_type,
    )
    if args.project_id:
        ctx.runtime.evidence.add(
            project_id=args.project_id,
            kind="osint_threat_intel",
            summary=(
                f"Threat intel ({result['provider']}) for {result['indicator']}: "
                f"malicious={result['malicious_match']}"
            ),
            payload={
                "indicator": result["indicator"],
                "indicator_type": result["indicator_type"],
                "provider": result["provider"],
                "query_status": result["query_status"],
                "malicious_match": result["malicious_match"],
            },
            source_tool="net_threat_intel_lookup",
            authority=Authority.EXTERNAL_SERVICE,
            representation=Representation.ORIGINAL,
            confidence=Confidence.OBSERVED,
        )
    return ToolOutcome(data=result)


async def _sec_http_template_scan(ctx: ToolContext, args: HttpTemplateScanInput) -> ToolOutcome:
    result = await scan_http_templates(
        base_url=args.base_url,
        custom_templates=args.custom_templates,
        check_security_headers=args.check_security_headers,
    )
    if args.project_id:
        ctx.runtime.evidence.add(
            project_id=args.project_id,
            kind="http_template_scan",
            summary=f"HTTP template scan on {result['target']} found {result['finding_count']} issues",
            payload=result,
            source_tool="sec_http_template_scan",
            authority=Authority.EXTERNAL_SERVICE,
            representation=Representation.ORIGINAL,
            confidence=Confidence.OBSERVED,
        )
    return ToolOutcome(data=result)


async def _api_http_replay_fuzz(ctx: ToolContext, args: HttpReplayFuzzInput) -> ToolOutcome:
    result = await replay_and_fuzz_http(
        url=args.url,
        method=args.method,
        headers=args.headers,
        query_params=args.query_params,
        json_body=args.json_body,
        fuzz_payloads=args.fuzz_payloads,
    )
    if args.project_id:
        ctx.runtime.evidence.add(
            project_id=args.project_id,
            kind="http_replay_fuzz",
            summary=(
                f"HTTP replay/fuzz on {result['target_url']} tested {result['mutations_tested']} "
                f"mutations ({result['anomaly_count']} anomalies)"
            ),
            payload=result,
            source_tool="api_http_replay_fuzz",
            authority=Authority.EXTERNAL_SERVICE,
            representation=Representation.ORIGINAL,
            confidence=Confidence.OBSERVED,
        )
    return ToolOutcome(data=result)


async def _net_port_service_audit(ctx: ToolContext, args: PortServiceAuditInput) -> ToolOutcome:
    result = await audit_port_services(
        host=args.host,
        ports=args.ports,
        timeout_seconds=args.timeout_seconds,
    )
    if args.project_id:
        ctx.runtime.evidence.add(
            project_id=args.project_id,
            kind="port_service_audit",
            summary=(
                f"Port/TLS audit on {result['host']}: {result['open_count']} open ports, "
                f"{result['cve_match_count']} banner CVEs"
            ),
            payload=result,
            source_tool="net_port_service_audit",
            authority=Authority.EXTERNAL_SERVICE,
            representation=Representation.ORIGINAL,
            confidence=Confidence.OBSERVED,
        )
    return ToolOutcome(data=result)


async def _net_osint_recon(ctx: ToolContext, args: OsintDomainReconInput) -> ToolOutcome:
    result = await osint_domain_recon(
        domain=args.domain,
        include_subdomains=args.include_subdomains,
    )
    if args.project_id:
        ctx.runtime.evidence.add(
            project_id=args.project_id,
            kind="osint_domain_recon",
            summary=f"OSINT domain recon on {result['domain']} found {result['subdomain_count']} subdomains",
            payload=result,
            source_tool="net_osint_recon",
            authority=Authority.EXTERNAL_SERVICE,
            representation=Representation.ORIGINAL,
            confidence=Confidence.OBSERVED,
        )
    return ToolOutcome(data=result)


async def _sec_store_compliance_audit(
    ctx: ToolContext, args: StoreComplianceAuditInput
) -> ToolOutcome:
    target_file = _resolve_artifact_file(
        ctx,
        project_id=args.project_id,
        artifact_id=args.artifact_id,
        explicit_path=args.artifact_path,
    )
    result = audit_store_compliance(
        artifact_path=target_file,
        manifest_xml=args.manifest_xml,
        min_target_sdk=args.min_target_sdk,
    )
    if args.project_id:
        ctx.runtime.evidence.add(
            project_id=args.project_id,
            artifact_id=args.artifact_id,
            kind="store_compliance_audit",
            summary=(
                f"Store compliance ({result['platform']}): compliant={result['compliant']}, "
                f"findings={result['finding_count']}"
            ),
            payload=result,
            source_tool="sec_store_compliance_audit",
            authority=Authority.SHIPPED_ARTIFACT,
            representation=Representation.INFERRED,
            confidence=Confidence.OBSERVED,
        )
    return ToolOutcome(data=result)


async def _ui_compact_snapshot(ctx: ToolContext, args: UiCompactSnapshotInput) -> ToolOutcome:
    result = build_compact_ui_snapshot(
        hierarchy_xml=args.hierarchy_xml,
        ui_tree_json=args.ui_tree_json,
        max_elements=args.max_elements,
    )
    if args.resolve_handle:
        result["resolved"] = resolve_element_handle(
            handle=args.resolve_handle,
            handles=result["handles"],
        )
    if args.project_id:
        ctx.runtime.evidence.add(
            project_id=args.project_id,
            kind="ui_compact_snapshot",
            summary=f"Compact UI snapshot extracted {result['element_count']} @eN elements",
            payload={"element_count": result["element_count"]},
            source_tool="ui_compact_snapshot",
            authority=Authority.SHIPPED_ARTIFACT,
            representation=Representation.INFERRED,
            confidence=Confidence.OBSERVED,
        )
    return ToolOutcome(data=result)


async def _evidence_trace_bundle_export(
    ctx: ToolContext, args: TraceBundleExportInput
) -> ToolOutcome:
    project = ctx.runtime.projects.get_or_raise(args.project_id)
    artifacts = ctx.runtime.artifacts.list(args.project_id)
    evidence = ctx.runtime.evidence.list(args.project_id, limit=500)
    ws_root = ctx.runtime.workspace.root
    out_dir = Path(args.output_dir) if args.output_dir else (ws_root / "exports" / args.project_id)
    ctx.runtime.workspace.ensure_within(out_dir, ws_root)
    result = export_trace_bundle(
        project=project.model_dump(mode="json"),
        artifacts=[a.model_dump(mode="json") for a in artifacts],
        evidence=[e.model_dump(mode="json") for e in evidence],
        output_dir=out_dir,
        bundle_name=args.bundle_name,
        include_html=args.include_html,
    )
    return ToolOutcome(data=result)


async def _evidence_trace_bundle_verify(
    ctx: ToolContext, args: TraceBundleVerifyInput
) -> ToolOutcome:
    bundle_file = _resolve_safe_input_path(ctx, args.bundle_path)
    result = verify_trace_bundle(bundle_file)
    if args.project_id:
        ctx.runtime.evidence.add(
            project_id=args.project_id,
            kind="trace_bundle_verify",
            summary=f"Trace bundle verify ({bundle_file.name}): valid={result['valid']}",
            payload=result,
            source_tool="evidence_trace_bundle_verify",
            authority=Authority.SHIPPED_ARTIFACT,
            representation=Representation.ORIGINAL,
            confidence=Confidence.OBSERVED,
        )
    return ToolOutcome(data=result)


async def _platform_host_doctor(ctx: ToolContext, args: PlatformHostDoctorInput) -> ToolOutcome:
    result = inspect_host_capabilities(ctx.runtime.workspace.root)
    if args.project_id:
        ctx.runtime.evidence.add(
            project_id=args.project_id,
            kind="platform_host_doctor",
            summary=f"Host doctor ({result['os']}): core_ready={result['core_ready']}",
            payload=result,
            source_tool="platform_host_doctor",
            authority=Authority.SHIPPED_ARTIFACT,
            representation=Representation.ORIGINAL,
            confidence=Confidence.OBSERVED,
        )
    return ToolOutcome(data=result)


async def _api_har_ingest_synthesize(
    ctx: ToolContext, args: HarIngestSynthesizeInput
) -> ToolOutcome:
    har_file = _resolve_safe_input_path(ctx, args.har_path) if args.har_path else None
    result = ingest_har_and_synthesize(
        har_path=har_file,
        har_data=args.har_data,
        project_id=args.project_id or "har_import",
        title=args.title,
        version=args.version,
    )
    spec = result.pop("spec")
    if args.project_id:
        ctx.runtime.api._specs[args.project_id] = spec
        ctx.runtime.evidence.add(
            project_id=args.project_id,
            kind="har_openapi_synthesis",
            summary=(
                f"Synthesized OpenAPI spec ({result['endpoint_count']} endpoints) "
                f"from {result['entries_kept']} HAR entries"
            ),
            payload={
                "spec_id": spec.spec_id,
                "endpoint_count": result["endpoint_count"],
                "auth_patterns_detected": result["auth_patterns_detected"],
                "pagination_params_detected": result["pagination_params_detected"],
            },
            source_tool="api_har_ingest_synthesize",
            authority=Authority.SHIPPED_ARTIFACT,
            representation=Representation.INFERRED,
            confidence=Confidence.OBSERVED,
        )
    result["spec"] = spec.model_dump(mode="json")
    return ToolOutcome(data=result)


def _experiment_ledger(ctx: ToolContext) -> ExperimentLedgerService:
    return ExperimentLedgerService(ctx.runtime.workspace.root / "experiments.db")


async def _experiment_record(ctx: ToolContext, args: ExperimentRecordInput) -> ToolOutcome:
    ctx.runtime.projects.get_or_raise(args.project_id)
    record = _experiment_ledger(ctx).record(
        project_id=args.project_id,
        hypothesis=args.hypothesis,
        action_type=args.action_type,
        outcome=args.outcome,
        parent_id=args.parent_id,
        parameters=args.parameters,
        metrics=args.metrics,
        notes=args.notes,
    )
    ctx.runtime.evidence.add(
        project_id=args.project_id,
        kind="experiment_ledger",
        summary=f"Experiment [{args.outcome}] ({args.action_type}): {args.hypothesis[:80]}",
        payload=record,
        source_tool="experiment_record",
        authority=Authority.SHIPPED_ARTIFACT,
        representation=Representation.INFERRED,
        confidence=Confidence.OBSERVED,
    )
    return ToolOutcome(data=record)


async def _experiment_tree_query(ctx: ToolContext, args: ExperimentTreeQueryInput) -> ToolOutcome:
    ctx.runtime.projects.get_or_raise(args.project_id)
    tree = _experiment_ledger(ctx).query_tree(
        project_id=args.project_id,
        outcome=args.outcome,
        action_type=args.action_type,
        hypothesis_query=args.hypothesis_query,
        limit=args.limit,
    )
    return ToolOutcome(data=tree)


def register(registry: CapabilityRegistry) -> None:
    """Register native core intelligence, taint, secret, Hermes, OSV, and OSINT tools."""
    registry.register(
        ToolSpec(
            name="sec_dalvik_taint_analyze",
            title="Native Inter-Procedural Dalvik Taint Analysis",
            description=(
                "Run pure-Python inter-procedural source-to-sink taint analysis across "
                "Dalvik/Smali call graphs without external downloads."
            ),
            input_model=DalvikTaintAnalyzeInput,
            handler=_sec_dalvik_taint_analyze,
            family="security",
            scopes=frozenset({PROJECT_READ, STATIC_READ}),
            profiles=CORE,
            annotations=ToolAnnotations(read_only=True, idempotent=True),
        )
    )
    registry.register(
        ToolSpec(
            name="sec_verified_secrets_scan",
            title="Native Verified Secret & Entropy Scanner",
            description=(
                "Scan APKs, files, or strings for structurally verified credentials "
                "(AWS, GCP, GitHub, Stripe, JWT, PEM) and high-entropy secrets with automatic redaction."
            ),
            input_model=VerifiedSecretsScanInput,
            handler=_sec_verified_secrets_scan,
            family="security",
            scopes=frozenset({PROJECT_READ, STATIC_READ}),
            profiles=CORE,
            annotations=ToolAnnotations(read_only=True, idempotent=True),
        )
    )
    registry.register(
        ToolSpec(
            name="rn_hermes_native_decompile",
            title="Native Hermes .hbc Bytecode Parser & Pseudo-JS Decompiler",
            description=(
                "Parse Hermes .hbc headers, string tables, and function headers natively "
                "in pure Python into pseudo-JS and harvest embedded secrets."
            ),
            input_model=HermesNativeDecompileInput,
            handler=_rn_hermes_native_decompile,
            family="frameworks",
            scopes=frozenset({PROJECT_READ, STATIC_READ}),
            profiles=CORE,
            annotations=ToolAnnotations(read_only=True, idempotent=True),
        )
    )
    registry.register(
        ToolSpec(
            name="sec_osv_sdk_audit",
            title="Native OSV & Google Play SDK Vulnerability Audit",
            description=(
                "Extract Maven/Gradle coordinates from APKs and audit against offline "
                "Play SDK/CVE advisories or optional live OSV API queries."
            ),
            input_model=OsvSdkAuditInput,
            handler=_sec_osv_sdk_audit,
            family="security",
            scopes=frozenset({PROJECT_READ, STATIC_READ}),
            profiles=CORE,
            annotations=ToolAnnotations(read_only=True, idempotent=True, open_world=True),
        )
    )
    registry.register(
        ToolSpec(
            name="sec_http_template_scan",
            title="Native HTTP Template Vulnerability Scanner",
            description=(
                "Run native Nuclei-style HTTP/API template and CORS/header security checks "
                "against an HTTPS backend without external binary downloads."
            ),
            input_model=HttpTemplateScanInput,
            handler=_sec_http_template_scan,
            family="security",
            scopes=frozenset({NETWORK_OSINT}),
            profiles=API,
            annotations=ToolAnnotations(read_only=True, idempotent=True, open_world=True),
        )
    )
    registry.register(
        ToolSpec(
            name="api_http_replay_fuzz",
            title="Native HTTP Replay, Diff & Parameter Fuzzer",
            description=(
                "Replay HTTPS requests and run baseline-diffed IDOR/auth/injection fuzz "
                "mutations natively (replaces Burp/Hetty download)."
            ),
            input_model=HttpReplayFuzzInput,
            handler=_api_http_replay_fuzz,
            family="api",
            scopes=frozenset({NETWORK_OSINT}),
            profiles=API,
            annotations=ToolAnnotations(read_only=False, idempotent=False, open_world=True),
        )
    )
    registry.register(
        ToolSpec(
            name="net_port_service_audit",
            title="Native Port, TLS & Banner CVE Audit",
            description=(
                "Probe public TCP ports, inspect TLS certificates, and map service banners "
                "to CVEs natively (replaces smap/nmap-vulners download)."
            ),
            input_model=PortServiceAuditInput,
            handler=_net_port_service_audit,
            family="api",
            scopes=frozenset({NETWORK_OSINT}),
            profiles=API,
            annotations=ToolAnnotations(read_only=True, idempotent=True, open_world=True),
        )
    )
    registry.register(
        ToolSpec(
            name="net_osint_recon",
            title="Native Domain DoH, RDAP & CT-Log OSINT",
            description=(
                "Query DNS-over-HTTPS, RDAP, and crt.sh natively for mobile backend domains "
                "and subdomains (replaces external OpenOSINT connector)."
            ),
            input_model=OsintDomainReconInput,
            handler=_net_osint_recon,
            family="api",
            scopes=frozenset({NETWORK_OSINT}),
            profiles=API,
            annotations=ToolAnnotations(read_only=True, idempotent=True, open_world=True),
        )
    )
    registry.register(
        ToolSpec(
            name="sec_store_compliance_audit",
            title="Native Google Play & Apple App Store Compliance Audit",
            description=(
                "Audit APK/IPA manifests, Info.plist privacy keys, restricted permissions, "
                "and 16KB ELF alignment natively without external downloads."
            ),
            input_model=StoreComplianceAuditInput,
            handler=_sec_store_compliance_audit,
            family="security",
            scopes=frozenset({PROJECT_READ, STATIC_READ}),
            profiles=CORE,
            annotations=ToolAnnotations(read_only=True, idempotent=True),
        )
    )
    registry.register(
        ToolSpec(
            name="net_web_search",
            title="Native HTTPS Web Search (OSINT)",
            description=(
                "Perform native HTTPS web search via DuckDuckGo or a validated SearXNG "
                "endpoint with SSRF protection (no external MCP connector needed)."
            ),
            input_model=NetWebSearchInput,
            handler=_net_web_search,
            family="api",
            scopes=frozenset({NETWORK_OSINT}),
            profiles=API,
            annotations=ToolAnnotations(read_only=True, idempotent=True, open_world=True),
        )
    )
    registry.register(
        ToolSpec(
            name="net_threat_intel_lookup",
            title="Native Threat Intelligence IOC Lookup",
            description=(
                "Query Abuse.ch MalwareBazaar and URLhaus natively for SHA256/MD5 hashes, "
                "HTTPS URLs, or domains with SSRF protection."
            ),
            input_model=NetThreatIntelLookupInput,
            handler=_net_threat_intel_lookup,
            family="api",
            scopes=frozenset({NETWORK_OSINT}),
            profiles=API,
            annotations=ToolAnnotations(read_only=True, idempotent=True, open_world=True),
        )
    )
    registry.register(
        ToolSpec(
            name="ui_compact_snapshot",
            title="Compact @eN UI Snapshot & Handle Resolver",
            description=(
                "Prune Android XML or iOS JSON UI trees into compact @e1..@eN element "
                "handles with center tap coordinates for token-efficient agent control."
            ),
            input_model=UiCompactSnapshotInput,
            handler=_ui_compact_snapshot,
            family="ui",
            scopes=frozenset({PROJECT_READ, STATIC_READ}),
            profiles=UI,
            annotations=ToolAnnotations(read_only=True, idempotent=True),
        )
    )
    registry.register(
        ToolSpec(
            name="evidence_trace_bundle_export",
            title="Export Portable Verification Trace Bundle",
            description=(
                "Package project artifacts, SHA-256 digests, and Evidence records into a "
                "tamper-evident .raatrace.json bundle and offline HTML report."
            ),
            input_model=TraceBundleExportInput,
            handler=_evidence_trace_bundle_export,
            family="evidence",
            scopes=frozenset({PROJECT_READ, EXPORT_WRITE}),
            profiles=CORE,
            annotations=ToolAnnotations(read_only=False, idempotent=False),
        )
    )
    registry.register(
        ToolSpec(
            name="evidence_trace_bundle_verify",
            title="Verify Portable Verification Trace Bundle",
            description=(
                "Recompute and verify the canonical SHA-256 integrity seal of an exported "
                ".raatrace.json verification bundle."
            ),
            input_model=TraceBundleVerifyInput,
            handler=_evidence_trace_bundle_verify,
            family="evidence",
            scopes=frozenset({PROJECT_READ}),
            profiles=CORE,
            annotations=ToolAnnotations(read_only=True, idempotent=True),
        )
    )
    registry.register(
        ToolSpec(
            name="platform_host_doctor",
            title="Enhanced Host & Virtualization Doctor",
            description=(
                "Inspect host OS, Python runtime, workspace disk headroom, KVM/WSL, "
                "Docker, ADB, and Java readiness in one diagnostic report."
            ),
            input_model=PlatformHostDoctorInput,
            handler=_platform_host_doctor,
            family="platform",
            scopes=frozenset({PROJECT_READ}),
            profiles=CORE_AND_ADMIN,
            annotations=ToolAnnotations(read_only=True, idempotent=True),
        )
    )
    registry.register(
        ToolSpec(
            name="api_har_ingest_synthesize",
            title="Ingest HAR & Synthesize OpenAPI + Auth/Pagination",
            description=(
                "Ingest an HTTP Archive (.har), filter static/telemetry noise, infer "
                "auth headers and pagination params, and synthesize an OpenAPI 3.1 spec."
            ),
            input_model=HarIngestSynthesizeInput,
            handler=_api_har_ingest_synthesize,
            family="api",
            scopes=frozenset({PROJECT_READ, STATIC_READ}),
            profiles=API,
            annotations=ToolAnnotations(read_only=False, idempotent=True),
        )
    )
    registry.register(
        ToolSpec(
            name="experiment_record",
            title="Record Reversing Hypothesis & Experiment Outcome",
            description=(
                "Persist a reversing hypothesis, action parameters, outcome (passed/failed/"
                "inconclusive), and parent branch in the local SQLite experiment ledger."
            ),
            input_model=ExperimentRecordInput,
            handler=_experiment_record,
            family="evolution",
            scopes=frozenset({PROJECT_READ, PROJECT_WRITE}),
            profiles=CORE,
            annotations=ToolAnnotations(read_only=False, idempotent=False),
        )
    )
    registry.register(
        ToolSpec(
            name="experiment_tree_query",
            title="Query Hypothesis & Experiment Tree Ledger",
            description=(
                "Query prior reversing hypotheses, outcomes, and parent-child branch depth "
                "for a project so agents avoid repeating failed patches or hooks."
            ),
            input_model=ExperimentTreeQueryInput,
            handler=_experiment_tree_query,
            family="evolution",
            scopes=frozenset({PROJECT_READ}),
            profiles=CORE,
            annotations=ToolAnnotations(read_only=True, idempotent=True),
        )
    )
