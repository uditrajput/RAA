"""Native DeDex pure-Rust decompiler, micro-emulator, and verification MCP tools."""

from __future__ import annotations

from pathlib import Path
from typing import Any, Literal

from pydantic import Field

from raa.errors import InvalidArgumentsError, NotFoundError
from raa.policy.scopes import EXPORT_WRITE, PROJECT_READ, STATIC_READ
from raa.registry.models import (
    CapabilityRegistry,
    ToolAnnotations,
    ToolContext,
    ToolInput,
    ToolOutcome,
    ToolSpec,
)
from raa.registry.profiles import CORE


def _resolve_target_path(
    ctx: ToolContext,
    *,
    project_id: str | None,
    artifact_id: str | None,
    file_path: str | None = None,
) -> tuple[Path, str | None]:
    if project_id and artifact_id:
        art = ctx.runtime.artifacts.get_or_raise(project_id, artifact_id)
        return ctx.runtime.artifacts.path_for(art), art.id
    if file_path:
        roots = [ctx.runtime.workspace.root, *ctx.runtime.settings.resolved_input_roots()]
        return ctx.runtime.workspace.check_input_path(file_path, roots), None
    if project_id:
        items = ctx.runtime.artifacts.list(project_id, limit=20)
        for art in items:
            if art.artifact_type in ("apk", "aab", "apks", "xapk"):
                return ctx.runtime.artifacts.path_for(art), art.id
        if items:
            return ctx.runtime.artifacts.path_for(items[0]), items[0].id
        raise NotFoundError(
            f"No artifacts found in project {project_id}.",
            hint="Ingest an APK/AAB/DEX first with artifact_ingest.",
        )
    raise InvalidArgumentsError(
        "Provide either (project_id, artifact_id) or file_path.",
        hint="Pass project_id (and optional artifact_id) or a validated file_path.",
    )


class DeDexStatusInput(ToolInput):
    pass


class DeDexArtifactInput(ToolInput):
    project_id: str = Field(min_length=1, description="Target project ID.")
    artifact_id: str | None = Field(default=None, description="Optional artifact ID.")
    file_path: str | None = Field(default=None, description="Optional direct APK/DEX/SO path.")


class DeDexSearchClassesInput(DeDexArtifactInput):
    query: str = Field(default="", description="Class descriptor or package substring filter.")


class DeDexClassInput(DeDexArtifactInput):
    class_name: str = Field(min_length=1, description="Class name or Dalvik descriptor.")


class DeDexMethodInput(DeDexClassInput):
    method_name: str = Field(min_length=1, description="Method name filter.")


class DeDexVerifyMethodInput(DeDexClassInput):
    method_name: str | None = Field(default=None, description="Optional method name filter.")


class DeDexEmulateDecryptInput(DeDexMethodInput):
    seed: int = Field(default=0, description="Deterministic integer seed argument (v0).")


class DeDexNativeInput(DeDexArtifactInput):
    symbol: str = Field(default="", description="Optional native symbol substring filter.")
    lib: str = Field(default="", description="Optional .so library filename filter.")
    mode: Literal["auto", "fast", "deep"] = Field(
        default="auto", description="Native lifting pipeline mode."
    )


class DeDexDecodeArscInput(DeDexArtifactInput):
    limit: int = Field(default=500, ge=1, le=5000, description="Maximum ARSC entries to return.")


class DeDexAgentScanInput(DeDexArtifactInput):
    corpus_path: str | None = Field(default=None, description="Optional failure corpus JSON path.")


class DeDexLearnRulesInput(ToolInput):
    corpus_path: str | None = Field(default=None, description="Optional failure corpus JSON path.")


class DeDexFindXrefsInput(DeDexArtifactInput):
    query: str = Field(
        min_length=1, description="Method, field, class, or string substring to search."
    )
    limit: int = Field(default=100, ge=1, le=2000, description="Maximum xrefs to return.")


class DeDexExportProjectInput(DeDexArtifactInput):
    output_dir: str | None = Field(
        default=None,
        description="Optional output directory inside workspace for exported Gradle/Maven project.",
    )


async def _dedex_status(ctx: ToolContext, args: DeDexStatusInput) -> ToolOutcome:
    del args
    return ToolOutcome(data=ctx.runtime.dedex.availability())


async def _dedex_inspect_package(ctx: ToolContext, args: DeDexArtifactInput) -> ToolOutcome:
    path, aid = _resolve_target_path(
        ctx, project_id=args.project_id, artifact_id=args.artifact_id, file_path=args.file_path
    )
    data, ev_ids = ctx.runtime.dedex.inspect_package(
        path, project_id=args.project_id, artifact_id=aid
    )
    return ToolOutcome(data=data, evidence_ids=ev_ids)


async def _dedex_search_classes(ctx: ToolContext, args: DeDexSearchClassesInput) -> ToolOutcome:
    path, _ = _resolve_target_path(
        ctx, project_id=args.project_id, artifact_id=args.artifact_id, file_path=args.file_path
    )
    data = ctx.runtime.dedex.search_classes(path, args.query)
    return ToolOutcome(data=data)


async def _dedex_decompile_class(ctx: ToolContext, args: DeDexClassInput) -> ToolOutcome:
    path, aid = _resolve_target_path(
        ctx, project_id=args.project_id, artifact_id=args.artifact_id, file_path=args.file_path
    )
    data, ev_ids = ctx.runtime.dedex.decompile_class(
        path, args.class_name, project_id=args.project_id, artifact_id=aid
    )
    return ToolOutcome(data=data, evidence_ids=ev_ids)


async def _dedex_decompile_method(ctx: ToolContext, args: DeDexMethodInput) -> ToolOutcome:
    path, aid = _resolve_target_path(
        ctx, project_id=args.project_id, artifact_id=args.artifact_id, file_path=args.file_path
    )
    data, ev_ids = ctx.runtime.dedex.decompile_method(
        path, args.class_name, args.method_name, project_id=args.project_id, artifact_id=aid
    )
    return ToolOutcome(data=data, evidence_ids=ev_ids)


async def _dedex_verify_method(ctx: ToolContext, args: DeDexVerifyMethodInput) -> ToolOutcome:
    path, aid = _resolve_target_path(
        ctx, project_id=args.project_id, artifact_id=args.artifact_id, file_path=args.file_path
    )
    data, ev_ids = ctx.runtime.dedex.verify_method(
        path,
        args.class_name,
        args.method_name,
        project_id=args.project_id,
        artifact_id=aid,
    )
    return ToolOutcome(data=data, evidence_ids=ev_ids)


async def _dedex_emulate_decrypt(ctx: ToolContext, args: DeDexEmulateDecryptInput) -> ToolOutcome:
    path, aid = _resolve_target_path(
        ctx, project_id=args.project_id, artifact_id=args.artifact_id, file_path=args.file_path
    )
    data, ev_ids = ctx.runtime.dedex.emulate_decrypt(
        path,
        args.class_name,
        args.method_name,
        seed=args.seed,
        project_id=args.project_id,
        artifact_id=aid,
    )
    return ToolOutcome(data=data, evidence_ids=ev_ids)


async def _dedex_jni_xrefs(ctx: ToolContext, args: DeDexArtifactInput) -> ToolOutcome:
    path, aid = _resolve_target_path(
        ctx, project_id=args.project_id, artifact_id=args.artifact_id, file_path=args.file_path
    )
    data, ev_ids = ctx.runtime.dedex.jni_xrefs(path, project_id=args.project_id, artifact_id=aid)
    return ToolOutcome(data=data, evidence_ids=ev_ids)


async def _dedex_decompile_native(ctx: ToolContext, args: DeDexNativeInput) -> ToolOutcome:
    path, aid = _resolve_target_path(
        ctx, project_id=args.project_id, artifact_id=args.artifact_id, file_path=args.file_path
    )
    data, ev_ids = ctx.runtime.dedex.decompile_native(
        path,
        symbol=args.symbol,
        lib=args.lib,
        mode=args.mode,
        project_id=args.project_id,
        artifact_id=aid,
    )
    return ToolOutcome(data=data, evidence_ids=ev_ids)


async def _dedex_analyze_billing(ctx: ToolContext, args: DeDexArtifactInput) -> ToolOutcome:
    path, aid = _resolve_target_path(
        ctx, project_id=args.project_id, artifact_id=args.artifact_id, file_path=args.file_path
    )
    data, ev_ids = ctx.runtime.dedex.analyze_billing(
        path, project_id=args.project_id, artifact_id=aid
    )
    return ToolOutcome(data=data, evidence_ids=ev_ids)


async def _dedex_decode_arsc(ctx: ToolContext, args: DeDexDecodeArscInput) -> ToolOutcome:
    path, aid = _resolve_target_path(
        ctx, project_id=args.project_id, artifact_id=args.artifact_id, file_path=args.file_path
    )
    data, ev_ids = ctx.runtime.dedex.decode_arsc(
        path, limit=args.limit, project_id=args.project_id, artifact_id=aid
    )
    return ToolOutcome(data=data, evidence_ids=ev_ids)


async def _dedex_inspect_hybrid(ctx: ToolContext, args: DeDexArtifactInput) -> ToolOutcome:
    path, aid = _resolve_target_path(
        ctx, project_id=args.project_id, artifact_id=args.artifact_id, file_path=args.file_path
    )
    data, ev_ids = ctx.runtime.dedex.inspect_hybrid(
        path, project_id=args.project_id, artifact_id=aid
    )
    return ToolOutcome(data=data, evidence_ids=ev_ids)


async def _dedex_agent_scan(ctx: ToolContext, args: DeDexAgentScanInput) -> ToolOutcome:
    path, aid = _resolve_target_path(
        ctx, project_id=args.project_id, artifact_id=args.artifact_id, file_path=args.file_path
    )
    corpus_p: Path | None = None
    if args.corpus_path:
        roots = [ctx.runtime.workspace.root, *ctx.runtime.settings.resolved_input_roots()]
        corpus_p = ctx.runtime.workspace.check_input_path(args.corpus_path, roots)
    data, ev_ids = ctx.runtime.dedex.agent_scan(
        path, corpus_path=corpus_p, project_id=args.project_id, artifact_id=aid
    )
    return ToolOutcome(data=data, evidence_ids=ev_ids)


async def _dedex_learn_rules(ctx: ToolContext, args: DeDexLearnRulesInput) -> ToolOutcome:
    corpus_p: Path | None = None
    if args.corpus_path:
        roots = [ctx.runtime.workspace.root, *ctx.runtime.settings.resolved_input_roots()]
        corpus_p = ctx.runtime.workspace.check_input_path(args.corpus_path, roots)
    return ToolOutcome(data=ctx.runtime.dedex.learn_rules(corpus_path=corpus_p))


async def _dedex_find_xrefs(ctx: ToolContext, args: DeDexFindXrefsInput) -> ToolOutcome:
    path, aid = _resolve_target_path(
        ctx, project_id=args.project_id, artifact_id=args.artifact_id, file_path=args.file_path
    )
    data, ev_ids = ctx.runtime.dedex.find_xrefs(
        path, args.query, limit=args.limit, project_id=args.project_id, artifact_id=aid
    )
    return ToolOutcome(data=data, evidence_ids=ev_ids)


async def _dedex_export_project(ctx: ToolContext, args: DeDexExportProjectInput) -> ToolOutcome:
    path, aid = _resolve_target_path(
        ctx, project_id=args.project_id, artifact_id=args.artifact_id, file_path=args.file_path
    )
    out_dir = (
        Path(args.output_dir)
        if args.output_dir
        else ctx.runtime.workspace.exports_dir / args.project_id / "dedex_project"
    )
    data, ev_ids = ctx.runtime.dedex.export_project(
        path, out_dir, project_id=args.project_id, artifact_id=aid
    )
    return ToolOutcome(data=data, evidence_ids=ev_ids)


def _dedex_spec(
    *,
    name: str,
    title: str,
    description: str,
    handler: Any,
    input_model: type[ToolInput],
    scopes: frozenset[str] = frozenset({PROJECT_READ, STATIC_READ}),
    read_only: bool = True,
) -> ToolSpec:
    return ToolSpec(
        name=name,
        title=title,
        description=description,
        input_model=input_model,
        handler=handler,
        family="source",
        profiles=CORE,
        scopes=scopes,
        annotations=ToolAnnotations(read_only=read_only, idempotent=read_only),
        cost="fast",
    )


def register(registry: CapabilityRegistry) -> None:
    registry.register(
        _dedex_spec(
            name="dedex_status",
            title="DeDex Engine Status",
            description="Report DeDex pure-Rust PyO3 extension and CLI availability.",
            handler=_dedex_status,
            input_model=DeDexStatusInput,
            scopes=frozenset(),
        )
    )
    registry.register(
        _dedex_spec(
            name="dedex_inspect_package",
            title="DeDex Package Inspector",
            description="Inspect APK/AAB/XAPK/APKS/APEX manifest, v1-v4 signatures, and hybrid frameworks using DeDex.",
            handler=_dedex_inspect_package,
            input_model=DeDexArtifactInput,
        )
    )
    registry.register(
        _dedex_spec(
            name="dedex_search_classes",
            title="DeDex Class Search",
            description="Search classes across all DEX/CDEX/VDEX slices in an APK/DEX using DeDex.",
            handler=_dedex_search_classes,
            input_model=DeDexSearchClassesInput,
        )
    )
    registry.register(
        _dedex_spec(
            name="dedex_decompile_class",
            title="DeDex Decompile Class",
            description="Decompile a class with DeDex's 5-Tier Never-Fail Cascade, DREAM structuring, Smali, and .dot CFG.",
            handler=_dedex_decompile_class,
            input_model=DeDexClassInput,
        )
    )
    registry.register(
        _dedex_spec(
            name="dedex_decompile_method",
            title="DeDex Decompile Method",
            description="Decompile a single method with DeDex's 5-Tier Cascade, Smali, .dot CFG, and tier evidence metadata.",
            handler=_dedex_decompile_method,
            input_model=DeDexMethodInput,
        )
    )
    registry.register(
        _dedex_spec(
            name="dedex_verify_method",
            title="DeDex Before/After Method Verification",
            description="Run DeDex's 3-stage self-healing & Before/After behavioral equivalence verification on a method.",
            handler=_dedex_verify_method,
            input_model=DeDexVerifyMethodInput,
        )
    )
    registry.register(
        _dedex_spec(
            name="dedex_emulate_decrypt",
            title="DeDex Dalvik Micro-Emulator Decrypt",
            description="Safely micro-emulate a method in DeDex's zero-capability Dalvik sandbox for string/config decryption.",
            handler=_dedex_emulate_decrypt,
            input_model=DeDexEmulateDecryptInput,
        )
    )
    registry.register(
        _dedex_spec(
            name="dedex_jni_xrefs",
            title="DeDex Cross-Layer JNI Xrefs",
            description="Map Java native methods to .so exports and RegisterNatives using DeDex.",
            handler=_dedex_jni_xrefs,
            input_model=DeDexArtifactInput,
        )
    )
    registry.register(
        _dedex_spec(
            name="dedex_decompile_native",
            title="DeDex Native ELF Decompiler",
            description="Lift native .so functions (ARM64/ARMv7/x86_64/RISC-V) to NIR -> HIR C pseudocode using DeDex.",
            handler=_dedex_decompile_native,
            input_model=DeDexNativeInput,
        )
    )
    registry.register(
        _dedex_spec(
            name="dedex_analyze_billing",
            title="DeDex Billing & Entitlement Audit",
            description="Analyze subscription, billing, license verification, and entitlement checks with DeDex micro-emulation.",
            handler=_dedex_analyze_billing,
            input_model=DeDexArtifactInput,
        )
    )
    registry.register(
        _dedex_spec(
            name="dedex_decode_arsc",
            title="DeDex ARSC Resource Decoder",
            description="Decode standard, sparse, and OFFSET16 compact resources.arsc tables using DeDex.",
            handler=_dedex_decode_arsc,
            input_model=DeDexDecodeArscInput,
        )
    )
    registry.register(
        _dedex_spec(
            name="dedex_inspect_hybrid",
            title="DeDex Hybrid Runtime Inspector",
            description="Inspect Flutter, React Native Hermes, Unity IL2CPP, and Xamarin/.NET runtimes using DeDex.",
            handler=_dedex_inspect_hybrid,
            input_model=DeDexArtifactInput,
        )
    )
    registry.register(
        _dedex_spec(
            name="dedex_agent_scan",
            title="DeDex Autonomous Security Triage",
            description="Run DeDex's built-in OWASP MASVS, MITRE Mobile, and native .rodata CVE/secret triage scan.",
            handler=_dedex_agent_scan,
            input_model=DeDexAgentScanInput,
        )
    )
    registry.register(
        _dedex_spec(
            name="dedex_learn_rules",
            title="DeDex Failure Corpus Rule Synthesis",
            description="Synthesize deterministic IR rewrite rules from a DeDex failure corpus.",
            handler=_dedex_learn_rules,
            input_model=DeDexLearnRulesInput,
            scopes=frozenset(),
        )
    )
    registry.register(
        _dedex_spec(
            name="dedex_export_project",
            title="DeDex Export Recompilable Project",
            description="Export full decompiled .java project, build.gradle, pom.xml, and classpath_report.json using DeDex.",
            handler=_dedex_export_project,
            input_model=DeDexExportProjectInput,
            scopes=frozenset({PROJECT_READ, STATIC_READ, EXPORT_WRITE}),
            read_only=False,
        )
    )
    registry.register(
        _dedex_spec(
            name="dedex_find_xrefs",
            title="DeDex Cross-Reference Usages",
            description="Find callers, field accesses, string literals, and type usages across DEX slices using DeDex.",
            handler=_dedex_find_xrefs,
            input_model=DeDexFindXrefsInput,
        )
    )
