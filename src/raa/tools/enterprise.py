"""Phase 19 Tools: Multi-Harness CLI Ecosystem, WASM Sandbox & Forensic Binary Guardrails.

Registers 4 tools:
- cli_harness_dispatch
- engine_wasm_plugin_sandbox
- binary_byte_search_entropy
- forensic_mutation_digest_guard
"""

from __future__ import annotations

from typing import Literal

from pydantic import Field

from raa.errors import InvalidArgumentsError
from raa.registry.models import (
    CapabilityRegistry,
    ToolAnnotations,
    ToolContext,
    ToolInput,
    ToolOutcome,
    ToolSpec,
)
from raa.registry.profiles import ADMIN, CORE

# --- Input Models ---


class CLIHarnessDispatchInput(ToolInput):
    harness: Literal[
        "claude_code",
        "codex",
        "gemini_cli",
        "antigravity",
        "deepseek_cli",
        "minimax_cli",
        "grok_build",
    ] = Field(
        description="Target external coding CLI.",
    )
    task_instruction: str = Field(
        min_length=1, description="Task instruction for the external CLI."
    )


class EngineWASMPluginSandboxInput(ToolInput):
    plugin_name: str = Field(min_length=1, description="WASM plugin name.")
    plugin_bytes_hex: str = Field(default="0061736d", description="Hex-encoded WASM binary.")


class BinaryByteSearchEntropyInput(ToolInput):
    target_binary: str = Field(min_length=1, description="Path to target native binary.")


class ForensicMutationDigestGuardInput(ToolInput):
    file_path: str = Field(min_length=1, description="Target file path.")
    pre_data_hex: str = Field(min_length=2, description="Pre-mutation hex-encoded bytes.")
    post_data_hex: str = Field(min_length=2, description="Post-mutation hex-encoded bytes.")


# --- Handlers ---


async def _cli_harness_dispatch(ctx: ToolContext, args: CLIHarnessDispatchInput) -> ToolOutcome:
    res = ctx.runtime.enterprise.dispatch_cli_harness(
        harness=args.harness,
        task_instruction=args.task_instruction,
    )
    return ToolOutcome(data=res.model_dump())


async def _engine_wasm_plugin_sandbox(
    ctx: ToolContext, args: EngineWASMPluginSandboxInput
) -> ToolOutcome:
    res = ctx.runtime.enterprise.execute_wasm_plugin(
        plugin_name=args.plugin_name,
        plugin_bytes_hex=args.plugin_bytes_hex,
    )
    return ToolOutcome(data=res.model_dump())


async def _binary_byte_search_entropy(
    ctx: ToolContext, args: BinaryByteSearchEntropyInput
) -> ToolOutcome:
    res = ctx.runtime.enterprise.scan_binary_simd_entropy(target_binary=args.target_binary)
    return ToolOutcome(data=res.model_dump())


async def _forensic_mutation_digest_guard(
    ctx: ToolContext, args: ForensicMutationDigestGuardInput
) -> ToolOutcome:
    try:
        pre_bytes = bytes.fromhex(args.pre_data_hex)
        post_bytes = bytes.fromhex(args.post_data_hex)
    except ValueError as exc:
        raise InvalidArgumentsError(
            f"Invalid hexadecimal byte payload: {exc}",
            hint="Provide valid hex-encoded strings for pre_data_hex and post_data_hex.",
        ) from exc
    res = ctx.runtime.enterprise.verify_mutation_digest(
        file_path=args.file_path,
        pre_data=pre_bytes,
        post_data=post_bytes,
    )
    return ToolOutcome(data=res.model_dump())


# --- Register Function ---


def register(registry: CapabilityRegistry) -> None:
    # 6. cli_harness_dispatch
    registry.register(
        ToolSpec(
            name="cli_harness_dispatch",
            title="Universal Multi-Harness 7-CLI Gateway Dispatcher",
            description="Dispatches tasks to external coding CLIs (Claude, Codex, Gemini, AGY, DeepSeek, MiniMax, Grok).",
            input_model=CLIHarnessDispatchInput,
            handler=_cli_harness_dispatch,
            family="harness",
            profiles=CORE,
            scopes=frozenset(),
            annotations=ToolAnnotations(read_only=False),
        )
    )
    # 10. engine_wasm_plugin_sandbox
    registry.register(
        ToolSpec(
            name="engine_wasm_plugin_sandbox",
            title="WebAssembly (WASM) Sandboxed Tool Plugin Runtime",
            description="Executes third-party inspection plugins safely inside a sandboxed WASM runtime with strict quotas.",
            input_model=EngineWASMPluginSandboxInput,
            handler=_engine_wasm_plugin_sandbox,
            family="sandbox",
            profiles=ADMIN,
            scopes=frozenset(),
            annotations=ToolAnnotations(read_only=True),
        )
    )
    # 11. binary_byte_search_entropy
    registry.register(
        ToolSpec(
            name="binary_byte_search_entropy",
            title="SIMD Byte Search & Shannon Entropy Analyzer",
            description="Scans raw binary sections for entropy heatmaps, encrypted blobs, and packing boundaries via SIMD.",
            input_model=BinaryByteSearchEntropyInput,
            handler=_binary_byte_search_entropy,
            family="binary",
            profiles=CORE,
            scopes=frozenset(),
            annotations=ToolAnnotations(read_only=True),
        )
    )
    # 12. forensic_mutation_digest_guard
    registry.register(
        ToolSpec(
            name="forensic_mutation_digest_guard",
            title="Forensic Binary Mutation Digest & Non-Repudiation Guardrail",
            description="Enforces pre- and post-operation SHA-256 mutation verification guardrails to guarantee forensic chain-of-custody.",
            input_model=ForensicMutationDigestGuardInput,
            handler=_forensic_mutation_digest_guard,
            family="forensics",
            profiles=ADMIN,
            scopes=frozenset(),
            annotations=ToolAnnotations(read_only=True),
        )
    )
