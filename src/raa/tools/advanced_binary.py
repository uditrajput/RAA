"""Phase 17 Tools: Next-Gen Binary Decompilation, Advanced Apple Analysis & Hardware Controls.

Registers 14 tools:
- kuna_rust_decompile
- retdec_native_decompile
- malimite_macho_demangle
- macho_swift_section_parse
- objc_helper_macho_reconstruct
- native_gdb_mi_session
- native_objdump_dwarf_inspect
- engine_rizin_cutter_bridge
- engine_ghidra_headless_bridge
- iot_firmware_partition_extract
- iot_firmware_container_inspect
- nanobot_daemon_ctl
- nanobot_notify_dispatch
- airgap_lastbook_query
"""

from __future__ import annotations

from typing import Literal

from pydantic import Field

from raa.registry.models import (
    CapabilityRegistry,
    ToolAnnotations,
    ToolContext,
    ToolInput,
    ToolOutcome,
    ToolSpec,
)
from raa.registry.profiles import ADMIN, CORE, DYNAMIC

# --- Input Models ---


class KunaRustDecompileInput(ToolInput):
    library_name: str = Field(
        min_length=1, description="Native library filename (e.g. libcrypto.so)."
    )
    target_arch: str = Field(default="arm64-v8a", description="Target CPU architecture.")
    symbol_filter: str | None = Field(
        default=None, description="Optional symbol name to decompile."
    )


class RetdecNativeDecompileInput(ToolInput):
    library_name: str = Field(min_length=1, description="Native library filename.")
    target_arch: str = Field(default="arm64-v8a", description="Target architecture.")


class MalimiteMachoDemangleInput(ToolInput):
    binary_path: str = Field(min_length=1, description="Path to Mach-O binary in IPA Payload.")


class MachOSwiftSectionParseInput(ToolInput):
    binary_path: str = Field(min_length=1, description="Path to Mach-O binary.")


class ObjcHelperMachoReconstructInput(ToolInput):
    binary_path: str = Field(min_length=1, description="Path to Mach-O binary.")


class NativeGdbMiSessionInput(ToolInput):
    action: Literal["start", "command", "breakpoint", "registers", "stop"] = Field(
        description="GDB/MI session control action.",
    )
    target_binary: str = Field(min_length=1, description="Path to binary being debugged.")
    session_id: str | None = Field(default=None, description="Active session ID.")
    command_str: str | None = Field(default=None, description="GDB/MI command.")
    breakpoint_location: str | None = Field(default=None, description="Symbol or hex address.")


class NativeObjdumpDwarfInspectInput(ToolInput):
    target_file: str = Field(min_length=1, description="Path to native ELF or Mach-O library.")
    target_symbol: str | None = Field(default=None, description="Optional symbol to disassemble.")


class EngineRizinCutterBridgeInput(ToolInput):
    target_file: str = Field(min_length=1, description="Path to native library.")


class EngineGhidraHeadlessBridgeInput(ToolInput):
    target_file: str = Field(min_length=1, description="Path to native library.")
    analysis_script: str = Field(
        default="DecompileHeadless.java", description="Ghidra analysis script."
    )


class IoTFirmwarePartitionExtractInput(ToolInput):
    apk_path: str = Field(min_length=1, description="Path to mobile companion APK.")


class NanobotDaemonCtlInput(ToolInput):
    action: Literal["start", "stop", "status", "schedule_cron"] = Field(
        description="Nanobot daemon action.",
    )
    cron_expression: str | None = Field(default=None, description="Cron expression.")
    job_name: str | None = Field(default=None, description="Job identifier.")


class NanobotNotifyDispatchInput(ToolInput):
    channel: Literal["telegram", "slack", "discord"] = Field(
        description="Target chat webhook channel."
    )
    title: str = Field(min_length=1, description="Alert title.")
    message: str = Field(min_length=1, description="Alert message.")
    severity: str = Field(default="HIGH", description="Severity level.")


class AirgapLastbookQueryInput(ToolInput):
    query: str = Field(min_length=1, description="Reversing query.")
    category: Literal["mastg", "permissions", "opcodes_arm64", "opcodes_dalvik", "cve_dict"] = (
        Field(
            default="mastg",
            description="Offline knowledge category.",
        )
    )


# --- Handlers ---


async def _kuna_rust_decompile(ctx: ToolContext, args: KunaRustDecompileInput) -> ToolOutcome:
    res = ctx.runtime.advanced_binary.decompile_native_binary(
        library_name=args.library_name,
        engine="kuna_rust",
        target_arch=args.target_arch,
        symbol_filter=args.symbol_filter,
    )
    return ToolOutcome(data=res.model_dump())


async def _retdec_native_decompile(
    ctx: ToolContext, args: RetdecNativeDecompileInput
) -> ToolOutcome:
    res = ctx.runtime.advanced_binary.decompile_native_binary(
        library_name=args.library_name,
        engine="retdec_llvm",
        target_arch=args.target_arch,
    )
    return ToolOutcome(data=res.model_dump())


async def _malimite_macho_demangle(
    ctx: ToolContext, args: MalimiteMachoDemangleInput
) -> ToolOutcome:
    res = ctx.runtime.advanced_binary.analyze_macho_apple(binary_path=args.binary_path)
    return ToolOutcome(data=res.model_dump())


async def _macho_swift_section_parse(
    ctx: ToolContext, args: MachOSwiftSectionParseInput
) -> ToolOutcome:
    res = ctx.runtime.advanced_binary.analyze_macho_apple(
        binary_path=args.binary_path, extract_objc=False
    )
    return ToolOutcome(data=res.model_dump())


async def _objc_helper_macho_reconstruct(
    ctx: ToolContext, args: ObjcHelperMachoReconstructInput
) -> ToolOutcome:
    res = ctx.runtime.advanced_binary.analyze_macho_apple(
        binary_path=args.binary_path, demangle_swift=False
    )
    return ToolOutcome(data=res.model_dump())


async def _native_gdb_mi_session(ctx: ToolContext, args: NativeGdbMiSessionInput) -> ToolOutcome:
    res = ctx.runtime.advanced_binary.manage_gdb_mi_session(
        action=args.action,
        target_binary=args.target_binary,
        session_id=args.session_id,
        command_str=args.command_str,
        breakpoint_location=args.breakpoint_location,
    )
    return ToolOutcome(data=res.model_dump())


async def _native_objdump_dwarf_inspect(
    ctx: ToolContext, args: NativeObjdumpDwarfInspectInput
) -> ToolOutcome:
    res = ctx.runtime.advanced_binary.analyze_disassembly_engine(
        target_file=args.target_file,
        engine="objdump_dwarf",
        target_symbol=args.target_symbol,
    )
    return ToolOutcome(data=res.model_dump())


async def _engine_rizin_cutter_bridge(
    ctx: ToolContext, args: EngineRizinCutterBridgeInput
) -> ToolOutcome:
    res = ctx.runtime.advanced_binary.analyze_disassembly_engine(
        target_file=args.target_file,
        engine="rizin_cutter",
    )
    return ToolOutcome(data=res.model_dump())


async def _engine_ghidra_headless_bridge(
    ctx: ToolContext, args: EngineGhidraHeadlessBridgeInput
) -> ToolOutcome:
    res = ctx.runtime.advanced_binary.analyze_disassembly_engine(
        target_file=args.target_file,
        engine="ghidra_headless",
    )
    return ToolOutcome(data=res.model_dump())


async def _iot_firmware_partition_extract(
    ctx: ToolContext, args: IoTFirmwarePartitionExtractInput
) -> ToolOutcome:
    res = ctx.runtime.advanced_binary.extract_iot_firmware(apk_path=args.apk_path)
    return ToolOutcome(data=res.model_dump())


async def _nanobot_daemon_ctl(ctx: ToolContext, args: NanobotDaemonCtlInput) -> ToolOutcome:
    res = ctx.runtime.advanced_binary.control_nanobot_daemon(
        action=args.action,
        cron_expression=args.cron_expression,
        job_name=args.job_name,
    )
    return ToolOutcome(data=res.model_dump())


async def _nanobot_notify_dispatch(
    ctx: ToolContext, args: NanobotNotifyDispatchInput
) -> ToolOutcome:
    res = ctx.runtime.advanced_binary.dispatch_nanobot_notification(
        channel=args.channel,
        title=args.title,
        message=args.message,
        severity=args.severity,
    )
    return ToolOutcome(data=res)


async def _airgap_lastbook_query(ctx: ToolContext, args: AirgapLastbookQueryInput) -> ToolOutcome:
    res = ctx.runtime.advanced_binary.query_lastbook_airgap(
        query=args.query, category=args.category
    )
    return ToolOutcome(data=res.model_dump())


# --- Register Function ---


class IoTFirmwareContainerInspectInput(ToolInput):
    firmware_path: str = Field(
        min_length=1,
        description="Path to MTK LK image, Huawei UPDATE.APP, or oeminfo.img file.",
    )
    format_hint: Literal["auto", "mtk_lk", "huawei_update_app", "oeminfo"] = Field(
        default="auto",
        description="Container format hint (auto-detected by magic bytes by default).",
    )
    extract_entries: bool = Field(
        default=False,
        description="When True on UPDATE.APP, safely extract matching entries into workspace.",
    )
    extract_names: list[str] = Field(
        default_factory=list,
        description="Optional entry names to extract from UPDATE.APP.",
    )


def _resolve_allowed_firmware(ctx: ToolContext, raw_path: str) -> object:
    from pathlib import Path

    from raa.errors import InvalidArgumentsError

    target = Path(raw_path).expanduser().resolve()
    allowed_roots = [ctx.runtime.workspace.root, *ctx.runtime.settings.resolved_input_roots()]
    if not any(ctx.runtime.workspace.is_within(target, root) for root in allowed_roots):
        raise InvalidArgumentsError(
            f"Path '{target}' is outside workspace and configured input roots."
        )
    return target


async def _iot_firmware_container_inspect(
    ctx: ToolContext, args: IoTFirmwareContainerInspectInput
) -> ToolOutcome:
    from pathlib import Path

    from raa.services.firmware_parsers import inspect_firmware_container

    target = _resolve_allowed_firmware(ctx, args.firmware_path)
    if not isinstance(target, Path):
        raise ValueError(f"Expected resolved firmware Path, got {type(target).__name__}")
    extract_dir = (
        ctx.runtime.workspace.root / "firmware_extracted" / target.stem
        if args.extract_entries
        else None
    )
    res = inspect_firmware_container(
        target,
        format_hint=args.format_hint,
        extract_dir=extract_dir,
        extract_names=args.extract_names or None,
    )
    return ToolOutcome(data=res)


def register(registry: CapabilityRegistry) -> None:
    registry.register(
        ToolSpec(
            name="kuna_rust_decompile",
            title="Agent-First Kuna Rust Native Ghidra Decompiler",
            description="Decompiles native ARM64/x86_64 shared libraries into token-optimized C AST using native Rust.",
            input_model=KunaRustDecompileInput,
            handler=_kuna_rust_decompile,
            family="native",
            profiles=CORE,
            scopes=frozenset(),
            annotations=ToolAnnotations(read_only=True),
        )
    )
    registry.register(
        ToolSpec(
            name="retdec_native_decompile",
            title="Retargetable RetDec LLVM Machine-Code Decompiler",
            description="Decompiles stripped native machine-code across CPU architectures using RetDec LLVM core.",
            input_model=RetdecNativeDecompileInput,
            handler=_retdec_native_decompile,
            family="native",
            profiles=CORE,
            scopes=frozenset(),
            annotations=ToolAnnotations(read_only=True),
        )
    )
    registry.register(
        ToolSpec(
            name="malimite_macho_demangle",
            title="LaurieWired Malimite Apple Mach-O Reversing Engine",
            description="Demangles Swift/Objective-C runtime metadata and analyzes Mach-O binaries in iOS IPAs.",
            input_model=MalimiteMachoDemangleInput,
            handler=_malimite_macho_demangle,
            family="apple",
            profiles=CORE,
            scopes=frozenset(),
            annotations=ToolAnnotations(read_only=True),
        )
    )
    registry.register(
        ToolSpec(
            name="macho_swift_section_parse",
            title="Deep Mach-O Swift Runtime Metadata Section Parser",
            description="Deeply parses Mach-O Swift 5 sections to extract Swift structs, classes, protocols, and fields.",
            input_model=MachOSwiftSectionParseInput,
            handler=_macho_swift_section_parse,
            family="apple",
            profiles=CORE,
            scopes=frozenset(),
            annotations=ToolAnnotations(read_only=True),
        )
    )
    registry.register(
        ToolSpec(
            name="objc_helper_macho_reconstruct",
            title="Objective-C Class and Protocol Reconstructor",
            description="Reconstructs Objective-C classes, categories, methods, and cross-references from Mach-O metadata.",
            input_model=ObjcHelperMachoReconstructInput,
            handler=_objc_helper_macho_reconstruct,
            family="apple",
            profiles=CORE,
            scopes=frozenset(),
            annotations=ToolAnnotations(read_only=True),
        )
    )
    registry.register(
        ToolSpec(
            name="native_gdb_mi_session",
            title="Persistent GDB/MI3 & LLDB Native Debugger Session",
            description="Manages persistent interactive native debugger sessions with breakpoints, registers, and stepping.",
            input_model=NativeGdbMiSessionInput,
            handler=_native_gdb_mi_session,
            family="native",
            profiles=DYNAMIC,
            scopes=frozenset(),
            annotations=ToolAnnotations(read_only=False),
        )
    )
    registry.register(
        ToolSpec(
            name="native_objdump_dwarf_inspect",
            title="GNU/LLVM Objdump DWARF Link Inspector",
            description="Runs GNU/LLVM objdump with DWARF debug link resolution and selective symbol disassembly.",
            input_model=NativeObjdumpDwarfInspectInput,
            handler=_native_objdump_dwarf_inspect,
            family="native",
            profiles=CORE,
            scopes=frozenset(),
            annotations=ToolAnnotations(read_only=True),
        )
    )
    registry.register(
        ToolSpec(
            name="engine_rizin_cutter_bridge",
            title="Headless Rizin Cutter CFG Analysis Bridge",
            description="Extracts control flow graphs (CFGs) and binary cyclomatic complexity metrics via headless Rizin.",
            input_model=EngineRizinCutterBridgeInput,
            handler=_engine_rizin_cutter_bridge,
            family="native",
            profiles=CORE,
            scopes=frozenset(),
            annotations=ToolAnnotations(read_only=True),
        )
    )
    registry.register(
        ToolSpec(
            name="engine_ghidra_headless_bridge",
            title="Headless Ghidra Script Execution Bridge",
            description="Executes headless Ghidra scripts for automated C pseudocode decompilation and CFG extraction.",
            input_model=EngineGhidraHeadlessBridgeInput,
            handler=_engine_ghidra_headless_bridge,
            family="native",
            profiles=CORE,
            scopes=frozenset(),
            annotations=ToolAnnotations(read_only=True),
        )
    )
    registry.register(
        ToolSpec(
            name="iot_firmware_partition_extract",
            title="Mobile Companion App IoT Firmware Extractor",
            description="Extracts embedded ESP32, UF2, and Nordic semiconductor firmware partitions from mobile companion APKs.",
            input_model=IoTFirmwarePartitionExtractInput,
            handler=_iot_firmware_partition_extract,
            family="iot",
            profiles=CORE,
            scopes=frozenset(),
            annotations=ToolAnnotations(read_only=True),
        )
    )
    registry.register(
        ToolSpec(
            name="iot_firmware_container_inspect",
            title="Inspect MTK LK, Huawei UPDATE.APP & oeminfo Firmware",
            description=(
                "Strictly read-only pure-Python parser for MediaTek LK bootloader images "
                "(0x58881688), Huawei UPDATE.APP containers (0x55AA5AA5), and oeminfo.img metadata."
            ),
            input_model=IoTFirmwareContainerInspectInput,
            handler=_iot_firmware_container_inspect,
            family="iot",
            profiles=CORE,
            scopes=frozenset(),
            annotations=ToolAnnotations(read_only=True, idempotent=True),
        )
    )
    registry.register(
        ToolSpec(
            name="nanobot_daemon_ctl",
            title="Headless Background Monitoring Nanobot Daemon",
            description="Manages background monitoring daemon, cron schedules, and heartbeat health checks.",
            input_model=NanobotDaemonCtlInput,
            handler=_nanobot_daemon_ctl,
            family="automation",
            profiles=ADMIN,
            scopes=frozenset(),
            annotations=ToolAnnotations(read_only=False),
        )
    )
    registry.register(
        ToolSpec(
            name="nanobot_notify_dispatch",
            title="Multi-Channel Alert Dispatcher",
            description="Dispatches rich security alerts and test receipts to Telegram, Slack, and Discord webhooks.",
            input_model=NanobotNotifyDispatchInput,
            handler=_nanobot_notify_dispatch,
            family="automation",
            profiles=ADMIN,
            scopes=frozenset(),
            annotations=ToolAnnotations(read_only=True),
        )
    )
    registry.register(
        ToolSpec(
            name="airgap_lastbook_query",
            title="Air-Gapped Offline Knowledge Vault Query",
            description="Queries local zero-network reversing knowledge base, MASTG guidelines, and opcode manuals.",
            input_model=AirgapLastbookQueryInput,
            handler=_airgap_lastbook_query,
            family="knowledge",
            profiles=CORE,
            scopes=frozenset(),
            annotations=ToolAnnotations(read_only=True),
        )
    )
