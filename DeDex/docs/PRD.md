# Product Requirements Document (PRD): DeDex

## 1. Executive Summary
**DeDex** is a pure-Rust Android decompiler and static/emulated analysis engine built as an independent project to be later integrated into **RAA**. It combines:
- **Zero-JVM pure-Rust parsing & UI** (inspired by `storytold/craft-anything`, `rdx`, `ddc`, `rust_ASC`, `androguard/apk-parser`).
- **Semantics-first native lifting & execution verification** (inspired by `Fission` SLEIGH → NIR → HIR + `fission-emulator`).
- **Evidence-backed, token-safe MCP & Agent workflows** (inspired by `morluto/rea`, `jadx-ai-mcp`, `ghidra-mcp`, `android-re-mcp`).
- **Unit-level differential verification & A/A benchmarking** (inspired by `rust-anything` and `fast-anything`).
- **Closed-loop self-healing & failure-corpus evolution** (inspired by `LLM4Decompile` / `Agent4Decompile`).

---

## 2. Goals & Non-Goals

### Goals
- **All-in-One Android Coverage:** Decompile Dalvik/ART bytecode, Android resources/manifests, Kotlin metadata, native `.so` libraries, JNI bridges, and hybrid frameworks (Flutter, React Native Hermes, Unity IL2CPP, Xamarin/.NET).
- **Zero Single-Point-of-Failure:** A crash, timeout, or malformed structure in one method or resource chunk must never abort decompilation of the rest of the package.
- **Zero Configuration:** Single self-contained binary with embedded Android API stubs; no Java/JVM, Apktool, Ghidra, or Android SDK required.
- **5 Delivery Modes:** CLI (`dedex`), 24-tool MCP Server (`dedex mcp`), Autonomous Agent (`dedex agent`), Standalone GUI (`dedex-ui`), and Plugin (host custom plugins + run as an RAA plugin).
- **Self-Healing & Self-Evolving:** Automatically detect, repair, verify, and learn from past decompilation failures.

### Non-Goals
- **Zero External Tool Integration / Wrapping:** DeDex will **never** shell out to, bridge, or depend on JADX, Apktool, Ghidra, IDA, MobSF, Frida, `dex2jar`, `adb`, or a JVM. Useful features from those ecosystems are **re-implemented 100% natively in pure Rust** so there are zero external failure points.
- Full Android OS / kernel / Binder / GPU emulation (only isolated native Rust method/function micro-emulation for unpacking, string decryption, and differential verification).
- Bypassing DRM/licensing or automated exploit generation.

---

## 3. Target Personas
1. **Security Analyst / Reverse Engineer:** Needs fast, zero-config, crash-proof APK + `.so` + JNI + taint/secret inspection via CLI or Standalone GUI.
2. **AI Coding / RE Agent (including RAA):** Needs deterministic, token-budgeted, watchdog-protected MCP tools (`inspect`, `manifest`, `secrets`, `taint`, `call_graph`, `jni_xrefs`, `annotate_symbol`, `verify`) with persistent session state.
3. **Malware / Obfuscation Researcher:** Needs 5-tier fallback, micro-emulated string/packer unfolding, and custom decryptor plugin hooks.

---

## 4. Functional Requirements

### FR-1: Container, Manifest & Resource Layer
- Parse `.apk`, `.aab`, `.xapk`, `.apks` (split APKs), and raw `.dex`/`.odex`/`.vdex`/`.oat`/`.art`.
- Lenient ZIP reader capable of handling tampered central directories, duplicate entries, and zip-bomb bounds.
- Verify APK Signature Schemes v1, v2, v3, and v4 and extract signing certificate fingerprints.
- Decode binary `AndroidManifest.xml` (`AXML`), `network_security_config.xml`, and compiled `resources.arsc` (`ARSC`) in pure Rust.

### FR-2: Dalvik / ART & Kotlin Bytecode Decompilation
- Support DEX versions `035`–`041`, multi-DEX, `invoke-custom`, method handles, and lambdas.
- Decode `@kotlin.Metadata` protobufs to reconstruct `data class`, `suspend` coroutines, extension functions, sealed hierarchies, and nullability.
- Support ProGuard/R8 `mapping.txt` ingestion/export and round-trippable Smali output.

### FR-3: Call Graph, Taint, Secrets & APK Diffing (`dedex-analysis`)
- Fast cross-references (`xrefs`), bounded-depth call graphs from exported entry points, and static source-to-sink taint tracing.
- Built-in secret/credential/URL scanner and crypto pattern detector across DEX, resources, assets, and `.so`.
- Structural APK diffing between two versions (permissions, exported components, modified methods/native functions).

### FR-4: Native `.so` & Cross-Layer JNI Resolution
- Parse ELF `.so` binaries (`arm64-v8a`, `armeabi-v7a`, `x86_64`, `x86`).
- Lift machine instructions via pure-Rust SLEIGH → NIR → HIR into readable, type-recovered C pseudocode.
- Automatically correlate `Java_*` exports, `RegisterNatives` tables, `JNIEnv` calls, and `dlopen`/`dlsym` back to Java/Kotlin `native` declarations with cross-layer type propagation.

### FR-5: Hybrid Framework Modules
- **Flutter:** Dart AOT snapshot (`libapp.so`) object pool, strings, and function table extraction.
- **React Native:** Hermes bytecode (`.hbc`) disassembly/decompilation and JS bundle extraction.
- **Unity:** `libil2cpp.so` + `global-metadata.dat` symbol & method recovery.
- **Xamarin/.NET & WebView:** ECMA-335 `.dll` IL disassembly and bundled web assets.

### FR-6: Never-Fail, Self-Healing & Self-Evolving Engine
- **5-Tier Cascade:** Structured AST → Linearized `goto` IR → Untyped SSA → Micro-Emulated Unfolding → Annotated Smali/Disassembly + CFG.
- **3-Stage Self-Healing:** AST bisect → Type/compiler-in-the-loop repair → Differential micro-emulation verification.
- **Self-Evolving (`dedex-learn`):** Fingerprint failures into a local Failure Corpus, synthesize IR rewrite rules, and gate promotion on zero corpus regressions and A/A speed benchmarks.

### FR-7: Delivery Modes & RAA Integration
- **CLI:** Fast, scriptable commands with `--json` output.
- **MCP Server:** Single-binary stdio/SSE MCP server exposing 24 token-budgeted, watchdog-protected tools with persistent `redb` session annotations.
- **Agent:** Built-in autonomous investigation & repair loop (local or API LLM-agnostic).
- **Standalone:** Pure-Rust `egui` desktop GUI with synchronized Java/Kotlin, Smali, Native C, JNI, and Taint views.
- **Plugin Capacity:** Host custom Wasm/Rust plugins and run inside **RAA** via `PyO3`, MCP, or JSON CLI.

---

## 5. Non-Functional Requirements & SLAs
- **Startup Latency:** `< 50 ms` to open and index a 100 MB APK via `memmap2` (no upfront full-DEX decompilation).
- **Crash Rate:** `0%` process-level panics on malformed inputs (all per-method/per-chunk work isolated).
- **MCP Responsiveness:** Bounded by configurable `timeout_ms` (default `15s`) with graceful partial-result return.
- **Zero External Dependencies:** Single statically-linkable binary for Windows, Linux, and macOS.
