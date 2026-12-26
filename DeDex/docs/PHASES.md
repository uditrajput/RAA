# Phased Development Plan: DeDex

## Phase 0: Workspace, CI & Benchmarking Harness
* **Deliverables:**
  * Initialize 15-crate Cargo workspace (`DeDex/Cargo.toml`) and crate skeletons.
  * Set up GitHub Actions CI: `cargo clippy`, `cargo test`, `cargo-audit`, `cargo-deny`.
  * Set up `criterion` A/A noise-controlled benchmark harness (from `fast-anything`) and `cargo-fuzz` targets.
* **Exit Criteria:** Workspace compiles cleanly on Windows/Linux/macOS; benchmark baseline recorded.

## Phase 1: Container, Manifest, Resources & DEX Frontend
* **Crates:** `dedex-core`, `dedex-container`, `dedex-dex`
* **Deliverables:**
  * Lenient memory-mapped ZIP/APK/AAB/XAPK reader (tolerates malformed headers & zip bombs).
  * APK Signature Scheme v1/v2/v3/v4 verification and certificate extraction.
  * Pure-Rust `AXML` (`AndroidManifest.xml`), `network_security_config.xml`, and `ARSC` (`resources.arsc`) decoders.
  * Pure-Rust DEX (`035`–`041`), multi-DEX, ODEX/VDEX/OAT parser + `@kotlin.Metadata` protobuf decoder.
  * Embedded Android API stub trie + `redb` persistent session store.
* **Exit Criteria:** Zero panics across a 1,000-APK corpus (including tampered malware samples); `< 50 ms` cold open & manifest/class-list extraction on a 100 MB APK.

## Phase 2: Dalvik SSA IR, 5-Tier Cascade & Analysis Engine
* **Crates:** `dedex-dalvik-ir`, `dedex-analysis`
* **Deliverables:**
  * Dalvik bytecode → SSA-based Dalvik IR (DIR) lifter + type inference via embedded Android stubs + `mapping.txt`.
  * High-level structuring (`if/else`, `for/while`, `switch`, `try/catch/finally`, `synchronized`, lambdas, Kotlin coroutines).
  * **5-Tier Per-Method Fallback Cascade** with `catch_unwind` + instruction/memory budgets + round-trippable Smali emitter.
  * `dedex-analysis`: xrefs, bounded-depth call graphs, static source-to-sink taint engine, secret/crypto scanner, and APK version diffing.
* **Exit Criteria:** `100%` method completion rate (zero dropped/empty methods) on benchmark APK suite; `>= 95%` Tier 1 clean structuring on standard apps.

## Phase 3: Native `.so` Lifting & Cross-Layer JNI Bridge
* **Crates:** `dedex-native`, `dedex-jni`
* **Deliverables:**
  * Pure-Rust ELF parser (`arm64-v8a`, `armeabi-v7a`, `x86_64`, `x86`).
  * SLEIGH P-code lifter → NIR → HIR → C pseudocode emitter (adopting `Fission`'s semantics-first design).
  * Automated JNI resolver: `Java_*` exports, `RegisterNatives` tables, `JNIEnv` call tracing, and `dlopen`/`dlsym` resolution with Java ↔ C type propagation.
* **Exit Criteria:** Automatically links Java `native` methods to decompiled `.so` C functions with resolved `JNIEnv` signatures.

## Phase 4: Hybrid Runtime Modules
* **Crates:** `dedex-hybrid`
* **Deliverables:**
  * Flutter `libapp.so` Dart AOT snapshot parser (object pool, strings, function names).
  * React Native Hermes `.hbc` disassembler/decompiler & JS bundle extractor.
  * Unity `libil2cpp.so` + `global-metadata.dat` recovery.
  * Xamarin/.NET ECMA-335 `.dll` metadata & IL disassembly.
* **Exit Criteria:** Auto-detects and extracts symbol/code artifacts from hybrid APKs with zero configuration.

## Phase 5: Self-Healing & Self-Evolving Engine
* **Crates:** `dedex-verify`, `dedex-learn`
* **Deliverables:**
  * Sandboxed Dalvik & ARM64/ARMv7 micro-emulator for string decryption, opaque-predicate unfolding, and differential testing.
  * 3-Stage Self-Healing loop (AST bisect → type-check repair → differential execution).
  * `dedex-learn` Failure Corpus (`redb`/SQLite), structural fingerprinting, deterministic IR rule synthesis, and regression/speed gate.
* **Exit Criteria:** Measurable reduction in Tier 2–5 fallbacks over iterative runs on obfuscated APKs; zero regressions on Failure Corpus.

## Phase 6: CLI, 24-Tool MCP, Agent, Standalone UI & RAA Plugin
* **Crates:** `dedex-cli`, `dedex-mcp`, `dedex-agent`, `dedex-ui`, `dedex-plugin`
* **Deliverables:**
  * `dedex` CLI with human & `--json` modes.
  * `dedex mcp` single-binary server (stdio/SSE) exposing all 24 token-budgeted, watchdog-protected tools + persistent symbol annotations + native SARIF/Markdown/JSON report export.
  * `dedex agent` autonomous RE & self-healing orchestrator.
  * `dedex-ui` standalone `egui` desktop app (synchronized Java/Kotlin, Smali, Native C, JNI, and Taint views).
  * `dedex-plugin` host (Wasm/native plugin API) + `PyO3` Python wheel for direct integration into **RAA**.
* **Exit Criteria:** Full end-to-end integration verified inside **RAA** (`import dedex` + 24-tool MCP).
