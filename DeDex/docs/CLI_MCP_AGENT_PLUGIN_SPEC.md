# Interface Specification: CLI, MCP, Agent, Standalone UI & Plugin

DeDex exposes five first-class interfaces backed by the exact same `dedex-core` query engine and persistent `redb` session store—with **zero external tool dependencies**.

---

## 1. CLI (`dedex`)
Fast, zero-config command-line tool with human-readable and `--json` outputs.

```bash
# Zero-config full inspection / decompilation
dedex info app.apk --json
dedex decomp app.apk -o ./out --threads 8
dedex decomp app.apk --class com.example.Auth --json

# Manifest, secrets, taint & diffing
dedex manifest app.apk --attack-surface --json
dedex secrets app.apk --json
dedex taint app.apk --source intent --sink webview --json
dedex diff v1.apk v2.apk --json

# Native & JNI cross-layer analysis
dedex native app.apk --lib libnative.so --fn Java_com_example_Auth_sign
dedex jni-xrefs app.apk --json

# Self-healing verification, learning & reporting
dedex verify app.apk --class com.example.Crypto
dedex learn status
dedex learn evolve --apply
dedex report app.apk --format sarif -o audit.sarif
```

**Exit Codes:** `0` Success, `1` Partial/Fallback warnings (only if `--strict`), `2` Invalid CLI args, `3` Unreadable file.

---

## 2. MCP Server (`dedex mcp`) — 24 Pure-Rust, Never-Fail Tools

`dedex mcp` runs **in-process in a single Rust binary** over `stdio` or `SSE`.

### 2.1 Global MCP Envelope & Guarantees
Every tool accepts optional `timeout_ms` (default `15000`) and returns a uniform JSON envelope:
```json
{
  "ok": true,
  "data": { ... },
  "tier_used": "Tier1_Structured",
  "verification_status": "Verified",
  "assumptions": [],
  "evidence_offsets": ["classes2.dex:0x014a20"],
  "truncated": false,
  "cursor": null
}
```
* **Token-Budgeted Pagination:** List/search/decompile tools accept `limit`, `cursor`, `max_tokens`, and `line_range` so huge obfuscated classes never overflow LLM context.
* **Watchdog & Partial Results:** On timeout or per-method panic, the tool returns partial results + `truncated: true` + fallback tier output rather than hanging or crashing.
* **Session Persistence (`redb`):** Agent symbol renames and indices persist across MCP turns and restarts.

---

### 2.2 Complete 24-Tool Contract (Native Crate + Failure Behavior)

#### A. Package, Manifest & Attack Surface Triage
1. **`dedex_inspect_package`** (`dedex-container`, `dedex-dex`, `dedex-hybrid`)
   * **Inputs:** `path`, `verify_signatures?: bool`
   * **Returns:** Package ID, version code/name, min/target SDK, DEX count/versions, native ABIs, detected hybrid frameworks (Flutter/Hermes/IL2CPP/.NET), APK v1–v4 signature status & SHA-256 cert fingerprints.
   * **Failure Safety:** Tolerates tampered ZIP central directories; reports signature parse anomalies instead of aborting.
2. **`dedex_parse_manifest`** (`dedex-container`)
   * **Inputs:** `path`, `exported_only?: bool`
   * **Returns:** Decoded `AndroidManifest.xml` XML, permissions, `exported=true` Activities/Services/Receivers/Providers, deep links (`intent-filter`), and flags (`debuggable`, `allowBackup`, `usesCleartextTraffic`).
   * **Failure Safety:** Bounds-checked `AXML` chunk parser; skips corrupt unknown chunks with warning.
3. **`dedex_inspect_network_config`** (`dedex-container`)
   * **Inputs:** `path`
   * **Returns:** Parsed `network_security_config.xml` (domain rules, cleartext overrides, custom CA/pinning digests), or clean `"none_configured"` status.
   * **Failure Safety:** Handles binary-encoded or plain XML variants safely.
4. **`dedex_lookup_resource`** (`dedex-container`)
   * **Inputs:** `path`, `query` (`0x7f...` hex ID or `R.string.foo` name), `locale?: string`
   * **Returns:** Resolved resource type, name, locale variants, and values from `resources.arsc`.
   * **Failure Safety:** Lazy-indexes `ARSC` tables with strict string-pool bounds checks.

#### B. Code Exploration & Token-Safe Decompilation
5. **`dedex_search_symbols`** (`dedex-dex`, `dedex-native`, `dedex-hybrid`)
   * **Inputs:** `path`, `pattern` (regex/glob), `scope?: "all"|"dex"|"native"|"hybrid"`, `limit?: u32`, `cursor?: string`
   * **Returns:** Paginated matching classes, methods, fields, native exports, and hybrid symbols (respecting session renames).
   * **Failure Safety:** Regex complexity/timeout guard prevents ReDoS.
6. **`dedex_get_class_outline`** (`dedex-dex`)
   * **Inputs:** `path`, `class_name`
   * **Returns:** Lightweight skeleton (superclass, interfaces, annotations, `@kotlin.Metadata` kind, fields, method signatures) without method bodies.
   * **Failure Safety:** O(1) indexed lookup; never triggers full-class decompilation.
7. **`dedex_decompile_class`** (`dedex-dalvik-ir`)
   * **Inputs:** `path`, `class_name`, `line_start?: u32`, `line_count?: u32`, `include_smali?: bool`
   * **Returns:** Line-sliced Java/Kotlin source with per-method `tier_used` badges and session-applied symbol names.
   * **Failure Safety:** Per-method `catch_unwind` + 5-tier cascade ensures one bad method never hides the rest of the class.
8. **`dedex_decompile_method`** (`dedex-dalvik-ir`, `dedex-verify`)
   * **Inputs:** `path`, `method_sig`, `mode?: "auto"|"smali"|"cfg_dot"`, `verify?: bool`
   * **Returns:** Single-method Java/Kotlin output (or Smali / `.dot` CFG), `tier_used`, `assumptions`, and optional verification status.
   * **Failure Safety:** Guaranteed output via Tier 5 Annotated Smali if Tiers 1–4 hit irreducible CFG or budget limits.
9. **`dedex_search_strings`** (`dedex-dex`, `dedex-container`, `dedex-native`, `dedex-hybrid`)
   * **Inputs:** `path`, `pattern`, `include_xrefs?: bool`, `limit?: u32`, `cursor?: string`
   * **Returns:** Matches across DEX string pools, `ARSC`, `.so` `.rodata`, and Flutter/Hermes/IL2CPP pools with exact referencing methods/offsets.
   * **Failure Safety:** Streams/paginates results under `max_tokens` cap.

#### C. Call Graph, Xrefs & Static Taint Analysis
10. **`dedex_xrefs`** (`dedex-analysis`)
    * **Inputs:** `path`, `symbol`, `direction?: "in"|"out"|"both"`, `limit?: u32`, `cursor?: string`
    * **Returns:** Callers, callees, field reads/writes, and class instantiations with byte offsets.
    * **Failure Safety:** Paginated index query; bounded memory.
11. **`dedex_call_graph`** (`dedex-analysis`)
    * **Inputs:** `path`, `root_symbol`, `max_depth?: u32` (default `4`, max `10`), `direction?: "forward"|"reverse"`
    * **Returns:** Bounded-depth call graph adjacency list from entry points (e.g., exported Receiver) or upward from sensitive sinks.
    * **Failure Safety:** Cycle-aware BFS with hard node/depth caps prevents graph explosion.
12. **`dedex_taint_trace`** (`dedex-analysis`)
    * **Inputs:** `path`, `sources?: string[]` (e.g. `intent`, `prefs`, `network`), `sinks?: string[]` (e.g. `webview`, `sql`, `exec`, `log`, `crypto`), `max_depth?: u32`
    * **Returns:** Ranked source-to-sink dataflow paths with intermediate method hops and `evidence_offsets`.
    * **Failure Safety:** Bounded inter-procedural summary propagation; returns partial paths on timeout.

#### D. Secrets, Crypto & Version Diffing
13. **`dedex_scan_secrets`** (`dedex-analysis`)
    * **Inputs:** `path`, `redact?: bool`, `limit?: u32`, `cursor?: string`
    * **Returns:** Detected API keys, JWTs, hardcoded AES/DES keys/IVs, private keys, and internal/staging URLs with Shannon entropy score & exact file/method offsets.
    * **Failure Safety:** Linear-time DFA regexes (no backtracking ReDoS); optional value masking.
14. **`dedex_find_crypto_patterns`** (`dedex-analysis`)
    * **Inputs:** `path`
    * **Returns:** Standard/custom crypto constants (AES S-boxes, SHA/ChaCha constants) in `.dex`/`.so` and insecure API patterns (`ECB` mode, static IVs, `TrustAllCerts`).
    * **Failure Safety:** Bounded constant-table scanner across DEX and `.so` `.rodata`.
15. **`dedex_diff_apks`** (`dedex-analysis`)
    * **Inputs:** `old_path`, `new_path`, `scope?: "manifest"|"symbols"|"all"`
    * **Returns:** Added/removed permissions, changed exported components, added/removed/modified classes, methods, and native `.so` functions.
    * **Failure Safety:** Streaming hash comparison; avoids full decompilation of unchanged classes.

#### E. Native `.so`, Cross-Layer JNI & Hybrid Runtimes
16. **`dedex_jni_xrefs`** (`dedex-jni`)
    * **Inputs:** `path`, `class_filter?: string`
    * **Returns:** Exact mapping between Java/Kotlin `native` declarations, `Java_*` exports, `RegisterNatives` tables, and `JNIEnv` callbacks (`FindClass`, `GetMethodID`).
    * **Failure Safety:** Falls back to symbol-name matching if `RegisterNatives` pointer table is obfuscated/stripped.
17. **`dedex_decompile_native`** (`dedex-native`)
    * **Inputs:** `path`, `lib_name` (e.g. `lib/arm64-v8a/libfoo.so`), `function` (symbol or hex offset)
    * **Returns:** Pure-Rust SLEIGH → NIR → HIR C pseudocode, resolved strings, and `assumptions`.
    * **Failure Safety:** Falls back to annotated ARM64/ARMv7/x86 disassembly on unknown/privileged instructions.
18. **`dedex_inspect_hybrid`** (`dedex-hybrid`)
    * **Inputs:** `path`, `runtime?: "auto"|"flutter"|"hermes"|"il2cpp"|"dotnet"`, `limit?: u32`, `cursor?: string`
    * **Returns:** Extracted Dart AOT functions/strings (`libapp.so`), Hermes bytecode disassembly/strings (`.hbc`), Unity IL2CPP class/method map (`global-metadata.dat`), or `.NET` IL types.
    * **Failure Safety:** Version-tolerant parsers; reports unsupported snapshot/metadata version cleanly.

#### F. Self-Healing, Emulation, Persistence & Reporting
19. **`dedex_emulate_decrypt`** (`dedex-verify`)
    * **Inputs:** `path`, `method_sig` (or native offset), `args?: any[]`, `max_steps?: u32`
    * **Returns:** Decrypted string/byte output from sandboxed Dalvik/ARM64 micro-emulator + instruction count used.
    * **Failure Safety:** Zero-capability sandbox (no FS/net/syscalls, 16 MB RAM cap, strict fuel limit).
20. **`dedex_verify_method`** (`dedex-verify`)
    * **Inputs:** `path`, `method_sig`
    * **Returns:** 3-stage self-healing result (AST syntax check, embedded Android type check, differential micro-emulation pass/fail + `assumptions`).
    * **Failure Safety:** Never mutates original APK; isolates all panics.
21. **`dedex_annotate_symbol`** (`dedex-core`)
    * **Inputs:** `path`, `original_symbol`, `new_name`, `comment?: string`
    * **Returns:** Confirmation + updated session stats (persisted in `redb`; automatically reflected in subsequent `dedex_decompile_*` calls and exportable as `mapping.txt`).
    * **Failure Safety:** Transactional `redb` write; validates identifier characters.
22. **`dedex_export_report`** (`dedex-analysis`, `dedex-core`)
    * **Inputs:** `path`, `format: "sarif"|"markdown"|"json"`, `output_path?: string`
    * **Returns:** Complete security & decompilation audit report (attack surface, secrets, taint paths, JNI map, Tier stats).
    * **Failure Safety:** Canonical path containment on `output_path` prevents traversal.
23. **`dedex_learn_status`** (`dedex-learn`)
    * **Inputs:** `none`
    * **Returns:** Failure Corpus count, Tier 1–5 distribution, and active synthesized IR rewrite rules.
    * **Failure Safety:** Read-only `redb` query.
24. **`dedex_learn_evolve`** (`dedex-learn`)
    * **Inputs:** `apply?: bool` (default `false` = dry-run)
    * **Returns:** Clustered failure patterns, candidate IR rewrite rules, and Corpus + A/A benchmark gate pass/fail results.
    * **Failure Safety:** Never promotes a rule that fails any Corpus regression or speed gate.

### 2.3 MCP Resources & Prompts
* **MCP Resources:** `dedex://pkg/{id}/manifest`, `dedex://pkg/{id}/class/{name}`, `dedex://pkg/{id}/mapping.txt`
* **MCP Prompts:** `audit-attack-surface`, `trace-secret-to-sink`, `deobfuscate-and-rename`, `bridge-jni-native`

---

## 3. Autonomous Agent (`dedex agent`)
Built-in agentic orchestrator (model-agnostic: works with local Ollama/llama.cpp or cloud APIs) that:
1. Automatically triages an APK (manifest, signatures, packers, hybrid frameworks, JNI surface, secrets, taint).
2. Identifies obfuscated/Tier 2–5 methods, runs targeted micro-emulation or `LLM4Decompile`-style refinement, and persists meaningful symbol renames via `dedex_annotate_symbol`.
3. Proposes and tests new `dedex-learn` rewrite rules against the Failure Corpus.

---

## 4. Standalone Desktop App (`dedex-ui`)
Pure-Rust `egui` desktop application compiled into a single binary:
* **4-Pane Synchronized View:** Package/Resource Tree ↔ Java/Kotlin AST ↔ Annotated Smali / Native C HIR ↔ JNI, Taint & Cross-Reference Inspector.
* **Live Tier & Assumption Badges:** Visually highlights which methods are `Verified` (green), `Self-Healed` (gold), or `Fallback` (amber) with one-click `.dot` CFG graph view and interactive symbol renaming.

---

## 5. Plugin Capacity (Host + RAA Integration)

### 5.1 Hosting Plugins (Extending DeDex)
DeDex supports plugins via **Wasm (wasmtime)** (sandboxed default) or **Native Rust ABI** for:
* Custom APK packers / DEX decryptors.
* Custom obfuscator IR rewrite passes.
* Custom output renderers (e.g., SARIF, Markdown audit reports).

### 5.2 Running as a Plugin inside **RAA**
DeDex integrates into `e:\MCP_Workspace\RAA` via three drop-in mechanisms:
1. **Python Native Extension (`PyO3` / `maturin`):**
   ```python
   import dedex

   pkg = dedex.open("sample.apk")
   print(pkg.manifest().package_name)
   res = pkg.decompile_method("Lcom/example/Main;->check()Z")
   print(res.code, res.tier_used, res.assumptions)
   ```
2. **MCP Sidecar:** Register `dedex mcp` in RAA's MCP config for instant access to all 24 tools.
3. **JSON CLI Bridge:** Invoke `dedex <cmd> --json` from RAA's subprocess runner when process isolation is desired.
