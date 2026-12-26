# System Architecture: DeDex

## 1. Workspace Layout (Cargo Workspace)
DeDex is structured as a modular 15-crate Cargo workspace so it can compile into a single standalone binary, a Python/PyO3 plugin for **RAA**, or embedded library crates.

```text
DeDex/
├── Cargo.toml                  # Workspace manifest
├── crates/
│   ├── dedex-core/             # Core traits, Salsa-style query DB, redb session store, embedded Android API stub trie, assumption types
│   ├── dedex-container/        # Lenient ZIP/APK/AAB/XAPK reader, v1-v4 signature verifier, AXML, ARSC & network_security_config decoders
│   ├── dedex-dex/              # Zero-copy mmap DEX (035-041), ODEX/VDEX/OAT/ART parser & @kotlin.Metadata decoder
│   ├── dedex-dalvik-ir/        # Dalvik -> SSA DIR -> 5-Tier CFG Structuring -> Java/Kotlin AST & Smali emitter
│   ├── dedex-analysis/         # Call graph, xrefs, static source-to-sink taint engine, secret/crypto scanner & APK diffing
│   ├── dedex-native/           # Pure-Rust ELF parser + SLEIGH P-code lifter -> NIR -> HIR -> C pseudocode
│   ├── dedex-jni/              # Cross-layer Java <-> JNIEnv <-> RegisterNatives <-> .so resolver & type propagator
│   ├── dedex-hybrid/           # Flutter (Dart AOT), React Native (Hermes .hbc), Unity (IL2CPP), Xamarin/.NET
│   ├── dedex-verify/           # Sandboxed Dalvik & ARM64/ARMv7 micro-emulator + 3-stage self-healing verifier
│   ├── dedex-learn/            # Failure Corpus (redb/SQLite), structural fingerprinting, IR rule synthesis & A/A bench
│   ├── dedex-plugin/           # Plugin host (Wasm/native ABI) + PyO3/FFI export bindings for RAA
│   ├── dedex-cli/              # Fast JSON/human CLI (`dedex`)
│   ├── dedex-mcp/              # Token-budgeted, watchdog-protected MCP Server (stdio / SSE) with 24 tools
│   ├── dedex-agent/            # Autonomous RE & self-healing agent loop
│   └── dedex-ui/               # Standalone egui desktop GUI
└── docs/                       # Project documentation
```

---

## 2. End-to-End Data Flow

```mermaid
flowchart LR
    Input["APK / AAB / XAPK / DEX / SO"] --> Container["dedex-container\n(mmap, ZIP, AXML, ARSC, Sig)"]
    Container --> Dex["dedex-dex\n(DEX/ART/Kotlin Metadata)"]
    Container --> Native["dedex-native\n(ELF + SLEIGH -> NIR -> HIR)"]
    Container --> Hybrid["dedex-hybrid\n(Flutter, Hermes, IL2CPP, .NET)"]

    Dex --> DalvikIR["dedex-dalvik-ir\n(SSA DIR + 5-Tier Cascade)"]
    DalvikIR <--> JNI["dedex-jni\n(Cross-Layer Type & Xref Bridge)"]
    Native <--> JNI

    DalvikIR --> Analysis["dedex-analysis\n(Call Graph, Taint, Secrets, Diff)"]
    JNI --> Analysis

    DalvikIR --> Verify["dedex-verify\n(3-Stage Self-Healing + Micro-Emulator)"]
    Native --> Verify

    Verify -- "Pass" --> Surfaces["CLI / 24-Tool MCP / Agent / egui UI / RAA Plugin"]
    Analysis --> Surfaces
    Verify -- "Fallback / Mismatch" --> Learn["dedex-learn\n(Failure Corpus & Rule Synthesis)"]
    Learn -- "Promoted IR Rules" --> DalvikIR
```

---

## 3. Key Architectural & Robustness Mechanisms

### 3.1 Lazy On-Demand Query Engine & Persistent Session Store (`dedex-core`)
* **Memory-Mapped Loading (`memmap2`):** APKs and multi-DEX files are mapped directly into virtual memory without copying or decompressing non-requested entries.
* **Incremental Query Memoization:** Driven by pure queries (`parse_dex_header`, `class_outline`, `decompile_method(id, tier)`, `jni_bindings_for_class`).
* **`redb` Session Persistence:** Caches parsed symbol indices, agent-assigned symbol renames (`dedex_annotate_symbol`), comments, and bookmarks across CLI/MCP/UI sessions.
* **`rayon` Work-Stealing + Watchdogs:** Independent methods run in parallel inside `catch_unwind` + memory/time budgets so one pathological method never stalls or crashes a batch.

### 3.2 Embedded Android Type Trie & Compiled SLEIGH Tables (Zero-Config, Zero-External-Tool)
* **Zero External Tool Invariant:** DeDex never invokes JADX, Apktool, Ghidra, Frida, MobSF, or a JVM. Every parser, lifter, analyzer, and micro-emulator is implemented natively in Rust.
* **Embedded Android Type Trie:** Compiles Android API level signatures (classes, methods, field types, inheritance hierarchy) into a compact, read-only **FST/Trie** embedded directly in `dedex-core` (`include_bytes!`), enabling instant, zero-config type inference offline.
* **Embedded Native SLEIGH Tables:** ARM64, ARMv7, x86_64, and x86 instruction semantics are pre-compiled into pure-Rust decoding/P-code tables inside `dedex-native`—no Ghidra installation required.

### 3.3 Token-Budgeted & Evidence-Backed Output Model
Every decompiled or analyzed artifact carries structured metadata:
* `tier_used`: `Tier1_Structured` .. `Tier5_SmaliRaw`
* `assumptions`: Explicit list of any unproven type, dead-branch, or opaque-predicate deductions.
* `verification_status`: `Verified` | `Partial` | `Unverified`
* `evidence_offsets`: Exact DEX/ELF byte offsets for every statement, string, taint hop, and JNI call.
* `pagination`: `cursor`, `truncated`, `total_count` for safe LLM context consumption.

---

## 4. Integration into RAA
DeDex is built as a standalone project (`DeDex/`) that integrates into **RAA** (`e:\MCP_Workspace\RAA`) via three clean paths:
1. **PyO3 Native Python Module (`dedex-plugin`):** RAA's Python runtime imports `dedex` directly (`import dedex`) for zero-overhead, in-process APK/DEX/JNI queries.
2. **MCP Server (`dedex mcp`):** RAA connects to DeDex as a single-binary MCP tool provider (24 tools).
3. **JSON CLI (`dedex --json`):** Subprocess fallback for isolated execution.
