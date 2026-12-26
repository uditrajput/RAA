# Security & Audit Plan: DeDex

DeDex routinely processes **untrusted, tampered, and malicious APKs/binaries** and exposes an **MCP server** to AI agents. Security and robustness are first-class architectural invariants.

---

## 1. Threat Model

| Threat Vector | Risk | Mitigation in DeDex |
| :--- | :--- | :--- |
| **ZIP Bomb / Polyglot APK** | Memory/disk exhaustion via huge uncompressed ratios or overlapping entries | Strict per-entry & total uncompressed byte quotas; streaming/bounded decompression; no blind extract-to-disk |
| **Malformed AXML / ARSC / DEX / ELF** | Integer overflow, out-of-bounds slice panic, infinite ULEB128/offset loops | 100% safe Rust (`#![forbid(unsafe_code)]` in all parser crates); checked arithmetic (`checked_add`, `get()`); bounded recursion/loop counters |
| **Obfuscated CFG / Taint DoS** | Exponential blowup or stack overflow in loop/region structuring or taint/call-graph BFS | Per-method instruction & time budgets; iterative (non-recursive) graph algorithms; bounded BFS depth; automatic Tier 2/5 fallback |
| **Malicious Payload in Micro-Emulator** | Host filesystem, network, or process escape during Tier 4/Stage 3 emulation | **Zero-capability sandbox:** `dedex-verify` has no syscalls, no host FS, no network, strict memory cap (16 MB), and deterministic fuel/step limit |
| **Path Traversal on Export (`dedex decomp -o`)** | Class/resource names containing `../` or Windows reserved names overwriting host files | Canonical path sanitization; reject/mangle traversal segments; enforce output root containment |
| **MCP / Agent Prompt Injection** | Malicious strings inside APK (`AndroidManifest.xml`, class names, comments) hijacking AI agents | Strict JSON schema wrapping; treat all extracted APK strings as untrusted data; never auto-execute shell commands or code derived from APK content |
| **MCP Context Exhaustion / Hang** | Huge classes or regexes hanging MCP server or overflowing LLM context | Watchdog `timeout_ms` (default 15s) with partial results; token-budgeted pagination (`limit`, `cursor`, `max_tokens`) |
| **Secret Exposure in Logs/Reports** | Accidental leakage of discovered keys in shared MCP/CI logs | Optional `--redact-secrets` mode masking matched secret values while preserving offset & type metadata |
| **Untrusted Plugins** | Malicious third-party decryptor plugin compromising host | Default plugin runtime is **Wasm (`wasmtime`)** with WASI capabilities disabled unless explicitly granted |

---

## 2. Supply-Chain & Binary Hardening
* **`#![forbid(unsafe_code)]`** enforced across `dedex-container`, `dedex-dex`, `dedex-dalvik-ir`, `dedex-analysis`, `dedex-mcp`, and `dedex-cli`. (Any `unsafe` required by `memmap2` or `PyO3` FFI is isolated in minimal, audited wrapper modules).
* **Automated Audits in CI:**
  * `cargo audit` (RustSec advisory DB)
  * `cargo deny` (license & duplicate/vulnerable crate policy)
  * `cargo clippy -- -D warnings`
* **Reproducible Builds & Provenance:** Pin `Cargo.lock`, sign release binaries, and generate SBOM (`cargo-cyclonedx`).
