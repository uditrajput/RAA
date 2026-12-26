# Testing & Verification Strategy: DeDex

## 1. Testing Pyramid

### 1.1 Unit & Property-Based Testing (`cargo test` + `proptest`)
* **Container & Resource Parsers:** Round-trip tests for `AXML`, `ARSC`, `network_security_config.xml`, ZIP central directory edge cases, and APK v1–v4 signatures.
* **Dalvik & Native IR:** Opcode-by-opcode lifting tests for DEX `035`–`041`, Kotlin `@Metadata`, and ARM64/ARMv7 SLEIGH instructions.
* **Analysis & MCP:** Unit tests for call-graph BFS bounds, taint source-to-sink paths, secret regexes, APK diffing, `redb` session annotation persistence, and MCP token-budgeted pagination/timeout watchdogs.
* **Property Tests:** Random valid/semi-valid CFG generation verifying that the 5-Tier Cascade **always** terminates and produces non-empty output.

### 1.2 Continuous Fuzzing (`cargo-fuzz` / `libFuzzer`)
Dedicated fuzz targets running in CI and nightly:
* `fuzz_apk_zip`: Malformed/tampered ZIP headers and zip-bomb bounds.
* `fuzz_axml_arsc`: Corrupt binary XML and resource chunk trees.
* `fuzz_dex_parser`: Truncated headers, cyclic type/proto IDs, invalid ULEB128.
* `fuzz_dalvik_cfg`: Arbitrary bytecode sequences fed into `dedex-dalvik-ir` (must **never** panic or OOM).
* `fuzz_elf_native`: Corrupt ELF sections/relocations fed into `dedex-native`.

### 1.3 Differential Testing (Golden & Cross-Engine)
* **Compiler Round-Trip Suite:** Compile reference Java + Kotlin + C/JNI test apps with `d8`/`r8`/`kotlinc`/`ndk-clang`, decompile with DeDex, and verify behavioral equivalence via `dedex-verify`.
* **Cross-Decompiler Comparison:** Compare class/method coverage and structural accuracy against `JADX` and `Vineflower` on open-source F-Droid APKs—tracking `Tier 1 %` and `Method Completion %` (target: `100%`).

### 1.4 Self-Evolving Failure Corpus Regression Gate
* Every bug fix or `dedex-learn` synthesized rule must pass the full **Failure Corpus** (`tests/corpus/failures/`) before merge.
* Verify that fixing an obfuscated pattern does not cause any previously Tier-1 method to regress to Tier 2–5.

### 1.5 A/A Noise-Controlled Performance Benchmarks (`criterion`)
Inspired by `fast-anything`:
* Cold open (`memmap2` + manifest + class index) on 10 MB, 50 MB, and 200 MB APKs.
* Single-method decompilation latency (`p50`, `p99`) and MCP tool response latency.
* Parallel full-DEX throughput (`methods/sec`).
* A/A control runs ensure benchmark variance is isolated from real regressions.

---

## 2. CI/CD Quality Gates
Every PR must pass:
1. `cargo fmt --check` & `cargo clippy --all-targets -- -D warnings`
2. `cargo test --workspace`
3. `cargo audit` & `cargo deny check`
4. Failure Corpus regression suite (`0` regressions)
5. RAA `PyO3` & 24-tool MCP integration smoke test
