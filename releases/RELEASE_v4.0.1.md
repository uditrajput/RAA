# Release v4.0.1 — RAA: Native Zero-Download Core Engines, DeDex Integration & Security Hardening

<p align="center">
  <img src="../images/RAA_v4.0.1_release.png" alt="RAA v4.0.1 Release Banner" width="100%">
</p>

**Release Date:** December 26, 2026  
**Tag:** `v4.0.1`  
**Milestone:** Phase 22 (Zero-Download Native Core Engines & Security Hardening)  
**Total Implemented Tools:** **387** (Streamlined by removing 32 duplicate/non-relevant tools, replacing redundant external connectors natively, and adding workflow rigor, cross-harness handoffs, action approvals, Android settings/freeze/split-backup, iOS IPA signing & read-only firmware container inspection)  
**Total CLI Commands:** **347**  
**Tests Passing:** 804 (100% pass rate, 0 warnings)

---

## 📊 Quantified Additions in v4.0.1

| Subsystem Component | v4.0.0 Baseline | v4.0.1 Production | Net Added in v4.0.1 | Primary Architectural Focus |
| :--- | :---: | :---: | :---: | :--- |
| 🛠️ **Implemented MCP Tools** | **379** | **387** | **+50 Added / -32 Deduplicated** | Native DeDex DEX/JNI Engine + Zero-Download Core Security, Hermes, OSV, HTTP/Network, HAR/Multi-Language API, Experiment Ledger, Compliance, UI Snapshot, Trace Bundle & Host Doctor Tools (with 6 core-superseded duplicates & 26 non-RAA tools removed) |
| 💻 **CLI Commands** | **345** | **347** | **+34 Added / -32 Removed** | Native security, API collection, source indexing/passage, experiment ledger, workflow rigor, session handoff, approval queue, compliance, UI snapshot, trace bundle, host doctor, and DEX commands |
| 🧹 **External Connector Cleanup** | **21 Connectors** | **9 Connectors** | **-12 Redundant** | Removed redundant external connectors and standalone tool downloads — now implemented natively in RAA core |

---

## Executive Summary

**RAA v4.0.1** eliminates external binary and MCP connector dependencies for core mobile security, bytecode decompilation, OSINT, and verification workflows by embedding them **natively in RAA's pure-Python core**.

### 1. Native DeDex DEX & JNI Reversing Engine
- Full native integration of **DeDex** (`src/raa/services/dedex_service.py`, `src/raa/tools/dedex.py`) for fast pure-Python DEX inspection, cross-references (`dedex_find_xrefs`), JNI bridge mapping (`dedex_jni_xrefs`), and billing/agentic scanning without external JVM dependencies.

### 2. Native Zero-Download Core Security, Hermes & OSINT Engines (`src/raa/tools/core_intel.py`)
- **Inter-Procedural Dalvik Taint Analysis (`sec_dalvik_taint_analyze` / `raa sec-dalvik-taint`):** Cycle-safe bounded BFS source-to-sink taint engine across Dalvik/Smali call graphs with sanitizer recognition (`src/raa/services/security/taint_engine.py`).
- **Verified Secret & Entropy Scanner (`sec_verified_secrets_scan` / `raa sec-verified-secrets`):** Structural/format verifiers for AWS, GCP, GitHub, Stripe, Slack, JWT, PEM, and Firebase credentials plus Shannon entropy scoring with automatic redaction (`src/raa/services/security/secret_scanner.py`).
- **Pure-Python Hermes `.hbc` Bytecode Parser & Decompiler (`rn_hermes_native_decompile`):** Native `.hbc` header, string table, overflow table, and function opcode disassembly into pseudo-JS with secret harvesting (`src/raa/services/framework_adapters/hermes_decompiler.py`).
- **OSV & Google Play SDK Vulnerability Audit (`sec_osv_sdk_audit` / `raa sec-osv-audit`):** Maven/Gradle coordinate extraction from APKs with offline Play SDK/CVE advisories and optional live `api.osv.dev` batch queries (`src/raa/services/security/osv_intel.py`).
- **Pre-Submission Store Compliance Audit (`sec_store_compliance_audit` / `raa sec-store-compliance`):** Pure-Python Google Play (`targetSdkVersion`, restricted permissions, `debuggable`, cleartext traffic, 16KB ELF `p_align`) and Apple App Store (`Info.plist` privacy usage keys) compliance checks (`src/raa/services/security/store_compliance.py`).
- **HAR-to-OpenAPI & Multi-Language Client Synthesis (`api_har_ingest_synthesize` / `raa api-har-synthesize`, upgraded `api_generate_client`):** Ingests `.har` captures, filters static/telemetry noise, infers redacted auth/pagination patterns, and generates typed clients in **Python, TypeScript, Go, and Kotlin** (`src/raa/services/api/har_synthesizer.py`, `src/raa/services/api/client_gen.py`).
- **Port, TLS & Banner CVE Audit + Domain OSINT (`net_port_service_audit`, `net_osint_recon` / `raa net-port-audit`, `raa net-osint-recon`):** Async TCP/TLS probing with banner CVE mapping and DoH/RDAP/`crt.sh` subdomain recon (`src/raa/services/security/network_audit.py`).
- **Native HTTPS Web Search & Threat Intel (`net_web_search`, `net_threat_intel_lookup` / `raa net-web-search`, `raa net-threat-intel`):** Built-in HTTPS search (DuckDuckGo / validated SearXNG) and Abuse.ch MalwareBazaar / URLhaus IOC reputation lookups (`src/raa/services/security/osv_intel.py`).

### 3. Workflow Rigor, Cross-Harness Continuity, Approvals & Invariants
- **Completion Proof Gate & Two-Stage Review:** Mandatory evidence-backed approval gate (`workflow_rigor.py`) and upgraded two-stage review separating spec/evidence compliance from quality/risk hygiene.
- **4-Phase Systematic Debugging & Parallel Read-Only Triage:** Root-cause debugging backed by the SQLite experiment ledger with failed-hypothesis deduplication, reusable async condition-based waiting, and bounded parallel read-only dispatch with an independent `reviewer_gate`.
- **Cross-Harness Session Handoffs & HITL Action Approvals:** SHA-256 integrity-verified SQLite session handoff bundles (`session_handoff.py`), TTL-bounded secret-redacted action approval queue (`action_approval.py`), and inbound Telegram/WhatsApp `approve <id>` / `reject <id>` support.
- **Native FTS5/BM25 Source Search, API Collection Runner & Expanded Packer Fingerprinting:** Local SQLite FTS5/BM25 index & exact line-range passage reader (`source_search_native.py`), SSRF-safe API collection runner (`collection_runner.py`), and 20+ packer/protector/obfuscator/compiler rules (`packer_detector.py`).
- **Skill Manifest Validator & AST Architecture Invariants:** Automated `SKILL.md` validation against live registry tools and AST checks enforcing `services/` layer isolation and banning `os.system` / `shell=True`.

### 4. Security Audit & Quality Gates
- SSRF & DNS-rebinding guards blocking `http://`, `localhost`, `.local`, `.internal`, and non-public IP ranges.
- XML `<!DOCTYPE`/`<!ENTITY` rejection (XXE mitigation) and `html.escape(..., quote=True)` (stored XSS mitigation).
- `ToolInput` (`extra="forbid"`) across all **387** MCP tools, `Workspace` path containment, and `ruff` + `mypy --strict` + `pytest -W default` passing with **0 warnings** and **0 errors**.
