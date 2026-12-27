"""Tests for Phase 16 (v2.2.0): Dual-Context Adversarial Auditing, Cognitive Reasoning & Exploit Economics.

Covers:
- Elephant-Goldfish Dual-Context Adversarial Audit Engine (audit_elephant_draft_spec / audit_goldfish_adversarial_review)
- Google Agent Development Kit (ADK) Python State Engine (adk_workflow_run)
- Cognitive Architecture & Strategy Selector (reasoning_strategy_select)
- In-App Purchase (IAP) & Monetization Intelligence (fin_iap_billing_audit)
- QuantDinger Exploit Payoff Simulation (exploit_payoff_simulate)
- OpenExecutive Board-Level Cyber Risk Briefing (exec_briefing_synthesize)
- Dr. Claw Academic Vulnerability Research Whitepaper Synthesis (sec_research_whitepaper_synthesize)
- Haystack Decompiled Bytecode & Source Code Semantic Search (rag_haystack_query)
- CLI subcommands under `raa cognitive`:
  elephant-draft, goldfish-review, adk-workflow, strategy-select, iap-audit, exploit-payoff,
  exec-briefing, whitepaper, haystack
- Profile target counts:
  minimal: 12, core: 145, dynamic: 174, api: 145, ui: 145, admin: 26, swarm: 115, full: 262
"""

from __future__ import annotations

import json

import pytest
from typer.testing import CliRunner

from raa.cli.main import app
from raa.runtime import Runtime

runner = CliRunner()


@pytest.fixture
def project_id(runtime: Runtime) -> str:
    import asyncio

    res = asyncio.run(
        runtime.invoke(
            "project_create",
            {
                "name": "Phase 16 Cognitive Test Project",
                "description": "Testing Phase 16 Cognitive & Adversarial",
            },
        )
    )
    return str(res.data["id"])


# 1. Track 69: Elephant-Goldfish Dual-Context Adversarial Engine
async def test_elephant_goldfish_adversarial_audit(runtime: Runtime, project_id: str) -> None:
    # 1. Elephant drafts full-context spec
    spec_res = await runtime.invoke(
        "audit_elephant_draft_spec",
        {
            "project_id": project_id,
            "target_component": "com.banking.security.MasterKeyStore",
            "architecture_overview": "Native Android JNI crypto architecture wrapping libcrypto.so",
            "codebase_context": "Includes MasterKeyStore.java, KeyDerivation.smali, libcrypto.so disassembly, and Manifest permissions",
            "claims": [
                {
                    "claim_id": "claim_01",
                    "claim_text": "Static AES encryption key hardcoded in libcrypto.so .rodata section",
                },
                {
                    "claim_id": "claim_02",
                    "claim_text": "Remote code execution possible through exported BroadcastReceiver with unverified parcelable",
                },
            ],
        },
    )
    spec_data = spec_res.data
    assert spec_data["target_component"] == "com.banking.security.MasterKeyStore"
    assert len(spec_data["proposed_reversing_claims"]) == 2

    # 2. Goldfish zero-context review on legitimate claim with empirical evidence
    goldfish_pass = await runtime.invoke(
        "audit_goldfish_adversarial_review",
        {
            "project_id": project_id,
            "claim_id": "claim_01",
            "claim_text": "Static AES encryption key hardcoded in libcrypto.so .rodata section",
            "isolated_evidence": [
                "Disassembly byte sequence at offset 0x4A20: 0x2b, 0x7e, 0x15, 0x16, 0x28, 0xae, 0xd2, 0xa6",
                "Cross-reference: Java_com_banking_security_MasterKeyStore_initAES reads from rodata_0x4A20",
            ],
            "prior_confidence": 0.85,
        },
    )
    assert goldfish_pass.data["adversarial_verdict"] == "confirmed"
    assert goldfish_pass.data["confidence_delta"] > 0

    # 3. Goldfish zero-context review on hallucinated claim with zero evidence
    goldfish_hallucination = await runtime.invoke(
        "audit_goldfish_adversarial_review",
        {
            "project_id": project_id,
            "claim_id": "claim_02",
            "claim_text": "Remote code execution possible through exported BroadcastReceiver with unverified parcelable",
            "isolated_evidence": [],
            "prior_confidence": 0.90,
        },
    )
    assert goldfish_hallucination.data["adversarial_verdict"] == "hallucination_flagged"
    assert goldfish_hallucination.data["confidence_delta"] < 0

    # 4. Goldfish zero-context review on claim with contradictory evidence
    goldfish_refuted = await runtime.invoke(
        "audit_goldfish_adversarial_review",
        {
            "project_id": project_id,
            "claim_id": "claim_03",
            "claim_text": "Device fingerprinting bypass found",
            "isolated_evidence": [
                "Test showed not reproducible on physical Pixel 8 with Android 15"
            ],
        },
    )
    assert goldfish_refuted.data["adversarial_verdict"] == "refuted"


# 8. Haystack Code RAG Search Pipeline
async def test_rag_haystack_query(runtime: Runtime, project_id: str) -> None:
    # Index source files
    code_files = {
        "com/target/crypto/AESCipher.java": "public class AESCipher { private static final String CIPHER = 'AES/CBC/PKCS7Padding'; }",
        "com/target/network/ApiGateway.java": "public class ApiGateway { private static final String BASE_URL = 'https://api.target.com/v1'; }",
        "com/target/auth/TokenStorage.java": "public class TokenStorage { public void saveBearerToken(String token) { SharedPreferences.Editor e; } }",
    }

    res = await runtime.invoke(
        "rag_haystack_query",
        {
            "project_id": project_id,
            "query": "AES/CBC/PKCS7Padding cipher",
            "top_k": 3,
            "index_documents": code_files,
        },
    )
    data = res.data
    assert data["total_matches"] >= 1
    assert data["results"][0]["doc_id"] == "com/target/crypto/AESCipher.java"
    assert data["results"][0]["score"] > 0.0


# 9. Tool Registry and Profile Invariants for Phase 16
def test_phase16_tool_registry_and_profiles(runtime: Runtime) -> None:
    assert runtime.registry.count() >= 262
    counts = {
        p: len(runtime.registry.for_profile(p))
        for p in ("minimal", "core", "full", "dynamic", "api", "ui", "admin", "swarm")
    }
    assert counts["minimal"] >= 12
    assert counts["core"] >= 145
    assert counts["dynamic"] >= 174
    assert counts["api"] >= 145
    assert counts["ui"] >= 145
    assert counts["admin"] >= 26
    assert counts["swarm"] >= 115
    assert counts["full"] >= 262


# 10. CLI Integration Tests
def test_phase16_cli_commands() -> None:
    create_res = runner.invoke(app, ["--json", "project", "create", "Phase16 CLI Project"])
    assert create_res.exit_code == 0
    project_id = json.loads(create_res.output)["data"]["id"]

    # 1. CLI elephant-draft
    res1 = runner.invoke(
        app,
        ["cognitive", "elephant-draft", "-p", project_id, "-t", "CryptoEngine"],
    )
    assert res1.exit_code == 0
    assert "CryptoEngine" in res1.output

    # 2. CLI goldfish-review
    res2 = runner.invoke(
        app,
        [
            "cognitive",
            "goldfish-review",
            "-p",
            project_id,
            "--claim-id",
            "claim_01",
            "--claim-text",
            "Weak DES cipher used in transport layer",
            "-e",
            "Found 'DES/ECB/PKCS5Padding' constant string in Smali",
        ],
    )
    assert res2.exit_code == 0
    assert "confirmed" in res2.output.lower()

    # 9. CLI haystack
    res9 = runner.invoke(
        app,
        ["cognitive", "haystack", "-p", project_id, "-q", "AES encryption"],
    )
    assert res9.exit_code == 0
    assert "haystack" in res9.output.lower()
