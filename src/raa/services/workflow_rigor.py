"""Native workflow rigor engines: completion gate, two-stage review, skill validator, condition wait.

Pure-Python core module providing zero-download, evidence-backed execution discipline:
- Mandatory completion verification gate (blocks premature "done/verified" claims)
- Two-stage adversarial review (Stage 1: Spec & Evidence Compliance, Stage 2: Quality & Risk)
- Native ``SKILL.md`` manifest validator (checks live MCP tool names against registry)
- Condition-based async waiting utility (replaces blind fixed sleeps with bounded polling)
"""

from __future__ import annotations

import asyncio
import hashlib
import inspect
import json
import re
import time
from collections.abc import Awaitable, Callable
from typing import Any, Literal

from raa.domain.models import Confidence
from raa.registry.models import CapabilityRegistry
from raa.services.evidence import EvidenceService
from raa.services.skills import Skill, SkillService
from raa.services.vault import INJECTION_PATTERNS

_CONTRADICTION_MARKERS = (
    "not reproducible",
    "fallback mock",
    "unverified",
    "false positive",
    "cannot reproduce",
    "contradicts",
    "refuted",
)

_WEAK_EVIDENCE_MARKERS = (
    "heuristic_only",
    "heuristic only",
    "guess",
    "assumed",
    "placeholder",
    "mock",
    "todo",
)

_TOOL_NAME_IN_BACKTICKS = re.compile(r"`([a-z][a-z0-9]*(?:_[a-z0-9]+)+)`")

_VERIFICATION_HEADING_MARKERS = (
    "verif",
    "validat",
    "check",
    "gate",
    "stop",
    "guard",
    "output",
    "criteria",
    "evidence",
)

_SECRET_LIKE_PATTERNS = (
    re.compile(r"AKIA[0-9A-Z]{16}"),
    re.compile(r"ghp_[A-Za-z0-9]{20,}"),
    re.compile(r"sk-[A-Za-z0-9_-]{20,}"),
    re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"),
)


def _sha256_digest(payload: dict[str, Any]) -> str:
    encoded = json.dumps(payload, sort_keys=True, default=str).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def verify_completion_gate(
    *,
    evidence_service: EvidenceService,
    project_id: str,
    claim_summary: str,
    evidence_ids: list[str],
    required_checks: list[dict[str, Any]] | None = None,
    require_observed_confidence: bool = True,
) -> dict[str, Any]:
    """Verify a completion or security claim against real SQLite evidence records.

    Blocks approval unless every required evidence ID exists in ``project_id``,
    confidence requirements are met, no contradiction markers exist, and every
    explicit check passes.
    """
    clean_claim = claim_summary.strip()
    blockers: list[str] = []
    warnings: list[str] = []
    verified_evidence: list[dict[str, Any]] = []
    missing_evidence_ids: list[str] = []
    wrong_project_ids: list[str] = []
    observed_count = 0
    inferred_count = 0

    if not clean_claim:
        blockers.append("claim_summary must be non-empty.")

    unique_ids = list(dict.fromkeys(eid.strip() for eid in evidence_ids if eid.strip()))
    if not unique_ids:
        blockers.append("No evidence_ids provided; completion cannot be approved without proof.")

    for eid in unique_ids:
        record = evidence_service.get(eid)
        if record is None:
            missing_evidence_ids.append(eid)
            blockers.append(f"Evidence ID not found in ledger: {eid}")
            continue
        if record.project_id != project_id:
            wrong_project_ids.append(eid)
            blockers.append(
                f"Evidence ID '{eid}' belongs to project '{record.project_id}', not '{project_id}'."
            )
            continue

        if record.confidence == Confidence.OBSERVED:
            observed_count += 1
        else:
            inferred_count += 1

        summary_lower = record.summary.lower()
        if any(marker in summary_lower for marker in _CONTRADICTION_MARKERS):
            blockers.append(
                f"Evidence ID '{eid}' contains contradiction/unverified marker: '{record.summary[:120]}'."
            )

        verified_evidence.append(
            {
                "id": record.id,
                "kind": record.kind,
                "source_tool": record.source_tool,
                "confidence": record.confidence.value,
                "authority": record.authority.value,
                "summary": record.summary[:240],
                "created_at": record.created_at.isoformat(),
            }
        )

    if require_observed_confidence and verified_evidence and observed_count == 0:
        blockers.append(
            "At least one 'observed' confidence evidence record is required to approve completion."
        )
    elif inferred_count > 0:
        warnings.append(f"{inferred_count} cited evidence record(s) carry non-observed confidence.")

    check_results: list[dict[str, Any]] = []
    for idx, check in enumerate(required_checks or [], start=1):
        name = str(check.get("name") or f"check_{idx}").strip()
        passed = bool(check.get("passed", False))
        detail = str(check.get("detail") or "").strip()
        check_results.append({"name": name, "passed": passed, "detail": detail})
        if not passed:
            reason = f" ({detail})" if detail else ""
            blockers.append(f"Required check failed: {name}{reason}")

    approved = len(blockers) == 0
    verdict: Literal["approved", "blocked"] = "approved" if approved else "blocked"

    result_core: dict[str, Any] = {
        "project_id": project_id,
        "claim_summary": clean_claim,
        "verdict": verdict,
        "approved": approved,
        "evidence_checked": len(unique_ids),
        "evidence_verified_count": len(verified_evidence),
        "observed_evidence_count": observed_count,
        "inferred_evidence_count": inferred_count,
        "missing_evidence_ids": missing_evidence_ids,
        "wrong_project_ids": wrong_project_ids,
        "required_checks_total": len(check_results),
        "required_checks_passed": sum(1 for c in check_results if c["passed"]),
        "check_results": check_results,
        "blockers": blockers,
        "warnings": warnings,
        "verified_evidence": verified_evidence,
    }
    result_core["verification_digest"] = _sha256_digest(result_core)
    return result_core


def run_two_stage_review(
    *,
    claim_id: str,
    claim_text: str,
    isolated_evidence: list[str],
    prior_confidence: float = 0.8,
    severity: str | None = None,
    remediation: str | None = None,
    required_terms: list[str] | None = None,
) -> dict[str, Any]:
    """Perform a two-stage zero-context adversarial review.

    Stage 1 (Spec & Evidence Compliance): checks non-empty evidence, contradictions,
    weak-evidence markers, and required specification terms.
    Stage 2 (Quality & Risk Accuracy): runs only if Stage 1 passes; checks severity
    alignment, secret/injection hygiene, duplicate evidence, and remediation completeness.
    """
    clean_evidence = [e.strip() for e in isolated_evidence if isinstance(e, str) and e.strip()]
    lower_evidence = [e.lower() for e in clean_evidence]
    stage1_issues: list[str] = []
    stage2_issues: list[str] = []

    has_contradiction = any(
        marker in ev for ev in lower_evidence for marker in _CONTRADICTION_MARKERS
    )
    has_weak_only = bool(lower_evidence) and all(
        any(marker in ev for marker in _WEAK_EVIDENCE_MARKERS) for ev in lower_evidence
    )
    no_solid_evidence = len(clean_evidence) == 0

    missing_terms: list[str] = []
    if required_terms:
        joined = f"{claim_text} " + " ".join(clean_evidence)
        joined_low = joined.lower()
        for term in required_terms:
            t = term.strip()
            if t and t.lower() not in joined_low:
                missing_terms.append(t)
        if missing_terms:
            stage1_issues.append(
                f"Missing required spec/evidence terms: {', '.join(missing_terms)}"
            )

    if has_contradiction:
        stage1_issues.append("Contradictory or unverified evidence statement detected.")
    if no_solid_evidence:
        stage1_issues.append("Zero isolated evidence snippets supplied for claim.")
    if has_weak_only:
        stage1_issues.append("Only heuristic/mock/placeholder evidence supplied.")

    stage1_passed = len(stage1_issues) == 0

    # Stage 2 runs strictly when Stage 1 complies
    duplicate_evidence_count = len(clean_evidence) - len(set(lower_evidence))
    injection_hits: list[str] = []
    secret_exposure_detected = False
    stage2_ran = False
    stage2_passed = False
    quality_score = 0.0

    if stage1_passed:
        stage2_ran = True
        quality_score = 100.0

        if duplicate_evidence_count > 0:
            stage2_issues.append(f"Found {duplicate_evidence_count} duplicate evidence snippet(s).")
            quality_score -= 10.0

        combined_evidence = "\n".join(clean_evidence)
        for pat in INJECTION_PATTERNS:
            if re.search(pat, combined_evidence, re.IGNORECASE):
                injection_hits.append(pat)
        if injection_hits:
            stage2_issues.append(
                f"Evidence contains {len(injection_hits)} prompt-injection pattern(s); quarantine before LLM use."
            )
            quality_score -= 25.0

        if any(p.search(combined_evidence) for p in _SECRET_LIKE_PATTERNS):
            secret_exposure_detected = True
            stage2_issues.append("Unredacted secret-like token detected in evidence snippet.")
            quality_score -= 25.0

        if severity is not None:
            sev = severity.strip().lower()
            if (
                sev in {"critical", "high"}
                and len(clean_evidence) < 2
                and len(clean_evidence[0]) < 40
            ):
                stage2_issues.append(
                    f"High/critical severity '{sev}' supported by sparse evidence; add reproducing details."
                )
                quality_score -= 15.0

        if remediation is not None and len(remediation.strip()) < 15:
            stage2_issues.append("Remediation guidance is too brief to be actionable.")
            quality_score -= 10.0

        quality_score = max(0.0, round(quality_score, 1))
        stage2_passed = len(stage2_issues) == 0

    verdict: Literal["confirmed", "refuted", "inconclusive", "hallucination_flagged"]
    if has_contradiction:
        verdict = "refuted"
        conf_delta = -0.7
        criticism = "Stage 1 (Spec/Evidence) failed: contradictory statements detected in evidence."
    elif no_solid_evidence or has_weak_only:
        verdict = "hallucination_flagged"
        conf_delta = -0.8
        criticism = "Stage 1 (Spec/Evidence) failed: no empirical evidence supporting this claim."
    elif not stage1_passed:
        verdict = "inconclusive"
        conf_delta = -0.3
        criticism = "Stage 1 (Spec/Evidence) incomplete: " + "; ".join(stage1_issues)
    elif stage2_passed:
        verdict = "confirmed"
        conf_delta = round(min(0.2, max(0.05, 1.0 - prior_confidence)), 3)
        criticism = "Stage 1 (Spec/Evidence) and Stage 2 (Quality/Risk) both passed."
    else:
        verdict = "inconclusive"
        conf_delta = -0.1
        criticism = "Stage 1 passed, Stage 2 (Quality/Risk) flagged issues: " + "; ".join(
            stage2_issues
        )

    return {
        "claim_id": claim_id,
        "verdict": verdict,
        "confidence_delta": conf_delta,
        "criticism": criticism,
        "stage1_spec_compliance": {
            "passed": stage1_passed,
            "missing_terms": missing_terms,
            "has_contradiction": has_contradiction,
            "has_weak_only_evidence": has_weak_only,
            "evidence_count": len(clean_evidence),
            "issues": stage1_issues,
        },
        "stage2_quality_risk": {
            "ran": stage2_ran,
            "passed": stage2_passed,
            "quality_score": quality_score,
            "duplicate_evidence_count": duplicate_evidence_count,
            "injection_risk": len(injection_hits) > 0,
            "injection_pattern_count": len(injection_hits),
            "secret_exposure_detected": secret_exposure_detected,
            "issues": stage2_issues,
        },
    }


def validate_skill_manifest(skill: Skill, registered_tools: set[str]) -> dict[str, Any]:
    """Validate a single discovered ``SKILL.md`` against live RAA registry tools and quality rules."""
    errors: list[str] = []
    warnings: list[str] = []

    if not skill.description.strip() or len(skill.description.strip()) < 20:
        warnings.append("Description is shorter than 20 chars; trigger precision may suffer.")

    if not skill.version.strip():
        errors.append("Missing frontmatter 'version'.")

    declared_tools = list(skill.tools)
    invalid_declared = [t for t in declared_tools if t not in registered_tools]
    for tool_name in invalid_declared:
        errors.append(f"Frontmatter references unknown/removed tool: '{tool_name}'.")

    # Find snake_case backticked tokens that look like tool names inside SKILL.md body
    mentioned_candidates = sorted(set(_TOOL_NAME_IN_BACKTICKS.findall(skill.content)))
    invalid_body_tools = [
        tok
        for tok in mentioned_candidates
        if tok not in registered_tools
        and (
            tok in invalid_declared
            or tok.startswith(
                (
                    "sec_",
                    "dedex_",
                    "ui_",
                    "api_",
                    "dyn_",
                    "rn_",
                    "net_",
                    "mcp_",
                    "audit_",
                    "workflow_",
                )
            )
        )
    ]
    for tok in invalid_body_tools:
        if tok not in invalid_declared:
            warnings.append(f"Body mentions unregistered tool-like identifier: '{tok}'.")

    headings = [line.strip().lower() for line in skill.content.splitlines() if line.startswith("#")]
    has_verification_section = any(
        any(marker in h for marker in _VERIFICATION_HEADING_MARKERS) for h in headings
    )
    if not has_verification_section:
        warnings.append("No verification/validation/output-criteria heading detected.")

    body_lines = [line for line in skill.content.splitlines() if line.strip()]
    if len(body_lines) < 10:
        warnings.append("Skill instructions appear very brief (< 10 non-empty lines).")

    valid = len(errors) == 0
    return {
        "id": skill.id,
        "name": skill.name,
        "version": skill.version,
        "valid": valid,
        "declared_tools_count": len(declared_tools),
        "invalid_declared_tools": invalid_declared,
        "invalid_body_tools": invalid_body_tools,
        "has_verification_section": has_verification_section,
        "line_count": len(body_lines),
        "errors": errors,
        "warnings": warnings,
    }


def validate_all_skills(
    *,
    skill_service: SkillService,
    registry: CapabilityRegistry,
) -> dict[str, Any]:
    """Validate all discoverable skills against the live capability registry."""
    registered_tools = {spec.name for spec in registry.all()}
    skills = skill_service.discover()
    reports = [validate_skill_manifest(sk, registered_tools) for sk in skills]
    passed_count = sum(1 for r in reports if r["valid"])
    warning_count = sum(len(r["warnings"]) for r in reports)
    error_count = sum(len(r["errors"]) for r in reports)

    return {
        "total_skills": len(reports),
        "valid_skills": passed_count,
        "invalid_skills": len(reports) - passed_count,
        "total_errors": error_count,
        "total_warnings": warning_count,
        "all_valid": error_count == 0,
        "skills": reports,
    }


async def wait_for_condition(
    predicate: Callable[[], Awaitable[tuple[bool, Any]] | tuple[bool, Any]],
    *,
    timeout_seconds: float = 10.0,
    poll_interval_seconds: float = 0.05,
    max_interval_seconds: float = 0.5,
    backoff_factor: float = 1.2,
    description: str = "condition",
) -> dict[str, Any]:
    """Poll ``predicate`` until it returns ``(True, state)`` or ``timeout_seconds`` elapses.

    Replaces brittle fixed sleeps with bounded condition-based waiting and captures
    diagnostics on timeout.
    """
    start = time.monotonic()
    deadline = start + max(0.0, timeout_seconds)
    interval = max(0.005, poll_interval_seconds)
    attempts = 0
    last_state: Any = None
    last_error: str | None = None

    while True:
        attempts += 1
        try:
            outcome = predicate()
            if inspect.isawaitable(outcome):
                met, last_state = await outcome
            else:
                met, last_state = outcome
            last_error = None
            if met:
                elapsed = round(time.monotonic() - start, 4)
                return {
                    "satisfied": True,
                    "description": description,
                    "attempts": attempts,
                    "elapsed_seconds": elapsed,
                    "state": last_state,
                }
        except Exception as exc:
            last_error = f"{type(exc).__name__}: {exc}"

        now = time.monotonic()
        if now >= deadline:
            elapsed = round(now - start, 4)
            return {
                "satisfied": False,
                "description": description,
                "attempts": attempts,
                "elapsed_seconds": elapsed,
                "timeout_seconds": timeout_seconds,
                "last_state": last_state,
                "last_error": last_error,
            }

        sleep_for = min(interval, max(0.0, deadline - now))
        await asyncio.sleep(sleep_for)
        interval = min(max_interval_seconds, interval * max(1.0, backoff_factor))
