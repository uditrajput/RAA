"""Native workflow rigor MCP tools.

Registers 4 focused, zero-download tools:
- workflow_completion_gate_verify
- workflow_debug_session_step
- workflow_parallel_triage_run
- skill_validate_all
"""

from __future__ import annotations

from typing import Any, Literal

from pydantic import Field

from raa.policy.scopes import PROJECT_READ
from raa.registry.models import (
    CapabilityRegistry,
    ToolAnnotations,
    ToolContext,
    ToolInput,
    ToolOutcome,
    ToolSpec,
)
from raa.registry.profiles import CORE
from raa.services.experiment_ledger import ExperimentLedgerService
from raa.services.orchestrator import SmartOrchestratorService
from raa.services.workflow_rigor import validate_all_skills, verify_completion_gate


class CompletionGateVerifyInput(ToolInput):
    project_id: str = Field(min_length=1, description="Target project ID.")
    claim_summary: str = Field(
        min_length=1, description="Completion or security claim requiring proof."
    )
    evidence_ids: list[str] = Field(
        default_factory=list,
        description="Evidence record IDs backing this claim.",
    )
    required_checks: list[dict[str, Any]] = Field(
        default_factory=list,
        description="Explicit checks as objects with {name, passed, detail}.",
    )
    require_observed_confidence: bool = Field(
        default=True,
        description="Require at least one 'observed' confidence evidence record.",
    )


class DebugSessionStepInput(ToolInput):
    project_id: str = Field(min_length=1, description="Target project ID.")
    phase: Literal[
        "root_cause_trace",
        "pattern_comparison",
        "hypothesis_test",
        "fix_verification",
    ] = Field(description="Current phase in the 4-phase systematic debugging protocol.")
    symptom: str = Field(min_length=1, description="Observed crash, failure, or anomaly.")
    hypothesis: str = Field(min_length=1, description="Single testable hypothesis.")
    evidence_notes: list[str] = Field(
        default_factory=list,
        description="Concrete evidence or trace notes gathered for this phase.",
    )
    action_type: str = Field(default="debug_step", description="Action category.")
    outcome: Literal["passed", "failed", "inconclusive"] | None = Field(
        default=None,
        description="Optional verification outcome for this step.",
    )
    parent_id: str | None = Field(
        default=None,
        description="Optional parent experiment ID for branching.",
    )
    record_step: bool = Field(
        default=True,
        description="Persist this debugging step to the project's SQLite experiment ledger.",
    )


class ParallelTriageRunInput(ToolInput):
    tasks: list[dict[str, Any]] = Field(
        min_length=1,
        max_length=16,
        description="Independent read-only tool tasks: [{tool, arguments, label}].",
    )
    profile: str = Field(
        default="full",
        description="Profile context used for invoking each read-only tool.",
    )
    max_concurrency: int = Field(
        default=4,
        ge=1,
        le=8,
        description="Maximum number of concurrent read-only tool calls.",
    )


class SkillValidateAllInput(ToolInput):
    """No arguments required to validate all discovered skills."""


async def _workflow_completion_gate_verify(
    ctx: ToolContext, args: CompletionGateVerifyInput
) -> ToolOutcome:
    ctx.runtime.projects.get_or_raise(args.project_id)
    result = verify_completion_gate(
        evidence_service=ctx.runtime.evidence,
        project_id=args.project_id,
        claim_summary=args.claim_summary,
        evidence_ids=args.evidence_ids,
        required_checks=args.required_checks,
        require_observed_confidence=args.require_observed_confidence,
    )
    return ToolOutcome(data=result, warnings=result["warnings"])


async def _workflow_debug_session_step(
    ctx: ToolContext, args: DebugSessionStepInput
) -> ToolOutcome:
    ctx.runtime.projects.get_or_raise(args.project_id)
    ledger = ExperimentLedgerService(ctx.runtime.workspace.root / "experiments.db")
    result = ledger.diagnose_debug_session(
        project_id=args.project_id,
        phase=args.phase,
        symptom=args.symptom,
        hypothesis=args.hypothesis,
        evidence_notes=args.evidence_notes,
        action_type=args.action_type,
        outcome=args.outcome,
        parent_id=args.parent_id,
        record_step=args.record_step,
    )
    warnings: list[str] = []
    if result["duplicate_failure_warning"]:
        warnings.append(
            "Similar hypothesis previously failed in this project; adjust approach before retrying."
        )
    return ToolOutcome(data=result, warnings=warnings)


async def _workflow_parallel_triage_run(
    ctx: ToolContext, args: ParallelTriageRunInput
) -> ToolOutcome:
    result = await SmartOrchestratorService().run_parallel_read_only_tasks(
        runtime=ctx.runtime,
        tasks=args.tasks,
        profile=args.profile,
        max_concurrency=args.max_concurrency,
    )
    warnings: list[str] = []
    if result["failed"] > 0:
        warnings.append(f"{result['failed']} of {result['total_tasks']} parallel task(s) failed.")
    return ToolOutcome(data=result, warnings=warnings)


async def _skill_validate_all(ctx: ToolContext, args: SkillValidateAllInput) -> ToolOutcome:
    _ = args
    result = validate_all_skills(
        skill_service=ctx.runtime.skills,
        registry=ctx.runtime.registry,
    )
    return ToolOutcome(data=result)


def register(registry: CapabilityRegistry) -> None:
    registry.register(
        ToolSpec(
            name="workflow_completion_gate_verify",
            title="Verify Completion Gate Against Project Evidence",
            description=(
                "Mandatory proof gate that validates a claim or completion report against real "
                "SQLite evidence records, confidence levels, contradiction checks, and explicit "
                "assertions before approving completion."
            ),
            input_model=CompletionGateVerifyInput,
            handler=_workflow_completion_gate_verify,
            family="workflow",
            profiles=CORE,
            scopes=frozenset({PROJECT_READ}),
            annotations=ToolAnnotations(read_only=True, idempotent=True),
        )
    )
    registry.register(
        ToolSpec(
            name="workflow_debug_session_step",
            title="Advance 4-Phase Systematic Debugging Session",
            description=(
                "Enforces structured 4-phase root-cause debugging (root_cause_trace, "
                "pattern_comparison, hypothesis_test, fix_verification) and checks prior failed "
                "hypotheses in the SQLite experiment ledger to avoid dead-end retries."
            ),
            input_model=DebugSessionStepInput,
            handler=_workflow_debug_session_step,
            family="workflow",
            profiles=CORE,
            scopes=frozenset({PROJECT_READ}),
            annotations=ToolAnnotations(read_only=False),
        )
    )
    registry.register(
        ToolSpec(
            name="workflow_parallel_triage_run",
            title="Execute Independent Read-Only Tools in Parallel",
            description=(
                "Dispatches multiple independent read-only RAA MCP tools concurrently with "
                "bounded semaphore concurrency and isolated per-task error handling. Refuses "
                "mutating tools."
            ),
            input_model=ParallelTriageRunInput,
            handler=_workflow_parallel_triage_run,
            family="workflow",
            profiles=CORE,
            scopes=frozenset(),
            annotations=ToolAnnotations(read_only=True),
        )
    )
    registry.register(
        ToolSpec(
            name="skill_validate_all",
            title="Validate All SKILL.md Manifests Against Registry",
            description=(
                "Audits all discovered SKILL.md files for frontmatter completeness, valid live "
                "MCP tool references, stale/removed tool names, and verification sections."
            ),
            input_model=SkillValidateAllInput,
            handler=_skill_validate_all,
            family="skills",
            profiles=CORE,
            scopes=frozenset(),
            annotations=ToolAnnotations(read_only=True, idempotent=True),
        )
    )
