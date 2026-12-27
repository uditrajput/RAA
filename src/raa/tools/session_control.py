"""Native cross-harness session handoff & high-risk action approval MCP tools.

Registers 4 focused, zero-download tools:
- session_handoff_create
- session_handoff_get
- action_approval_request
- action_approval_decide
"""

from __future__ import annotations

from typing import Literal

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
from raa.services.action_approval import ActionApprovalService
from raa.services.experiment_ledger import ExperimentLedgerService
from raa.services.session_handoff import SessionContext, SessionHandoffService


def _handoff_service(ctx: ToolContext) -> SessionHandoffService:
    return SessionHandoffService(ctx.runtime.workspace.root / "session_handoffs.db")


def _approval_service(ctx: ToolContext) -> ActionApprovalService:
    return ActionApprovalService(ctx.runtime.workspace.root / "approvals.db")


class SessionHandoffCreateInput(ToolInput):
    project_id: str = Field(min_length=1, description="Active project ID to snapshot.")
    source_harness: str = Field(
        default="raa",
        description="Originating harness (e.g. claude_code, codex, gemini_cli, antigravity).",
    )
    target_harness: str = Field(
        default="any",
        description="Target harness resuming the work.",
    )
    summary: str = Field(min_length=1, description="Concise summary of current progress.")
    next_steps: list[str] = Field(
        default_factory=list,
        description="Concrete next actions for the resuming harness.",
    )
    evidence_limit: int = Field(default=25, ge=1, le=100)


class SessionHandoffGetInput(ToolInput):
    project_id: str = Field(min_length=1, description="Target project ID.")
    handoff_id: str | None = Field(
        default=None,
        description="Optional specific handoff ID; defaults to the latest handoff.",
    )


class ActionApprovalRequestInput(ToolInput):
    action_name: str = Field(min_length=1, description="Sensitive operation identifier.")
    target: str = Field(min_length=1, description="Target APK, package, device, or file.")
    payload_preview: str = Field(
        min_length=1,
        description="Human-readable preview of the action (secrets are auto-redacted).",
    )
    risk_level: Literal["low", "medium", "high", "critical"] = Field(default="high")
    project_id: str | None = Field(default=None, description="Optional project ID.")
    requested_by: str = Field(default="agent", description="Requesting agent/harness name.")
    ttl_seconds: int = Field(default=900, ge=30, le=86400)


class ActionApprovalDecideInput(ToolInput):
    approval_id: str = Field(min_length=1, description="Pending approval request ID.")
    decision: Literal["approve", "reject", "status"] = Field(
        description="Approve, reject, or inspect status of the approval request."
    )
    decided_by: str = Field(default="operator", description="Reviewer identifier.")
    reason: str = Field(default="", description="Optional decision note.")


async def _session_handoff_create(ctx: ToolContext, args: SessionHandoffCreateInput) -> ToolOutcome:
    project = ctx.runtime.projects.get_or_raise(args.project_id)
    artifacts = ctx.runtime.artifacts.list(args.project_id)
    evidence_rows = ctx.runtime.evidence.list(args.project_id, limit=args.evidence_limit)
    evidence_summary = [
        {
            "id": ev.id,
            "kind": ev.kind,
            "source_tool": ev.source_tool,
            "confidence": ev.confidence.value,
            "summary": ev.summary[:200],
        }
        for ev in evidence_rows
    ]
    ledger = ExperimentLedgerService(ctx.runtime.workspace.root / "experiments.db")
    open_exps = ledger.query_tree(project_id=args.project_id, limit=50)["experiments"]
    sess_ctx = SessionContext(
        session_id=f"sess_{project.id}",
        project_id=project.id,
        profile=ctx.runtime.settings.profile,
        surface="mcp",
        workdir=str(ctx.runtime.workspace.root),
        scopes=frozenset(project.scopes),
    )
    bundle = _handoff_service(ctx).create_handoff(
        project_id=project.id,
        project_name=project.name,
        source_harness=args.source_harness,
        target_harness=args.target_harness,
        summary=args.summary,
        next_steps=args.next_steps,
        artifact_ids=[a.id for a in artifacts],
        evidence_records=evidence_summary,
        open_experiments=open_exps,
        context=sess_ctx,
    )
    return ToolOutcome(data=bundle)


async def _session_handoff_get(ctx: ToolContext, args: SessionHandoffGetInput) -> ToolOutcome:
    ctx.runtime.projects.get_or_raise(args.project_id)
    bundle = _handoff_service(ctx).get_handoff(
        project_id=args.project_id,
        handoff_id=args.handoff_id,
    )
    return ToolOutcome(data=bundle)


async def _action_approval_request(
    ctx: ToolContext, args: ActionApprovalRequestInput
) -> ToolOutcome:
    if args.project_id:
        ctx.runtime.projects.get_or_raise(args.project_id)
    record = _approval_service(ctx).request_approval(
        action_name=args.action_name,
        target=args.target,
        payload_preview=args.payload_preview,
        risk_level=args.risk_level,
        project_id=args.project_id,
        requested_by=args.requested_by,
        ttl_seconds=args.ttl_seconds,
    )
    return ToolOutcome(data=record)


async def _action_approval_decide(ctx: ToolContext, args: ActionApprovalDecideInput) -> ToolOutcome:
    svc = _approval_service(ctx)
    if args.decision == "status":
        return ToolOutcome(data=svc.get_status(args.approval_id))
    record = svc.decide_approval(
        approval_id=args.approval_id,
        decision=args.decision,
        decided_by=args.decided_by,
        reason=args.reason,
    )
    return ToolOutcome(data=record)


def register(registry: CapabilityRegistry) -> None:
    registry.register(
        ToolSpec(
            name="session_handoff_create",
            title="Create Cross-Harness Session Handoff Bundle",
            description=(
                "Snapshot active project metadata, artifact IDs, recent evidence records, "
                "and open/failed debug hypotheses into a SHA-256 digested SQLite handoff bundle "
                "for resuming work across Claude Code, Codex, Gemini CLI, or Antigravity."
            ),
            input_model=SessionHandoffCreateInput,
            handler=_session_handoff_create,
            family="session",
            profiles=CORE,
            scopes=frozenset({PROJECT_READ}),
            annotations=ToolAnnotations(read_only=False),
        )
    )
    registry.register(
        ToolSpec(
            name="session_handoff_get",
            title="Load Cross-Harness Session Handoff Bundle",
            description=(
                "Retrieve the latest or specified SHA-256 verified session handoff bundle "
                "for a project so another harness can resume without re-ingesting artifacts."
            ),
            input_model=SessionHandoffGetInput,
            handler=_session_handoff_get,
            family="session",
            profiles=CORE,
            scopes=frozenset({PROJECT_READ}),
            annotations=ToolAnnotations(read_only=True, idempotent=True),
        )
    )
    registry.register(
        ToolSpec(
            name="action_approval_request",
            title="Request Approval for High-Risk Operation",
            description=(
                "Queue a TTL-bounded, secret-redacted human approval request for sensitive "
                "operations (rebuild/re-sign, debloat uninstall, dynamic hooks) controllable "
                "via MCP, CLI, or Telegram/WhatsApp replies."
            ),
            input_model=ActionApprovalRequestInput,
            handler=_action_approval_request,
            family="safety",
            profiles=CORE,
            scopes=frozenset(),
            annotations=ToolAnnotations(read_only=False),
        )
    )
    registry.register(
        ToolSpec(
            name="action_approval_decide",
            title="Approve, Reject, or Inspect Action Approval",
            description=(
                "Record an explicit approve/reject decision (or query status) for a pending "
                "high-risk action approval request, honoring TTL expiry."
            ),
            input_model=ActionApprovalDecideInput,
            handler=_action_approval_decide,
            family="safety",
            profiles=CORE,
            scopes=frozenset(),
            annotations=ToolAnnotations(read_only=False),
        )
    )
