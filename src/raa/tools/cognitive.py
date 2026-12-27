"""Phase 16 Tools: Dual-Context Adversarial Auditing & RAG Search.

Registers 3 tools:
- audit_elephant_draft_spec
- audit_goldfish_adversarial_review
- rag_haystack_query
"""

from __future__ import annotations

from typing import Any

from pydantic import Field

from raa.policy.scopes import PROJECT_READ, PROJECT_WRITE
from raa.registry.models import (
    CapabilityRegistry,
    ToolAnnotations,
    ToolContext,
    ToolInput,
    ToolOutcome,
    ToolSpec,
)
from raa.registry.profiles import CORE

# --- Input Models ---


class AuditElephantDraftSpecInput(ToolInput):
    project_id: str = Field(min_length=1, description="Target project ID.")
    target_component: str = Field(
        min_length=1, description="Target class, component or native library."
    )
    architecture_overview: str = Field(
        min_length=1, description="Elephant broad architectural overview."
    )
    codebase_context: str = Field(min_length=1, description="Comprehensive codebase context.")
    claims: list[dict[str, Any]] = Field(
        default_factory=list, description="Reversing hypotheses and findings."
    )


class AuditGoldfishAdversarialReviewInput(ToolInput):
    project_id: str = Field(min_length=1, description="Target project ID.")
    claim_id: str = Field(min_length=1, description="Identifier of the claim under review.")
    claim_text: str = Field(min_length=1, description="Claim text to be adversarially examined.")
    isolated_evidence: list[str] = Field(
        description="Strictly isolated evidence snippets with zero prior chat context."
    )
    prior_confidence: float = Field(
        default=0.8, ge=0.0, le=1.0, description="Prior confidence score."
    )


class RagHaystackQueryInput(ToolInput):
    project_id: str = Field(min_length=1, description="Target project ID.")
    query: str = Field(
        min_length=1, description="Semantic or keyword query across decompiled codebase."
    )
    top_k: int = Field(default=5, ge=1, le=50, description="Number of results to return.")
    index_documents: dict[str, str] | None = Field(
        default=None, description="Optional code files to index."
    )


# --- Handlers ---


async def _audit_elephant_draft_spec(
    ctx: ToolContext, args: AuditElephantDraftSpecInput
) -> ToolOutcome:
    spec = ctx.runtime.cognitive.draft_elephant_spec(
        project_id=args.project_id,
        target_component=args.target_component,
        architecture_overview=args.architecture_overview,
        codebase_context=args.codebase_context,
        claims=args.claims,
    )
    return ToolOutcome(data=spec.model_dump())


async def _audit_goldfish_adversarial_review(
    ctx: ToolContext, args: AuditGoldfishAdversarialReviewInput
) -> ToolOutcome:
    review = ctx.runtime.cognitive.review_goldfish_adversarial(
        project_id=args.project_id,
        claim_id=args.claim_id,
        claim_text=args.claim_text,
        isolated_evidence=args.isolated_evidence,
        prior_confidence=args.prior_confidence,
    )
    return ToolOutcome(data=review.model_dump())


async def _rag_haystack_query(ctx: ToolContext, args: RagHaystackQueryInput) -> ToolOutcome:
    if args.index_documents:
        ctx.runtime.cognitive.index_code_documents(args.project_id, args.index_documents)
    results = ctx.runtime.cognitive.query_haystack_rag(
        project_id=args.project_id,
        query=args.query,
        top_k=args.top_k,
    )
    return ToolOutcome(data=results)


# --- Register Function ---


def register(registry: CapabilityRegistry) -> None:
    registry.register(
        ToolSpec(
            name="audit_elephant_draft_spec",
            title="Draft Full-Context Reversing Specification",
            description="Drafts comprehensive reverse-engineering and patch specifications using complete codebase context.",
            input_model=AuditElephantDraftSpecInput,
            handler=_audit_elephant_draft_spec,
            family="cognitive",
            profiles=CORE,
            scopes=frozenset({PROJECT_READ, PROJECT_WRITE}),
            annotations=ToolAnnotations(read_only=False),
        )
    )
    registry.register(
        ToolSpec(
            name="audit_goldfish_adversarial_review",
            title="Adversarial Zero-Context Finding Verification",
            description="Executes zero-context adversarial review on proposed claims to eliminate hallucination and confirmation bias.",
            input_model=AuditGoldfishAdversarialReviewInput,
            handler=_audit_goldfish_adversarial_review,
            family="cognitive",
            profiles=CORE,
            scopes=frozenset({PROJECT_READ}),
            annotations=ToolAnnotations(read_only=True),
        )
    )
    registry.register(
        ToolSpec(
            name="rag_haystack_query",
            title="Query Decompiled Code via Haystack RAG Pipeline",
            description="Queries decompiled code repositories using hybrid semantic and sparse BM25 search pipelines.",
            input_model=RagHaystackQueryInput,
            handler=_rag_haystack_query,
            family="cognitive",
            profiles=CORE,
            scopes=frozenset({PROJECT_READ}),
            annotations=ToolAnnotations(read_only=True),
        )
    )
