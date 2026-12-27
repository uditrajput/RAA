"""Native SQLite FTS5/BM25 hybrid source search and exact passage retrieval.

Runs 100% locally in pure Python with zero external downloads or connectors.
Optionally delegates to an explicit remote MCP server if ``server_name`` is provided.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

from pydantic import Field

from raa.errors import InvalidArgumentsError, RAAError
from raa.policy.scopes import STATIC_READ
from raa.registry.models import (
    CapabilityRegistry,
    ToolAnnotations,
    ToolContext,
    ToolInput,
    ToolOutcome,
    ToolSpec,
)
from raa.registry.profiles import CORE
from raa.services.source_search_native import (
    NativeSourceSearchService,
    get_file_passage,
)


def _search_service(ctx: ToolContext) -> NativeSourceSearchService:
    return NativeSourceSearchService(ctx.runtime.workspace.root / "source_index.db")


def _ensure_allowed_path(ctx: ToolContext, raw_path: str) -> Path:
    target = Path(raw_path).expanduser().resolve()
    allowed_roots = [ctx.runtime.workspace.root, *ctx.runtime.settings.resolved_input_roots()]
    if not any(ctx.runtime.workspace.is_within(target, root) for root in allowed_roots):
        raise InvalidArgumentsError(
            f"Path '{target}' is outside workspace and configured input roots."
        )
    return target


class SourceHybridSearchInput(ToolInput):
    """Parameters for native BM25 search over indexed decompiled project artifacts."""

    query: str = Field(
        min_length=1,
        description="Search query (symbol, string, API path, or natural-language concept).",
    )
    project_id: str | None = Field(
        default=None,
        description="Optional RAA project ID to scope the search index.",
    )
    server_name: str = Field(
        default="native",
        description="Search backend: 'native' (default, zero-download SQLite FTS5) or explicit remote MCP server name.",
    )
    tool_name: str = Field(
        default="search",
        description="Remote search tool name when using a non-native MCP server.",
    )
    limit: int = Field(default=20, ge=1, le=200, description="Maximum number of hits to return.")


class SourceIndexBuildInput(ToolInput):
    """Parameters to index a decompiled directory into the native SQLite FTS5 index."""

    scope_id: str = Field(
        min_length=1,
        description="Project ID or logical index scope identifier.",
    )
    directory: str = Field(
        min_length=1,
        description="Directory containing decompiled Java/Kotlin/Smali/XML/JSON/JS files.",
    )
    project_id: str | None = Field(
        default=None,
        description="Optional RAA project ID for policy scoping.",
    )
    max_files: int = Field(default=2000, ge=1, le=10000, description="Max files to index.")
    clear_existing: bool = Field(
        default=True,
        description="Replace existing chunks for this scope before indexing.",
    )


class SourceGetPassageInput(ToolInput):
    """Parameters to read an exact line-range passage from a source file."""

    file_path: str = Field(min_length=1, description="Absolute or workspace-relative file path.")
    project_id: str | None = Field(
        default=None,
        description="Optional RAA project ID for policy scoping.",
    )
    start_line: int = Field(default=1, ge=1, description="First line number (1-indexed).")
    end_line: int = Field(default=80, ge=1, description="Last line number (inclusive).")


async def _source_hybrid_search(
    ctx: ToolContext,
    args: SourceHybridSearchInput,
) -> ToolOutcome:
    backend = args.server_name.strip().lower()
    if backend in {"", "native", "local", "fts5"}:
        result = _search_service(ctx).search(
            query=args.query,
            scope_id=args.project_id,
            limit=args.limit,
        )
        return ToolOutcome(data=result)

    # Explicit opt-in to external MCP search peer
    arguments: dict[str, Any] = {
        "query": args.query,
        "limit": args.limit,
    }
    if args.project_id:
        arguments["project_id"] = args.project_id

    try:
        res = await ctx.runtime.mcp_mesh.call_remote_tool(
            args.server_name,
            args.tool_name,
            arguments,
            timeout_seconds=30.0,
        )
        return ToolOutcome(
            data={
                "backend": args.server_name,
                "query": args.query,
                "result": res,
            }
        )
    except RAAError as exc:
        local_res = _search_service(ctx).search(
            query=args.query,
            scope_id=args.project_id,
            limit=args.limit,
        )
        return ToolOutcome(
            data=local_res,
            warnings=[
                f"External search server '{args.server_name}' unavailable ({exc.code}); "
                "served results from native SQLite FTS5 index."
            ],
        )


async def _source_index_build(
    ctx: ToolContext,
    args: SourceIndexBuildInput,
) -> ToolOutcome:
    target_dir = _ensure_allowed_path(ctx, args.directory)
    result = _search_service(ctx).index_directory(
        scope_id=args.scope_id,
        root_dir=target_dir,
        max_files=args.max_files,
        clear_existing=args.clear_existing,
    )
    return ToolOutcome(data=result)


async def _source_get_passage(
    ctx: ToolContext,
    args: SourceGetPassageInput,
) -> ToolOutcome:
    target_file = _ensure_allowed_path(ctx, args.file_path)
    result = get_file_passage(
        file_path=target_file,
        start_line=args.start_line,
        end_line=args.end_line,
    )
    return ToolOutcome(data=result)


def register(registry: CapabilityRegistry) -> None:
    registry.register(
        ToolSpec(
            name="source_hybrid_search",
            title="Hybrid Decompiled Source Search (Native FTS5/BM25)",
            description=(
                "Run native BM25 ranked search over indexed Java/Kotlin/Smali/XML/JSON/JS files "
                "with symbol boosting and line-numbered snippets. Zero downloads required."
            ),
            input_model=SourceHybridSearchInput,
            handler=_source_hybrid_search,
            family="source",
            profiles=CORE,
            scopes=frozenset({STATIC_READ}),
            annotations=ToolAnnotations(read_only=True, idempotent=True),
        )
    )
    registry.register(
        ToolSpec(
            name="source_index_build",
            title="Build Native SQLite FTS5 Source Index",
            description=(
                "Chunk and index a decompiled directory (Java, Kotlin, Smali, XML, JSON, JS, C/C++) "
                "into RAA's local SQLite FTS5/BM25 search index with workspace path containment."
            ),
            input_model=SourceIndexBuildInput,
            handler=_source_index_build,
            family="source",
            profiles=CORE,
            scopes=frozenset({STATIC_READ}),
            annotations=ToolAnnotations(read_only=False, idempotent=True),
        )
    )
    registry.register(
        ToolSpec(
            name="source_get_passage",
            title="Read Exact Source File Line Range",
            description=(
                "Return an exact line-numbered passage (up to 500 lines) from a workspace or "
                "input-root source file without loading the entire file into context."
            ),
            input_model=SourceGetPassageInput,
            handler=_source_get_passage,
            family="source",
            profiles=CORE,
            scopes=frozenset({STATIC_READ}),
            annotations=ToolAnnotations(read_only=True, idempotent=True),
        )
    )
