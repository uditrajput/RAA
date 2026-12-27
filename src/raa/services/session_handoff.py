"""Cross-harness SessionContext & SQLite session handoff bundles.

Allows switching seamlessly between coding/reversing harnesses (e.g. Claude Code,
Codex, Gemini CLI, Antigravity, local LLMs) while preserving active project ID,
artifacts, recent observed evidence IDs, and open/failed debug hypotheses.
"""

from __future__ import annotations

import contextlib
import hashlib
import json
import sqlite3
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from raa.errors import InvalidArgumentsError, NotFoundError
from raa.utils.ids import new_id
from raa.utils.time import utc_now


@dataclass(frozen=True, slots=True)
class SessionContext:
    """Immutable execution boundary binding a task to one project and workspace."""

    session_id: str
    project_id: str | None
    profile: str
    surface: str
    workdir: str
    scopes: frozenset[str] = frozenset()

    def to_dict(self) -> dict[str, Any]:
        return {
            "session_id": self.session_id,
            "project_id": self.project_id,
            "profile": self.profile,
            "surface": self.surface,
            "workdir": self.workdir,
            "scopes": sorted(self.scopes),
        }


def _digest(payload: dict[str, Any]) -> str:
    raw = json.dumps(payload, sort_keys=True, default=str).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


class SessionHandoffService:
    """SQLite-persisted cross-harness session handoff ledger."""

    def __init__(self, db_path: Path) -> None:
        self.db_path = db_path
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_schema()

    @contextlib.contextmanager
    def _connect(self) -> Iterator[sqlite3.Connection]:
        conn = sqlite3.connect(str(self.db_path))
        conn.row_factory = sqlite3.Row
        try:
            with conn:
                yield conn
        finally:
            conn.close()

    def _init_schema(self) -> None:
        with self._connect() as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS session_handoffs (
                    handoff_id TEXT PRIMARY KEY,
                    project_id TEXT NOT NULL,
                    source_harness TEXT NOT NULL,
                    target_harness TEXT NOT NULL,
                    summary TEXT NOT NULL,
                    next_steps_json TEXT NOT NULL,
                    bundle_json TEXT NOT NULL,
                    bundle_sha256 TEXT NOT NULL,
                    created_at TEXT NOT NULL
                )
                """
            )
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_handoff_project ON session_handoffs(project_id)"
            )

    def create_handoff(
        self,
        *,
        project_id: str,
        project_name: str,
        source_harness: str,
        target_harness: str,
        summary: str,
        next_steps: list[str] | None = None,
        artifact_ids: list[str] | None = None,
        evidence_records: list[dict[str, Any]] | None = None,
        open_experiments: list[dict[str, Any]] | None = None,
        context: SessionContext | None = None,
    ) -> dict[str, Any]:
        clean_summary = summary.strip()
        if not clean_summary:
            raise InvalidArgumentsError("summary must not be empty.")

        handoff_id = new_id("hoff")
        created_at = utc_now().isoformat()
        clean_steps = [s.strip() for s in (next_steps or []) if s.strip()]

        bundle: dict[str, Any] = {
            "handoff_id": handoff_id,
            "project_id": project_id,
            "project_name": project_name,
            "source_harness": source_harness.strip() or "raa",
            "target_harness": target_harness.strip() or "any",
            "summary": clean_summary,
            "next_steps": clean_steps,
            "artifact_ids": list(dict.fromkeys(artifact_ids or [])),
            "evidence_count": len(evidence_records or []),
            "evidence_records": evidence_records or [],
            "open_experiment_count": len(open_experiments or []),
            "open_experiments": open_experiments or [],
            "session_context": context.to_dict() if context is not None else None,
            "created_at": created_at,
        }
        bundle_sha = _digest(bundle)

        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO session_handoffs (
                    handoff_id, project_id, source_harness, target_harness,
                    summary, next_steps_json, bundle_json, bundle_sha256, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    handoff_id,
                    project_id,
                    bundle["source_harness"],
                    bundle["target_harness"],
                    clean_summary,
                    json.dumps(clean_steps),
                    json.dumps(bundle, sort_keys=True, default=str),
                    bundle_sha,
                    created_at,
                ),
            )

        return {**bundle, "bundle_sha256": bundle_sha}

    def get_handoff(
        self,
        *,
        project_id: str,
        handoff_id: str | None = None,
    ) -> dict[str, Any]:
        with self._connect() as conn:
            if handoff_id:
                row = conn.execute(
                    "SELECT * FROM session_handoffs WHERE handoff_id = ? AND project_id = ?",
                    (handoff_id, project_id),
                ).fetchone()
            else:
                row = conn.execute(
                    """
                    SELECT * FROM session_handoffs
                    WHERE project_id = ?
                    ORDER BY created_at DESC
                    LIMIT 1
                    """,
                    (project_id,),
                ).fetchone()

        if row is None:
            raise NotFoundError(
                f"No session handoff found for project '{project_id}'"
                + (f" (handoff_id={handoff_id})" if handoff_id else ".")
            )

        bundle: dict[str, Any] = json.loads(row["bundle_json"])
        recomputed = _digest(bundle)
        stored_sha = str(row["bundle_sha256"])
        return {
            **bundle,
            "bundle_sha256": stored_sha,
            "integrity_verified": recomputed == stored_sha,
        }

    def list_handoffs(self, *, project_id: str, limit: int = 20) -> list[dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT handoff_id, project_id, source_harness, target_harness,
                       summary, bundle_sha256, created_at
                FROM session_handoffs
                WHERE project_id = ?
                ORDER BY created_at DESC
                LIMIT ?
                """,
                (project_id, max(1, min(100, limit))),
            ).fetchall()
        return [dict(r) for r in rows]
