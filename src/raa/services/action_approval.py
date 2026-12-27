"""SQLite-backed pending-action approval queue for high-risk RAA operations.

Enables safe human-in-the-loop (HITL) control from MCP, CLI, or two-way mobile
channels (Telegram/WhatsApp) using explicit ``approve <id>`` / ``reject <id>``
decisions, TTL expiry, secret redaction, and SHA-256 preview digests.
"""

from __future__ import annotations

import contextlib
import hashlib
import re
import sqlite3
import time
from collections.abc import Iterator
from pathlib import Path
from typing import Any

from raa.errors import InvalidArgumentsError, NotFoundError
from raa.utils.ids import new_id
from raa.utils.time import utc_now

_VALID_RISKS = frozenset({"low", "medium", "high", "critical"})
_SECRET_PATTERNS = (
    re.compile(r"AKIA[0-9A-Z]{16}"),
    re.compile(r"ghp_[A-Za-z0-9]{20,}"),
    re.compile(r"sk-[A-Za-z0-9_-]{20,}"),
    re.compile(r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"),
)


def _redact_preview(text: str) -> str:
    redacted = text
    for pat in _SECRET_PATTERNS:
        redacted = pat.sub("[REDACTED]", redacted)
    return redacted[:1000]


class ActionApprovalService:
    """Persistent TTL-bounded approval queue for sensitive mobile/reversing actions."""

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
                CREATE TABLE IF NOT EXISTS action_approvals (
                    approval_id TEXT PRIMARY KEY,
                    project_id TEXT,
                    action_name TEXT NOT NULL,
                    target TEXT NOT NULL,
                    risk_level TEXT NOT NULL,
                    payload_preview TEXT NOT NULL,
                    preview_sha256 TEXT NOT NULL,
                    status TEXT NOT NULL,
                    requested_by TEXT NOT NULL,
                    decided_by TEXT,
                    decision_reason TEXT,
                    created_at TEXT NOT NULL,
                    expires_at_epoch REAL NOT NULL,
                    decided_at TEXT
                )
                """
            )
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_approvals_status ON action_approvals(status)"
            )

    def _expire_stale(self, conn: sqlite3.Connection) -> None:
        conn.execute(
            """
            UPDATE action_approvals
            SET status = 'expired'
            WHERE status = 'pending' AND expires_at_epoch <= ?
            """,
            (time.time(),),
        )

    def request_approval(
        self,
        *,
        action_name: str,
        target: str,
        payload_preview: str,
        risk_level: str = "high",
        project_id: str | None = None,
        requested_by: str = "agent",
        ttl_seconds: int = 900,
    ) -> dict[str, Any]:
        clean_action = action_name.strip()
        if not clean_action:
            raise InvalidArgumentsError("action_name must not be empty.")
        clean_risk = risk_level.strip().lower()
        if clean_risk not in _VALID_RISKS:
            raise InvalidArgumentsError(
                f"Invalid risk_level '{risk_level}'. Must be low, medium, high, or critical."
            )

        redacted = _redact_preview(payload_preview)
        preview_sha = hashlib.sha256(redacted.encode("utf-8")).hexdigest()
        approval_id = new_id("apr")
        created_at = utc_now().isoformat()
        ttl = max(30, min(86400, ttl_seconds))
        expires_epoch = time.time() + ttl

        with self._connect() as conn:
            self._expire_stale(conn)
            conn.execute(
                """
                INSERT INTO action_approvals (
                    approval_id, project_id, action_name, target, risk_level,
                    payload_preview, preview_sha256, status, requested_by,
                    created_at, expires_at_epoch
                ) VALUES (?, ?, ?, ?, ?, ?, ?, 'pending', ?, ?, ?)
                """,
                (
                    approval_id,
                    project_id,
                    clean_action,
                    target.strip(),
                    clean_risk,
                    redacted,
                    preview_sha,
                    requested_by.strip() or "agent",
                    created_at,
                    expires_epoch,
                ),
            )

        return {
            "approval_id": approval_id,
            "project_id": project_id,
            "action_name": clean_action,
            "target": target.strip(),
            "risk_level": clean_risk,
            "payload_preview": redacted,
            "preview_sha256": preview_sha,
            "status": "pending",
            "requested_by": requested_by.strip() or "agent",
            "created_at": created_at,
            "ttl_seconds": ttl,
            "reply_instructions": f"Reply 'approve {approval_id}' or 'reject {approval_id} [reason]'.",
        }

    def decide_approval(
        self,
        *,
        approval_id: str,
        decision: str,
        decided_by: str = "operator",
        reason: str = "",
    ) -> dict[str, Any]:
        clean_decision = decision.strip().lower()
        if clean_decision not in {"approve", "approved", "reject", "rejected"}:
            raise InvalidArgumentsError("decision must be 'approve' or 'reject'.")
        new_status = "approved" if clean_decision.startswith("approve") else "rejected"
        decided_at = utc_now().isoformat()

        with self._connect() as conn:
            self._expire_stale(conn)
            row = conn.execute(
                "SELECT * FROM action_approvals WHERE approval_id = ?",
                (approval_id,),
            ).fetchone()
            if row is None:
                raise NotFoundError(f"Approval request not found: {approval_id}")
            if row["status"] != "pending":
                return dict(row)

            conn.execute(
                """
                UPDATE action_approvals
                SET status = ?, decided_by = ?, decision_reason = ?, decided_at = ?
                WHERE approval_id = ?
                """,
                (
                    new_status,
                    decided_by.strip() or "operator",
                    reason.strip(),
                    decided_at,
                    approval_id,
                ),
            )
            updated = conn.execute(
                "SELECT * FROM action_approvals WHERE approval_id = ?",
                (approval_id,),
            ).fetchone()
        return dict(updated) if updated is not None else {}

    def get_status(self, approval_id: str) -> dict[str, Any]:
        with self._connect() as conn:
            self._expire_stale(conn)
            row = conn.execute(
                "SELECT * FROM action_approvals WHERE approval_id = ?",
                (approval_id,),
            ).fetchone()
        if row is None:
            raise NotFoundError(f"Approval request not found: {approval_id}")
        return dict(row)

    def list_pending(
        self, *, project_id: str | None = None, limit: int = 50
    ) -> list[dict[str, Any]]:
        with self._connect() as conn:
            self._expire_stale(conn)
            if project_id:
                rows = conn.execute(
                    """
                    SELECT * FROM action_approvals
                    WHERE status = 'pending' AND project_id = ?
                    ORDER BY created_at ASC
                    LIMIT ?
                    """,
                    (project_id, max(1, min(100, limit))),
                ).fetchall()
            else:
                rows = conn.execute(
                    """
                    SELECT * FROM action_approvals
                    WHERE status = 'pending'
                    ORDER BY created_at ASC
                    LIMIT ?
                    """,
                    (max(1, min(100, limit)),),
                ).fetchall()
        return [dict(r) for r in rows]
