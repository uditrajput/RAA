"""SQLite-backed Hypothesis & Experiment Tree Ledger for Autonomous Reversing.

Tracks iterative hypotheses, trial actions (Frida hooks, Smali patches, HTTP/WAF
bypasses, PoC probes), outcomes (passed/failed/inconclusive), and parent-child
experiment branches so RAA agents avoid repeating failed paths.
"""

from __future__ import annotations

import contextlib
import json
import sqlite3
from collections.abc import Iterator
from pathlib import Path
from typing import Any

from raa.errors import InvalidArgumentsError
from raa.utils.ids import new_id
from raa.utils.time import utc_now

_VALID_OUTCOMES = frozenset({"passed", "failed", "inconclusive"})


class ExperimentLedgerService:
    """Persistent SQLite ledger for reversing hypotheses and experiment branches."""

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
                CREATE TABLE IF NOT EXISTS experiment_ledger (
                    experiment_id TEXT PRIMARY KEY,
                    project_id TEXT NOT NULL,
                    parent_id TEXT,
                    hypothesis TEXT NOT NULL,
                    action_type TEXT NOT NULL,
                    parameters_json TEXT NOT NULL,
                    outcome TEXT NOT NULL,
                    metrics_json TEXT NOT NULL,
                    notes TEXT NOT NULL,
                    created_at TEXT NOT NULL
                )
                """
            )
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_exp_project ON experiment_ledger(project_id)"
            )

    def record(
        self,
        *,
        project_id: str,
        hypothesis: str,
        action_type: str,
        outcome: str,
        parent_id: str | None = None,
        parameters: dict[str, Any] | None = None,
        metrics: dict[str, Any] | None = None,
        notes: str = "",
    ) -> dict[str, Any]:
        clean_outcome = outcome.strip().lower()
        if clean_outcome not in _VALID_OUTCOMES:
            raise InvalidArgumentsError(
                f"Invalid experiment outcome '{outcome}'. Must be one of: passed, failed, inconclusive."
            )
        if not hypothesis.strip():
            raise InvalidArgumentsError("hypothesis must not be empty.")

        exp_id = new_id("exp")
        created_at = utc_now().isoformat()
        params_json = json.dumps(parameters or {}, sort_keys=True)
        metrics_json = json.dumps(metrics or {}, sort_keys=True)

        with self._connect() as conn:
            if parent_id:
                row = conn.execute(
                    "SELECT experiment_id FROM experiment_ledger WHERE experiment_id = ? AND project_id = ?",
                    (parent_id, project_id),
                ).fetchone()
                if row is None:
                    raise InvalidArgumentsError(
                        f"Parent experiment '{parent_id}' not found in project '{project_id}'."
                    )
            conn.execute(
                """
                INSERT INTO experiment_ledger (
                    experiment_id, project_id, parent_id, hypothesis, action_type,
                    parameters_json, outcome, metrics_json, notes, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    exp_id,
                    project_id,
                    parent_id,
                    hypothesis.strip(),
                    action_type.strip() or "general",
                    params_json,
                    clean_outcome,
                    metrics_json,
                    notes.strip(),
                    created_at,
                ),
            )

        return {
            "experiment_id": exp_id,
            "project_id": project_id,
            "parent_id": parent_id,
            "hypothesis": hypothesis.strip(),
            "action_type": action_type.strip() or "general",
            "parameters": parameters or {},
            "outcome": clean_outcome,
            "metrics": metrics or {},
            "notes": notes.strip(),
            "created_at": created_at,
        }

    def query_tree(
        self,
        *,
        project_id: str,
        outcome: str | None = None,
        action_type: str | None = None,
        hypothesis_query: str = "",
        limit: int = 100,
    ) -> dict[str, Any]:
        if outcome and outcome.strip().lower() not in _VALID_OUTCOMES:
            raise InvalidArgumentsError("outcome filter must be passed, failed, or inconclusive.")

        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT * FROM experiment_ledger
                WHERE project_id = ?
                ORDER BY created_at ASC
                """,
                (project_id,),
            ).fetchall()

        all_nodes = {r["experiment_id"]: dict(r) for r in rows}

        def _depth(eid: str) -> int:
            seen: set[str] = set()
            curr = eid
            d = 0
            while curr in all_nodes and all_nodes[curr]["parent_id"] and curr not in seen:
                seen.add(curr)
                curr = all_nodes[curr]["parent_id"]
                d += 1
            return d

        q_tokens = [t for t in hypothesis_query.strip().lower().split() if t]
        filtered: list[dict[str, Any]] = []
        counts = {"passed": 0, "failed": 0, "inconclusive": 0}
        for r in rows:
            counts[r["outcome"]] = counts.get(r["outcome"], 0) + 1
            if outcome and r["outcome"] != outcome.strip().lower():
                continue
            if action_type and r["action_type"].lower() != action_type.strip().lower():
                continue
            if q_tokens:
                hay = f"{r['hypothesis']} {r['notes']} {r['action_type']}".lower()
                if not all(tok in hay for tok in q_tokens):
                    continue
            filtered.append(
                {
                    "experiment_id": r["experiment_id"],
                    "parent_id": r["parent_id"],
                    "depth": _depth(r["experiment_id"]),
                    "hypothesis": r["hypothesis"],
                    "action_type": r["action_type"],
                    "parameters": json.loads(r["parameters_json"]),
                    "outcome": r["outcome"],
                    "metrics": json.loads(r["metrics_json"]),
                    "notes": r["notes"],
                    "created_at": r["created_at"],
                }
            )

        return {
            "project_id": project_id,
            "total_recorded": len(rows),
            "outcome_summary": counts,
            "matched_count": len(filtered[:limit]),
            "experiments": filtered[:limit],
        }

    def diagnose_debug_session(
        self,
        *,
        project_id: str,
        phase: str,
        symptom: str,
        hypothesis: str,
        evidence_notes: list[str] | None = None,
        action_type: str = "debug_step",
        outcome: str | None = None,
        parent_id: str | None = None,
        record_step: bool = True,
    ) -> dict[str, Any]:
        """Advance a 4-phase systematic debugging step with failed-hypothesis deduplication.

        Phases:
        1. ``root_cause_trace`` — gather evidence and trace data/control flow before patching.
        2. ``pattern_comparison`` — compare failing behavior against a working reference.
        3. ``hypothesis_test`` — test a single minimal hypothesis (checked against prior failures).
        4. ``fix_verification`` — confirm root-cause fix and regression check.
        """
        valid_phases = (
            "root_cause_trace",
            "pattern_comparison",
            "hypothesis_test",
            "fix_verification",
        )
        clean_phase = phase.strip().lower()
        if clean_phase not in valid_phases:
            raise InvalidArgumentsError(
                f"Invalid debug phase '{phase}'. Must be one of: {', '.join(valid_phases)}."
            )
        if not symptom.strip():
            raise InvalidArgumentsError("symptom must not be empty.")
        if not hypothesis.strip():
            raise InvalidArgumentsError("hypothesis must not be empty.")

        clean_notes = [n.strip() for n in (evidence_notes or []) if n.strip()]
        phase_index = valid_phases.index(clean_phase)
        next_phase = (
            valid_phases[phase_index + 1] if phase_index + 1 < len(valid_phases) else "complete"
        )

        # Check prior failed hypotheses in this project to prevent repeated dead-end trials
        tree = self.query_tree(project_id=project_id, outcome="failed", limit=200)
        hyp_tokens = {tok for tok in hypothesis.lower().split() if len(tok) > 2}
        similar_failures: list[dict[str, Any]] = []
        for exp in tree["experiments"]:
            exp_tokens = {tok for tok in exp["hypothesis"].lower().split() if len(tok) > 2}
            if not hyp_tokens or not exp_tokens:
                continue
            overlap = len(hyp_tokens & exp_tokens) / max(len(hyp_tokens | exp_tokens), 1)
            if overlap >= 0.55:
                similar_failures.append(
                    {
                        "experiment_id": exp["experiment_id"],
                        "hypothesis": exp["hypothesis"],
                        "action_type": exp["action_type"],
                        "similarity": round(overlap, 2),
                        "notes": exp["notes"],
                    }
                )

        blockers: list[str] = []
        if clean_phase == "root_cause_trace" and not clean_notes:
            blockers.append(
                "Phase 1 (root_cause_trace) requires at least one concrete evidence note before proceeding."
            )
        if clean_phase == "fix_verification" and outcome not in {"passed", "failed"}:
            blockers.append(
                "Phase 4 (fix_verification) requires an explicit verification outcome ('passed' or 'failed')."
            )

        duplicate_failure_warning = bool(similar_failures) and clean_phase == "hypothesis_test"
        effective_outcome = (
            outcome.strip().lower()
            if outcome and outcome.strip().lower() in _VALID_OUTCOMES
            else "inconclusive"
        )

        recorded: dict[str, Any] | None = None
        if record_step:
            recorded = self.record(
                project_id=project_id,
                hypothesis=hypothesis,
                action_type=f"{action_type}:{clean_phase}",
                outcome=effective_outcome,
                parent_id=parent_id,
                parameters={"phase": clean_phase, "symptom": symptom.strip()},
                metrics={"evidence_count": len(clean_notes)},
                notes="; ".join(clean_notes),
            )

        return {
            "project_id": project_id,
            "phase": clean_phase,
            "phase_number": phase_index + 1,
            "next_phase": next_phase if not blockers else clean_phase,
            "can_advance": len(blockers) == 0,
            "symptom": symptom.strip(),
            "hypothesis": hypothesis.strip(),
            "evidence_count": len(clean_notes),
            "duplicate_failure_warning": duplicate_failure_warning,
            "similar_prior_failures": similar_failures,
            "blockers": blockers,
            "recorded_experiment": recorded,
        }
