"""Smart Unified Orchestrator combining Tools, External MCP Mesh, Skills, and Agents."""

from __future__ import annotations

import asyncio
import time
from typing import Any, Literal


class SmartOrchestratorService:
    """Plans and executes single or combined workflows across RAA tools, MCP peers, skills, and agents."""

    def build_execution_plan(
        self,
        goal: str,
        *,
        mode: Literal["auto", "single", "combined"] = "auto",
        target_path: str | None = None,
        runtime: Any | None = None,
        isolated_tasks: bool = False,
    ) -> dict[str, Any]:
        low = goal.lower()
        ext = target_path.lower().rsplit(".", 1)[-1] if target_path and "." in target_path else ""

        steps: list[dict[str, Any]] = []
        if ext in {"apk", "aab", "xapk", "apks"} or any(
            k in low for k in ("apk", "android", "decompile", "triage")
        ):
            steps.extend(
                [
                    {
                        "kind": "tool",
                        "name": "artifact_ingest",
                        "reason": "Ingest mobile package into project",
                    },
                    {
                        "kind": "tool",
                        "name": "analysis_start",
                        "reason": "Run static DEX, manifest, and framework analysis",
                    },
                    {
                        "kind": "tool",
                        "name": "source_hybrid_search",
                        "reason": "Search decompiled code via Xerj MCP or DexIndex",
                    },
                    {
                        "kind": "skill",
                        "name": "raa-apk-triage",
                        "reason": "Apply structured APK triage checklist",
                    },
                ]
            )
        if ext in {"png", "jpg", "jpeg", "webp"} or any(
            k in low for k in ("ui", "design", "redesign", "compose", "screen")
        ):
            steps.extend(
                [
                    {
                        "kind": "tool",
                        "name": "ui_tree_screenshot_fuse",
                        "reason": "Fuse accessibility bounds with screenshot coordinates",
                    },
                    {
                        "kind": "tool",
                        "name": "ui_redesign_synthesize",
                        "reason": "Synthesize 8pt Material 3 Jetpack Compose UI",
                    },
                    {
                        "kind": "skill",
                        "name": "raa-ui-redesign",
                        "reason": "Apply Living Canvas UI modernization guidelines",
                    },
                ]
            )
        if any(k in low for k in ("ios", "iphone", "ipa")):
            steps.extend(
                [
                    {
                        "kind": "tool",
                        "name": "ios_ipa_inspect",
                        "reason": "Inspect IPA and Mach-O headers",
                    },
                    {
                        "kind": "mcp",
                        "server": "iphone-control",
                        "tool": "iphone_list_elements",
                        "reason": "Live iOS UI tree inspection",
                    },
                ]
            )
        if any(k in low for k in ("api", "osint", "recon", "endpoint", "email", "burp")):
            steps.extend(
                [
                    {
                        "kind": "tool",
                        "name": "api_backend_recon",
                        "reason": "Crawl extracted backend URLs for JS endpoints and keys",
                    },
                    {
                        "kind": "tool",
                        "name": "sec_leaked_email_intel",
                        "reason": "Check email OSINT footprint",
                    },
                    {
                        "kind": "mcp",
                        "server": "openosint",
                        "tool": "domain_recon",
                        "reason": "Passive domain/WHOIS enrichment",
                    },
                ]
            )
        if any(k in low for k in ("report", "whatsapp", "telegram", "notify")):
            steps.append(
                {
                    "kind": "tool",
                    "name": "channel_progress_report",
                    "reason": "Deliver progress report to mobile channel",
                }
            )

        if not steps:
            steps.append(
                {
                    "kind": "tool",
                    "name": "capabilities_get",
                    "reason": "Inspect active RAA capabilities",
                }
            )

        if mode == "single" and len(steps) > 1:
            steps = [steps[0]]

        matched_skills: list[str] = []
        if runtime is not None and hasattr(runtime, "skills"):
            for sk in runtime.skills.discover():
                name = str(getattr(sk, "id", getattr(sk, "name", "")))
                if any(
                    tok in name
                    for tok in ("triage", "ui", "api", "security", "android-tv")
                    if tok in low
                ):
                    matched_skills.append(name)

        plan: dict[str, Any] = {
            "goal": goal,
            "mode": "single" if len(steps) == 1 else "combined",
            "step_count": len(steps),
            "steps": steps,
            "matched_skills": matched_skills,
            "agent_roles": ["triage-agent", "ui-architect", "api-auditor"]
            if len(steps) > 2
            else ["solo-agent"],
        }
        if isolated_tasks:
            plan["isolated_tasks"] = [
                {
                    "task_id": f"task_{idx}",
                    "kind": step["kind"],
                    "target": step.get("name") or step.get("tool", ""),
                    "objective": step.get("reason", ""),
                    "fresh_context_required": True,
                    "parallel_group": "parallel_read"
                    if step["kind"] == "tool"
                    and step.get("name")
                    in {
                        "source_hybrid_search",
                        "api_backend_recon",
                        "sec_leaked_email_intel",
                        "capabilities_get",
                        "ui_tree_screenshot_fuse",
                    }
                    else f"serial_{idx}",
                    "acceptance_gate": "Require observed evidence record before promoting finding.",
                    "stop_on_error": step.get("name") in {"artifact_ingest", "analysis_start"},
                }
                for idx, step in enumerate(steps, start=1)
            ]
            plan["reviewer_gate"] = {
                "stage": "independent_review",
                "completion_gate_tool": "workflow_completion_gate_verify",
                "adversarial_review_tool": "audit_goldfish_adversarial_review",
                "requires_observed_evidence": True,
                "description": (
                    "Route all parallel worker outputs through completion-gate proof verification "
                    "and two-stage adversarial review before reporting final findings."
                ),
            }
        return plan

    async def run_parallel_read_only_tasks(
        self,
        *,
        runtime: Any,
        tasks: list[dict[str, Any]],
        profile: str = "full",
        max_concurrency: int = 4,
    ) -> dict[str, Any]:
        """Execute independent read-only MCP tools concurrently with strict error isolation.

        Rejects mutating (non-read-only) tools to preserve safety guarantees.
        """
        concurrency = max(1, min(8, max_concurrency))
        semaphore = asyncio.Semaphore(concurrency)
        started = time.monotonic()

        async def _run_one(idx: int, task: dict[str, Any]) -> dict[str, Any]:
            tool_name = str(task.get("tool") or "").strip()
            arguments = task.get("arguments")
            if not isinstance(arguments, dict):
                arguments = {}
            label = str(task.get("label") or tool_name or f"task_{idx}")

            if not tool_name:
                return {
                    "label": label,
                    "tool": tool_name,
                    "ok": False,
                    "error": "Missing tool name.",
                    "elapsed_seconds": 0.0,
                }

            spec = runtime.registry.get(tool_name)
            if spec is None:
                return {
                    "label": label,
                    "tool": tool_name,
                    "ok": False,
                    "error": f"Unknown tool: {tool_name}",
                    "elapsed_seconds": 0.0,
                }
            is_read_only = bool(getattr(spec.annotations, "read_only", False))
            if not is_read_only:
                return {
                    "label": label,
                    "tool": tool_name,
                    "ok": False,
                    "error": (
                        f"Refused non-read-only tool '{tool_name}' in parallel triage dispatcher."
                    ),
                    "elapsed_seconds": 0.0,
                }

            async with semaphore:
                t0 = time.monotonic()
                try:
                    env = await runtime.invoke(
                        tool_name,
                        arguments,
                        profile=profile,
                        surface="orchestrator",
                    )
                    return {
                        "label": label,
                        "tool": tool_name,
                        "ok": True,
                        "data": env.data,
                        "warnings": list(env.warnings),
                        "elapsed_seconds": round(time.monotonic() - t0, 4),
                    }
                except Exception as exc:
                    return {
                        "label": label,
                        "tool": tool_name,
                        "ok": False,
                        "error": f"{type(exc).__name__}: {exc}",
                        "elapsed_seconds": round(time.monotonic() - t0, 4),
                    }

        results = await asyncio.gather(*(_run_one(i, t) for i, t in enumerate(tasks, start=1)))
        succeeded = sum(1 for r in results if r["ok"])
        failed = len(results) - succeeded
        return {
            "total_tasks": len(results),
            "succeeded": succeeded,
            "failed": failed,
            "max_concurrency": concurrency,
            "elapsed_seconds": round(time.monotonic() - started, 4),
            "results": list(results),
        }
