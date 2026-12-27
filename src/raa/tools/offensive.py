"""Phase 20 Tools: Offensive Security Operations, Yaklang HackSkills & Autonomous Exploit Validation.

Registers 5 tools:
- hack_yak_skill_run
- hack_403_deep_mutate
- computer_use_gui_execute
- exploit_chain_verify
- skillpack_bundle_manage
"""

from __future__ import annotations

from typing import Literal

from pydantic import Field

from raa.registry.models import (
    CapabilityRegistry,
    ToolAnnotations,
    ToolContext,
    ToolInput,
    ToolOutcome,
    ToolSpec,
)
from raa.registry.profiles import ADMIN, CORE, DYNAMIC

# --- Input Models ---


class HackYakSkillRunInput(ToolInput):
    playbook_name: str = Field(min_length=1, description="Yaklang playbook name.")
    target_endpoint: str = Field(min_length=1, description="Target API endpoint URL.")


class Hack403DeepMutateInput(ToolInput):
    target_url: str = Field(min_length=1, description="401/403 restricted URL to mutate.")


class ComputerUseGUIExecuteInput(ToolInput):
    target_application: Literal["ghidra", "ida_pro", "jadx_gui", "burp_suite"] = Field(
        description="Target reversing desktop application.",
    )
    task_description: str = Field(min_length=1, description="Autonomous task description.")


class ExploitChainVerifyInput(ToolInput):
    vulnerability_id: str = Field(min_length=1, description="Vulnerability identifier.")
    proposed_chain: list[str] = Field(
        default_factory=list, description="Proposed non-destructive chain steps."
    )


class SkillPackBundleManageInput(ToolInput):
    action: Literal["package", "validate", "install", "list"] = Field(
        default="list",
        description="SkillPack action.",
    )
    skillpack_name: str = Field(default="mobile_exploit_pack", description="SkillPack name.")


# --- Handlers ---


async def _hack_yak_skill_run(ctx: ToolContext, args: HackYakSkillRunInput) -> ToolOutcome:
    res = ctx.runtime.offensive.run_yak_skill_playbook(
        playbook_name=args.playbook_name,
        target_endpoint=args.target_endpoint,
    )
    return ToolOutcome(data=res.model_dump())


async def _hack_403_deep_mutate(ctx: ToolContext, args: Hack403DeepMutateInput) -> ToolOutcome:
    res = ctx.runtime.offensive.mutate_http_403_bypass(target_url=args.target_url)
    return ToolOutcome(data=res.model_dump())


async def _computer_use_gui_execute(
    ctx: ToolContext, args: ComputerUseGUIExecuteInput
) -> ToolOutcome:
    res = ctx.runtime.offensive.execute_computer_use_gui(
        target_application=args.target_application,
        task_description=args.task_description,
    )
    return ToolOutcome(data=res.model_dump())


async def _exploit_chain_verify(ctx: ToolContext, args: ExploitChainVerifyInput) -> ToolOutcome:
    res = ctx.runtime.offensive.verify_exploit_chain(
        vulnerability_id=args.vulnerability_id,
        proposed_chain=args.proposed_chain,
    )
    return ToolOutcome(data=res.model_dump())


async def _skillpack_bundle_manage(
    ctx: ToolContext, args: SkillPackBundleManageInput
) -> ToolOutcome:
    res = ctx.runtime.offensive.manage_skillpack_bundle(
        action=args.action,
        skillpack_name=args.skillpack_name,
    )
    return ToolOutcome(data=res.model_dump())


# --- Register Function ---


def register(registry: CapabilityRegistry) -> None:
    # 1. hack_yak_skill_run
    registry.register(
        ToolSpec(
            name="hack_yak_skill_run",
            title="Yaklang HackSkills Offensive Penetration Playbook",
            description="Executes automated penetration testing playbooks against mobile backend endpoints via Yaklang HackSkills.",
            input_model=HackYakSkillRunInput,
            handler=_hack_yak_skill_run,
            family="pentest",
            profiles=CORE,
            scopes=frozenset(),
            annotations=ToolAnnotations(read_only=True),
        )
    )
    # 2. hack_403_deep_mutate
    registry.register(
        ToolSpec(
            name="hack_403_deep_mutate",
            title="Deep HTTP 401/403 Access Control Bypass Mutator",
            description="Performs deep HTTP access control bypass mutations (header spoofing, path normalization, verb tunneling).",
            input_model=Hack403DeepMutateInput,
            handler=_hack_403_deep_mutate,
            family="pentest",
            profiles=CORE,
            scopes=frozenset(),
            annotations=ToolAnnotations(read_only=True),
        )
    )
    # 3. computer_use_gui_execute
    registry.register(
        ToolSpec(
            name="computer_use_gui_execute",
            title="Autonomous Computer-Use GUI Reversing Operator",
            description="Operates desktop GUI reversing tools (Ghidra, IDA Pro, Jadx-GUI, Burp Suite) via autonomous OS computer-use.",
            input_model=ComputerUseGUIExecuteInput,
            handler=_computer_use_gui_execute,
            family="computer_use",
            profiles=DYNAMIC,
            scopes=frozenset(),
            annotations=ToolAnnotations(read_only=False),
        )
    )
    # 6. exploit_chain_verify
    registry.register(
        ToolSpec(
            name="exploit_chain_verify",
            title="Non-Destructive Exploit PoC Chaining & Validator",
            description="Autonomously chains and validates non-destructive exploit PoCs for discovered mobile vulnerabilities.",
            input_model=ExploitChainVerifyInput,
            handler=_exploit_chain_verify,
            family="exploit",
            profiles=CORE,
            scopes=frozenset(),
            annotations=ToolAnnotations(read_only=True),
        )
    )
    # 8. skillpack_bundle_manage
    registry.register(
        ToolSpec(
            name="skillpack_bundle_manage",
            title="Portable Reversing SkillPack Packaging & Distribution",
            description="Packages, validates, and distributes versioned portable reverse engineering skill bundles (.skillpack).",
            input_model=SkillPackBundleManageInput,
            handler=_skillpack_bundle_manage,
            family="packaging",
            profiles=ADMIN,
            scopes=frozenset(),
            annotations=ToolAnnotations(read_only=False),
        )
    )
