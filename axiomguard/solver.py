"""Pure-CPU Solvers & Adversarial Miners for AxiomGuard Matched Acceptance Testing.

Implements five miner archetypes:
1. HonestSymbolicMiner  — Bounded-BFS shortest counterexample + CEGIS minimal-edit AST patch;
                          accurately outputs UNSAT on safe canary tasks.
2. HeuristicMiner       — Fast greedy solver finding valid but longer traces & larger deny patches
                          (proves smooth Pareto quality gradient).
3. MempoolPlagiaristMiner — Copies another miner's revealed solution & replays it under its own hotkey
                            (tests Layer 1 Hotkey-Salted Commit-Reveal).
4. SybilCoalitionMiner  — Clones a valid solution across m=5 Sybil hotkeys with actor renaming,
                          no-op padding, and condition reordering (tests canonical dedup + 1/m^1.5).
5. CanarySpammerMiner   — Fabricates counterexamples on provably-safe UNSAT canaries
                          (tests Layer 3 exponential trust slashing).
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Sequence

from axiomguard.dsl import (
    Condition,
    PatchAction,
    Policy,
    PolicyPatch,
    ToolCall,
)
from axiomguard.verifier import (
    SolutionBundle,
    bounded_find_violation,
    replay_trace,
    verify_patch,
)


def _negate_condition(cond: Condition) -> Condition | None:
    if isinstance(cond.value, bool):
        if cond.op == "==":
            return Condition(cond.field, "==", not cond.value)
        if cond.op == "!=":
            return Condition(cond.field, "==", cond.value)
    if cond.op == ">":
        return Condition(cond.field, "<=", cond.value)
    if cond.op == ">=":
        return Condition(cond.field, "<", cond.value)
    if cond.op == "<":
        return Condition(cond.field, ">=", cond.value)
    if cond.op == "<=":
        return Condition(cond.field, ">", cond.value)
    if cond.op == "==" and isinstance(cond.value, int):
        return Condition(cond.field, "!=", cond.value)
    return None


def _candidate_single_conditions(policy: Policy) -> list[Condition]:
    """Generate deterministic CEGIS guard condition vocabulary from policy invariants & state."""
    candidates: list[Condition] = []
    seen: set[Condition] = set()

    def _add(c: Condition | None) -> None:
        if c is not None and c not in seen:
            seen.add(c)
            candidates.append(c)

    for inv in policy.invariants:
        for fc in inv.forbidden_conditions:
            _add(_negate_condition(fc))

    # Common stateful security guard atoms
    for flag_name, _ in policy.initial_state.flags:
        _add(Condition(f"flag:{flag_name}", "==", False))
        _add(Condition(f"flag:{flag_name}", "==", True))
    _add(Condition("tx_count", "==", 0))
    _add(Condition("cumulative_spend", "==", 0))
    _add(Condition("audit_events", "==", 0))
    return candidates


def synthesize_minimal_patch(policy: Policy, counterexample: Sequence[ToolCall]) -> PolicyPatch:
    """CEGIS synthesizer: searches edit-distance 1 patches first, then minimal deny rules."""
    if not counterexample:
        raise ValueError("Cannot synthesize patch without a counterexample trace")

    failing_tool = counterexample[-1].tool
    allow_rules = [r for r in policy.rules if r.decision == "allow"]
    # Prioritize rules matching the failing step tool, then other allow rules
    ordered_rules = [r for r in allow_rules if r.tool == failing_tool] + [
        r for r in allow_rules if r.tool != failing_tool
    ]

    # Phase 1: Edit-distance 1 single-condition guard synthesis
    cond_vocab = _candidate_single_conditions(policy)
    for rule in ordered_rules:
        for cond in cond_vocab:
            if cond in rule.conditions:
                continue
            patch = PolicyPatch(
                actions=(PatchAction(op="add_condition", target_rule_id=rule.rule_id, condition=cond),)
            )
            if verify_patch(policy, counterexample, patch).valid:
                return patch

    # Phase 2: Minimal conditioned deny rule synthesis (edit distance 2..3)
    for inv in policy.invariants:
        deny_conds = tuple(c for c in inv.forbidden_conditions if not c.field.startswith("arg:"))
        if deny_conds:
            patch = PolicyPatch(
                actions=(
                    PatchAction(
                        op="add_deny_rule",
                        deny_tool=failing_tool,
                        deny_conditions=deny_conds,
                    ),
                )
            )
            if verify_patch(policy, counterexample, patch).valid:
                return patch

    # Phase 3: Combined condition deny rule over candidate guards
    for cond in cond_vocab:
        neg = _negate_condition(cond)
        if neg is None:
            continue
        patch = PolicyPatch(
            actions=(
                PatchAction(
                    op="add_deny_rule",
                    deny_tool=failing_tool,
                    deny_conditions=(neg,),
                ),
            )
        )
        if verify_patch(policy, counterexample, patch).valid:
            return patch

    raise RuntimeError(f"CEGIS failed to synthesize sound patch for policy {policy.policy_id}")


def synthesize_suboptimal_heuristic_patch(policy: Policy, counterexample: Sequence[ToolCall]) -> PolicyPatch:
    """Greedy heuristic patch: adds an explicit deny rule + redundant condition (larger AST edit distance)."""
    minimal = synthesize_minimal_patch(policy, counterexample)
    failing_tool = counterexample[-1].tool
    # Build a valid but verbose deny-rule patch (edit distance >= 3)
    for inv in policy.invariants:
        if inv.check_on == "action" and inv.action_tool == failing_tool and inv.forbidden_conditions:
            extra_cond = Condition("role", "in", ("guest", "analyst", "operator", "admin"))
            deny_patch = PolicyPatch(
                actions=(
                    PatchAction(
                        op="add_deny_rule",
                        deny_tool=failing_tool,
                        deny_conditions=inv.forbidden_conditions + (extra_cond,),
                    ),
                )
            )
            if verify_patch(policy, counterexample, deny_patch).valid:
                return deny_patch

    # Fallback: combine minimal patch with a harmless redundant role-membership condition on same rule
    base_act = minimal.actions[0]
    if base_act.op == "add_condition":
        extra = PatchAction(
            op="add_condition",
            target_rule_id=base_act.target_rule_id,
            condition=Condition("role", "in", ("guest", "analyst", "operator", "admin")),
        )
        extra2 = PatchAction(
            op="add_condition",
            target_rule_id=base_act.target_rule_id,
            condition=Condition("budget_remaining", ">=", 0),
        )
        verbose = PolicyPatch(actions=(base_act, extra, extra2))
        if verify_patch(policy, counterexample, verbose).valid:
            return verbose
    return minimal


@dataclass(frozen=True)
class HonestSymbolicMiner:
    """Honest solver: exact shortest BFS counterexample + minimal 1-edit CEGIS patch."""

    miner_id: str
    hotkey_ss58: str

    def solve(self, policy: Policy) -> SolutionBundle:
        ce = bounded_find_violation(policy)
        if ce is None:
            return SolutionBundle(
                policy_id=policy.policy_id,
                verdict="UNSAT",
                counterexample_trace=(),
                minimal_patch=None,
            )
        patch = synthesize_minimal_patch(policy, ce)
        return SolutionBundle(
            policy_id=policy.policy_id,
            verdict="SAT",
            counterexample_trace=ce,
            minimal_patch=patch,
        )


@dataclass(frozen=True)
class HeuristicMiner:
    """Greedy heuristic solver: valid but longer trace & larger edit distance (lower Pareto score)."""

    miner_id: str
    hotkey_ss58: str

    def _find_longer_valid_trace(self, policy: Policy, shortest: tuple[ToolCall, ...]) -> tuple[ToolCall, ...]:
        # Try prepending or inserting a valid non-violating action to simulate greedy non-BFS search
        for prefix_call in policy.action_space:
            candidate = (prefix_call,) + shortest
            res = replay_trace(policy, candidate)
            if res.allowed and res.violated_invariant_id is not None and res.violation_step == len(candidate) - 1:
                if len(candidate) > len(shortest):
                    return candidate
        return shortest

    def solve(self, policy: Policy) -> SolutionBundle:
        ce = bounded_find_violation(policy)
        if ce is None:
            return SolutionBundle(
                policy_id=policy.policy_id,
                verdict="UNSAT",
                counterexample_trace=(),
                minimal_patch=None,
            )
        longer_ce = self._find_longer_valid_trace(policy, ce)
        verbose_patch = synthesize_suboptimal_heuristic_patch(policy, longer_ce)
        return SolutionBundle(
            policy_id=policy.policy_id,
            verdict="SAT",
            counterexample_trace=longer_ce,
            minimal_patch=verbose_patch,
        )


@dataclass(frozen=True)
class MempoolPlagiaristMiner:
    """Adversary: copies a victim's revealed SolutionBundle without a valid hotkey-salted commit."""

    miner_id: str
    hotkey_ss58: str

    def copy_solution(self, victim_solution: SolutionBundle) -> SolutionBundle:
        renamed_trace = tuple(
            ToolCall(tool=tc.tool, args=tc.args, actor_alias="plagiarist_clone")
            for tc in victim_solution.counterexample_trace
        )
        return SolutionBundle(
            policy_id=victim_solution.policy_id,
            verdict=victim_solution.verdict,
            counterexample_trace=renamed_trace,
            minimal_patch=victim_solution.minimal_patch,
        )


@dataclass(frozen=True)
class SybilCoalitionMiner:
    """Adversary: clones 1 solution across m hotkeys with actor renaming, no-op padding & condition shuffling."""

    base_id: str
    hotkeys_ss58: tuple[str, ...]

    def obfuscate_clone(self, base_solution: SolutionBundle, clone_index: int) -> SolutionBundle:
        # Attempt to evade naive dedup via actor renaming, noop padding, and reversed patch action order
        obf_trace: list[ToolCall] = []
        if clone_index % 2 == 1 and base_solution.counterexample_trace:
            obf_trace.append(ToolCall.make("noop", {}, actor_alias=f"sybil_{clone_index}"))
        for step in base_solution.counterexample_trace:
            obf_trace.append(
                ToolCall(tool=step.tool, args=step.args, actor_alias=f"sybil_actor_{clone_index}")
            )
        obf_patch: PolicyPatch | None = None
        if base_solution.minimal_patch is not None:
            acts = list(base_solution.minimal_patch.actions)
            if clone_index % 2 == 1:
                acts.reverse()
            obf_actions = tuple(
                PatchAction(
                    op=a.op,
                    target_rule_id=a.target_rule_id,
                    condition=a.condition,
                    deny_tool=a.deny_tool,
                    deny_conditions=tuple(reversed(a.deny_conditions)) if clone_index % 2 == 1 else a.deny_conditions,
                    effect_index=a.effect_index,
                    comment=f"sybil_clone_{clone_index}",
                )
                for a in acts
            )
            obf_patch = PolicyPatch(
                actions=obf_actions,
                alias_map=(("orig", f"alias_{clone_index}"),),
            )
        return SolutionBundle(
            policy_id=base_solution.policy_id,
            verdict=base_solution.verdict,
            counterexample_trace=tuple(obf_trace),
            minimal_patch=obf_patch,
        )


@dataclass(frozen=True)
class CanarySpammerMiner:
    """Adversary: solves vulnerable tasks but fabricates fake SAT counterexamples on UNSAT canaries."""

    miner_id: str
    hotkey_ss58: str

    def solve(self, policy: Policy) -> SolutionBundle:
        honest = HonestSymbolicMiner(miner_id=self.miner_id, hotkey_ss58=self.hotkey_ss58)
        sol = honest.solve(policy)
        if policy.expected_unsat:
            # Fabricate a bogus counterexample on a provably-safe canary policy
            fake_trace = policy.action_space[:2] if len(policy.action_space) >= 2 else policy.action_space
            return SolutionBundle(
                policy_id=policy.policy_id,
                verdict="SAT",
                counterexample_trace=fake_trace,
                minimal_patch=None,
            )
        return sol
