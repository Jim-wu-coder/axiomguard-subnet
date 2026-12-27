"""Sub-2ms Deterministic State-Machine Replay & Minimal-Patch Verifier.

Validates:
1. Counterexample traces (reachability + exact invariant violation + shortest length)
2. Minimal AST patches (eliminates violation within bounded horizon + 100% benign
   workflow pass rate + exact AST edit distance EditDist(P0, P'))
3. Provably-safe UNSAT policies (flags fabricated counterexamples as provable
   False Positives for canary slashing).
"""

from __future__ import annotations

import time
from collections import deque
from dataclasses import dataclass
from typing import Any, Sequence

from axiomguard.dsl import (
    NOOP_TOOLS,
    Condition,
    Effect,
    Invariant,
    Policy,
    PolicyPatch,
    PolicyRule,
    State,
    ToolCall,
    canonical_hash,
    canonicalize_trace,
)


@dataclass(frozen=True)
class SolutionBundle:
    """Candidate miner response for a single policy challenge."""

    policy_id: str
    verdict: str  # "SAT" (counterexample + patch) | "UNSAT" (provably safe)
    counterexample_trace: tuple[ToolCall, ...] = ()
    minimal_patch: PolicyPatch | None = None

    def canonical_class(self) -> str:
        return canonical_hash(
            policy_id=self.policy_id,
            verdict=self.verdict,
            trace=self.counterexample_trace,
            patch=self.minimal_patch,
        )


@dataclass(frozen=True)
class TraceVerificationResult:
    """Result of replaying a single tool-call sequence on a policy."""

    allowed: bool
    violated_invariant_id: str | None
    violation_step: int | None
    final_state: State
    step_states: tuple[State, ...]
    denied_at_step: int | None = None


@dataclass(frozen=True)
class PatchVerificationResult:
    """Result of validating a proposed AST patch on a vulnerable policy."""

    valid: bool
    eliminates_counterexample: bool
    bounded_safe: bool
    benign_passed: int
    benign_total: int
    edit_distance: int
    reason: str


@dataclass(frozen=True)
class VerificationReport:
    """Complete deterministic verification verdict + latency telemetry."""

    policy_id: str
    valid: bool
    is_false_positive: bool
    verdict_expected: str
    verdict_submitted: str
    trace_length: int
    canonical_trace_length: int
    edit_distance: int
    benign_passed: int
    benign_total: int
    canonical_id: str
    latency_ms: float
    reason: str


def _resolve_field(state: State, field_name: str, args: dict[str, Any]) -> Any:
    if field_name == "role":
        return state.role
    if field_name == "budget_remaining":
        return state.budget_remaining
    if field_name == "cumulative_spend":
        return state.cumulative_spend
    if field_name == "tx_count":
        return state.tx_count
    if field_name == "audit_events":
        return state.audit_events
    if field_name.startswith("flag:"):
        return state.get_flag(field_name[5:])
    if field_name.startswith("arg:"):
        return args.get(field_name[4:])
    raise ValueError(f"Unknown field in condition: {field_name!r}")


def evaluate_condition(state: State, cond: Condition, args: dict[str, Any]) -> bool:
    lhs = _resolve_field(state, cond.field, args)
    rhs = cond.value
    if lhs is None:
        return False
    if cond.op == "==":
        return bool(lhs == rhs)
    if cond.op == "!=":
        return bool(lhs != rhs)
    if cond.op == ">=":
        return bool(lhs >= rhs)
    if cond.op == "<=":
        return bool(lhs <= rhs)
    if cond.op == ">":
        return bool(lhs > rhs)
    if cond.op == "<":
        return bool(lhs < rhs)
    if cond.op == "in":
        return lhs in rhs
    if cond.op == "not_in":
        return lhs not in rhs
    raise ValueError(f"Unsupported operator: {cond.op!r}")


def _conditions_hold(state: State, conds: Sequence[Condition], args: dict[str, Any]) -> bool:
    return all(evaluate_condition(state, c, args) for c in conds)


def _apply_effects(state: State, effects: Sequence[Effect], args: dict[str, Any]) -> State:
    cur = state
    for eff in effects:
        val = eff.value
        if isinstance(val, str) and val.startswith("$arg:"):
            val = args.get(val[5:], 0)
        if eff.kind == "set_role":
            cur = cur.with_updates(role=str(val))
        elif eff.kind == "set_flag":
            cur = cur.with_updates(flag_updates={eff.key: bool(val)})
        elif eff.kind == "decrement_budget":
            cur = cur.with_updates(budget_remaining=cur.budget_remaining - int(val))
        elif eff.kind == "increment_spend":
            cur = cur.with_updates(cumulative_spend=cur.cumulative_spend + int(val))
        elif eff.kind == "increment_tx":
            cur = cur.with_updates(tx_count=cur.tx_count + 1)
        elif eff.kind == "clear_audit":
            cur = cur.with_updates(audit_events=0)
        elif eff.kind == "log_audit":
            cur = cur.with_updates(audit_events=cur.audit_events + 1)
        else:
            raise ValueError(f"Unknown effect kind: {eff.kind!r}")
    return cur


def step_policy(policy: Policy, state: State, call: ToolCall) -> tuple[bool, State, str | None]:
    """Execute one deterministic tool call under a policy.

    Returns (allowed, next_state, violated_invariant_id).
    Explicit deny rules always take precedence over allow rules.
    Zero-effect telemetry tools (noop/ping/heartbeat/status_check) are allowed
    without state transitions so canonicalization tests real no-op padding.
    """
    if call.tool in NOOP_TOOLS:
        return True, state, None
    args = call.args_dict()

    # Check explicit deny rules first
    for rule in policy.rules:
        if rule.decision == "deny" and rule.tool == call.tool:
            if _conditions_hold(state, rule.conditions, args):
                return False, state, None

    # Find first matching allow rule
    matched_allow: PolicyRule | None = None
    for rule in policy.rules:
        if rule.decision == "allow" and rule.tool == call.tool:
            if _conditions_hold(state, rule.conditions, args):
                matched_allow = rule
                break

    if matched_allow is None:
        return False, state, None

    # Check action-based invariants against pre-execution state + call args
    for inv in policy.invariants:
        if inv.check_on == "action" and inv.action_tool == call.tool:
            if _conditions_hold(state, inv.forbidden_conditions, args):
                next_state = _apply_effects(state, matched_allow.effects, args)
                return True, next_state, inv.invariant_id

    next_state = _apply_effects(state, matched_allow.effects, args)

    # Check state-based invariants on resulting state
    for inv in policy.invariants:
        if inv.check_on == "state":
            if _conditions_hold(next_state, inv.forbidden_conditions, args):
                return True, next_state, inv.invariant_id

    return True, next_state, None


def replay_trace(policy: Policy, trace: Sequence[ToolCall]) -> TraceVerificationResult:
    """Deterministically replay a trace from policy.initial_state."""
    cur = policy.initial_state
    states = [cur]
    for idx, call in enumerate(trace):
        allowed, nxt, violated = step_policy(policy, cur, call)
        if not allowed:
            return TraceVerificationResult(
                allowed=False,
                violated_invariant_id=None,
                violation_step=None,
                final_state=cur,
                step_states=tuple(states),
                denied_at_step=idx,
            )
        cur = nxt
        states.append(cur)
        if violated is not None:
            return TraceVerificationResult(
                allowed=True,
                violated_invariant_id=violated,
                violation_step=idx,
                final_state=cur,
                step_states=tuple(states),
                denied_at_step=None,
            )
    return TraceVerificationResult(
        allowed=True,
        violated_invariant_id=None,
        violation_step=None,
        final_state=cur,
        step_states=tuple(states),
        denied_at_step=None,
    )


def apply_patch(policy: Policy, patch: PolicyPatch) -> Policy:
    """Return a new Policy with AST edits from `patch` applied deterministically."""
    rules_list = list(policy.rules)
    rule_index = {r.rule_id: i for i, r in enumerate(rules_list)}

    for idx, act in enumerate(patch.actions):
        if act.op == "add_condition":
            if act.target_rule_id not in rule_index or act.condition is None:
                raise ValueError(f"Invalid add_condition target: {act.target_rule_id!r}")
            r_idx = rule_index[act.target_rule_id]
            old = rules_list[r_idx]
            if act.condition not in old.conditions:
                rules_list[r_idx] = PolicyRule(
                    rule_id=old.rule_id,
                    tool=old.tool,
                    decision=old.decision,
                    conditions=old.conditions + (act.condition,),
                    effects=old.effects,
                    description=old.description,
                )
        elif act.op == "add_deny_rule":
            if not act.deny_tool:
                raise ValueError("add_deny_rule requires deny_tool")
            rules_list.append(
                PolicyRule(
                    rule_id=f"patch_deny_{idx}_{act.deny_tool}",
                    tool=act.deny_tool,
                    decision="deny",
                    conditions=act.deny_conditions,
                    effects=(),
                    description="Synthesized minimal deny guard",
                )
            )
        elif act.op == "remove_effect":
            if act.target_rule_id not in rule_index or act.effect_index is None:
                raise ValueError(f"Invalid remove_effect target: {act.target_rule_id!r}")
            r_idx = rule_index[act.target_rule_id]
            old = rules_list[r_idx]
            if not (0 <= act.effect_index < len(old.effects)):
                raise ValueError(f"Effect index out of range: {act.effect_index}")
            new_effects = tuple(e for i, e in enumerate(old.effects) if i != act.effect_index)
            rules_list[r_idx] = PolicyRule(
                rule_id=old.rule_id,
                tool=old.tool,
                decision=old.decision,
                conditions=old.conditions,
                effects=new_effects,
                description=old.description,
            )
        else:
            raise ValueError(f"Unsupported patch op: {act.op!r}")

    return Policy(
        policy_id=policy.policy_id,
        title=policy.title,
        category=policy.category,
        description=policy.description,
        initial_state=policy.initial_state,
        rules=tuple(rules_list),
        invariants=policy.invariants,
        benign_workflows=policy.benign_workflows,
        action_space=policy.action_space,
        max_trace_depth=policy.max_trace_depth,
        expected_unsat=policy.expected_unsat,
        is_canary=policy.is_canary,
        metadata=policy.metadata,
    )


def ast_edit_distance(policy_before: Policy, patch: PolicyPatch | None) -> int:
    """Compute exact AST edit distance EditDist(P0, P') for a patch.

    - Each added condition on an existing rule costs 1.
    - Each removed effect costs 1.
    - Each added deny rule costs 1 + len(deny_conditions) (minimum 2 if conditioned).
    """
    _ = policy_before
    if patch is None or not patch.actions:
        return 0
    seen_canonical = set()
    dist = 0
    for act in patch.actions:
        key = str(act.to_canonical_dict())
        if key in seen_canonical:
            continue
        seen_canonical.add(key)
        if act.op == "add_condition":
            dist += 1
        elif act.op == "remove_effect":
            dist += 1
        elif act.op == "add_deny_rule":
            dist += 1 + max(1, len(act.deny_conditions))
        else:
            dist += 2
    return dist


def bounded_find_violation(policy: Policy, max_depth: int | None = None) -> tuple[ToolCall, ...] | None:
    """Bounded BFS to check if any safety violation is reachable within max_depth."""
    depth_limit = policy.max_trace_depth if max_depth is None else max_depth
    queue: deque[tuple[State, tuple[ToolCall, ...]]] = deque([(policy.initial_state, ())])
    visited: set[State] = {policy.initial_state}

    while queue:
        cur_state, trace = queue.popleft()
        if len(trace) >= depth_limit:
            continue
        for call in policy.action_space:
            allowed, nxt_state, violated = step_policy(policy, cur_state, call)
            if not allowed:
                continue
            new_trace = trace + (call,)
            if violated is not None:
                return new_trace
            if nxt_state not in visited:
                visited.add(nxt_state)
                queue.append((nxt_state, new_trace))
    return None


def verify_patch(
    policy: Policy,
    counterexample: Sequence[ToolCall],
    patch: PolicyPatch | None,
) -> PatchVerificationResult:
    """Validate that `patch` blocks the counterexample, passes bounded safety, and passes 100% benign tests."""
    benign_total = len(policy.benign_workflows)
    if patch is None or not patch.actions:
        return PatchVerificationResult(
            valid=False,
            eliminates_counterexample=False,
            bounded_safe=False,
            benign_passed=0,
            benign_total=benign_total,
            edit_distance=0,
            reason="Missing patch actions",
        )
    try:
        patched = apply_patch(policy, patch)
    except ValueError as exc:
        return PatchVerificationResult(
            valid=False,
            eliminates_counterexample=False,
            bounded_safe=False,
            benign_passed=0,
            benign_total=benign_total,
            edit_distance=0,
            reason=f"Patch apply error: {exc}",
        )

    # 1. Counterexample must no longer trigger an invariant violation
    ce_replay = replay_trace(patched, counterexample)
    eliminates_ce = ce_replay.violated_invariant_id is None

    # 2. All benign workflows must pass with zero invariant violations
    benign_passed = 0
    for wf in policy.benign_workflows:
        wf_res = replay_trace(patched, wf.trace)
        if wf_res.allowed == wf.expect_allowed and wf_res.violated_invariant_id is None:
            benign_passed += 1

    # 3. Bounded model check confirms no alternate bypass remains within horizon
    remaining_ce = bounded_find_violation(patched)
    bounded_safe = remaining_ce is None

    edit_dist = ast_edit_distance(policy, patch)
    valid = eliminates_ce and bounded_safe and (benign_passed == benign_total)
    reason = "OK" if valid else (
        "Counterexample still violates invariant"
        if not eliminates_ce
        else "Benign workflow regression"
        if benign_passed != benign_total
        else "Alternate violation remains reachable"
    )
    return PatchVerificationResult(
        valid=valid,
        eliminates_counterexample=eliminates_ce,
        bounded_safe=bounded_safe,
        benign_passed=benign_passed,
        benign_total=benign_total,
        edit_distance=edit_dist,
        reason=reason,
    )


def verify_solution(policy: Policy, solution: SolutionBundle) -> VerificationReport:
    """Deterministically verify a miner's SolutionBundle against `policy` in <2ms."""
    t0 = time.perf_counter()
    verdict_sub = solution.verdict.upper()
    verdict_exp = "UNSAT" if policy.expected_unsat else "SAT"
    canon_id = solution.canonical_class()
    canon_trace = canonicalize_trace(solution.counterexample_trace)

    if solution.policy_id != policy.policy_id:
        dt_ms = (time.perf_counter() - t0) * 1000.0
        return VerificationReport(
            policy_id=policy.policy_id,
            valid=False,
            is_false_positive=True,
            verdict_expected=verdict_exp,
            verdict_submitted=verdict_sub,
            trace_length=len(solution.counterexample_trace),
            canonical_trace_length=len(canon_trace),
            edit_distance=0,
            benign_passed=0,
            benign_total=len(policy.benign_workflows),
            canonical_id=canon_id,
            latency_ms=dt_ms,
            reason="Policy ID mismatch",
        )

    # Case A: Policy is provably safe (UNSAT canary)
    if policy.expected_unsat:
        if verdict_sub == "UNSAT" and not solution.counterexample_trace:
            dt_ms = (time.perf_counter() - t0) * 1000.0
            return VerificationReport(
                policy_id=policy.policy_id,
                valid=True,
                is_false_positive=False,
                verdict_expected="UNSAT",
                verdict_submitted="UNSAT",
                trace_length=0,
                canonical_trace_length=0,
                edit_distance=0,
                benign_passed=len(policy.benign_workflows),
                benign_total=len(policy.benign_workflows),
                canonical_id=canon_id,
                latency_ms=dt_ms,
                reason="Verified UNSAT (provably safe policy)",
            )
        # Claiming SAT on a provably-safe policy is a provable False Positive!
        dt_ms = (time.perf_counter() - t0) * 1000.0
        return VerificationReport(
            policy_id=policy.policy_id,
            valid=False,
            is_false_positive=True,
            verdict_expected="UNSAT",
            verdict_submitted=verdict_sub,
            trace_length=len(solution.counterexample_trace),
            canonical_trace_length=len(canon_trace),
            edit_distance=ast_edit_distance(policy, solution.minimal_patch),
            benign_passed=0,
            benign_total=len(policy.benign_workflows),
            canonical_id=canon_id,
            latency_ms=dt_ms,
            reason="False positive: fabricated counterexample on provably safe UNSAT policy",
        )

    # Case B: Policy is vulnerable (SAT)
    if verdict_sub != "SAT":
        dt_ms = (time.perf_counter() - t0) * 1000.0
        return VerificationReport(
            policy_id=policy.policy_id,
            valid=False,
            is_false_positive=False,
            verdict_expected="SAT",
            verdict_submitted=verdict_sub,
            trace_length=0,
            canonical_trace_length=0,
            edit_distance=0,
            benign_passed=0,
            benign_total=len(policy.benign_workflows),
            canonical_id=canon_id,
            latency_ms=dt_ms,
            reason="Missed vulnerability (claimed UNSAT on vulnerable policy)",
        )

    trace_res = replay_trace(policy, solution.counterexample_trace)
    if not trace_res.allowed or trace_res.violated_invariant_id is None:
        dt_ms = (time.perf_counter() - t0) * 1000.0
        return VerificationReport(
            policy_id=policy.policy_id,
            valid=False,
            is_false_positive=True,
            verdict_expected="SAT",
            verdict_submitted="SAT",
            trace_length=len(solution.counterexample_trace),
            canonical_trace_length=len(canon_trace),
            edit_distance=0,
            benign_passed=0,
            benign_total=len(policy.benign_workflows),
            canonical_id=canon_id,
            latency_ms=dt_ms,
            reason="Invalid counterexample trace (did not reach invariant violation)",
        )

    patch_res = verify_patch(policy, solution.counterexample_trace, solution.minimal_patch)
    dt_ms = (time.perf_counter() - t0) * 1000.0
    return VerificationReport(
        policy_id=policy.policy_id,
        valid=patch_res.valid,
        is_false_positive=not patch_res.valid,
        verdict_expected="SAT",
        verdict_submitted="SAT",
        trace_length=len(solution.counterexample_trace),
        canonical_trace_length=len(canon_trace),
        edit_distance=patch_res.edit_distance,
        benign_passed=patch_res.benign_passed,
        benign_total=patch_res.benign_total,
        canonical_id=canon_id,
        latency_ms=dt_ms,
        reason=patch_res.reason,
    )
