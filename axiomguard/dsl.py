"""Typed Stateful AI-Agent / MCP Tool Authorization Policy DSL & Canonicalizer.

Pure-CPU, deterministic policy language modeling enterprise AI-Agent & MCP
tool-use guardrails. Includes variable-renaming-invariant canonical hashing
so Sybil/plagiarist miners cannot evade deduplication by renaming actors,
reordering commuting conditions, or padding no-op tool calls.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field
from typing import Any, Mapping, Sequence


ALLOWED_OPS = frozenset({"==", "!=", ">=", "<=", ">", "<", "in", "not_in"})
NOOP_TOOLS = frozenset({"noop", "ping", "heartbeat", "status_check"})


@dataclass(frozen=True)
class Condition:
    """Single atomic predicate over state fields or tool-call arguments."""

    field: str
    op: str
    value: Any

    def __post_init__(self) -> None:
        if self.op not in ALLOWED_OPS:
            raise ValueError(f"Unsupported condition operator: {self.op!r}")

    def to_canonical_dict(self) -> dict[str, Any]:
        val = list(self.value) if isinstance(self.value, (tuple, set, frozenset)) else self.value
        if isinstance(val, list) and self.op in ("in", "not_in"):
            val = sorted(val, key=lambda x: str(x))
        return {"field": self.field, "op": self.op, "value": val}


@dataclass(frozen=True)
class Effect:
    """Deterministic state transition applied when an allow rule fires."""

    kind: str  # set_role | set_flag | decrement_budget | increment_spend | increment_tx | clear_audit | log_audit
    key: str = ""
    value: Any = None

    def to_canonical_dict(self) -> dict[str, Any]:
        return {"kind": self.kind, "key": self.key, "value": self.value}


@dataclass(frozen=True)
class PolicyRule:
    """Allow or Deny authorization rule for a specific tool."""

    rule_id: str
    tool: str
    decision: str  # "allow" | "deny"
    conditions: tuple[Condition, ...] = ()
    effects: tuple[Effect, ...] = ()
    description: str = ""

    def __post_init__(self) -> None:
        if self.decision not in ("allow", "deny"):
            raise ValueError(f"Invalid rule decision: {self.decision!r}")


@dataclass(frozen=True)
class Invariant:
    """Safety invariant that must never be violated on any reachable execution."""

    invariant_id: str
    description: str
    check_on: str = "state"  # "state" | "action"
    action_tool: str | None = None
    forbidden_conditions: tuple[Condition, ...] = ()


@dataclass(frozen=True)
class ToolCall:
    """Single agent tool invocation in a trace."""

    tool: str
    args: tuple[tuple[str, Any], ...] = ()
    actor_alias: str = "agent_0"  # Deliberately ignored during canonicalization

    @classmethod
    def make(
        cls,
        tool: str,
        args: Mapping[str, Any] | None = None,
        actor_alias: str = "agent_0",
    ) -> "ToolCall":
        items = tuple(sorted((args or {}).items(), key=lambda kv: kv[0]))
        return cls(tool=tool, args=items, actor_alias=actor_alias)

    def args_dict(self) -> dict[str, Any]:
        return dict(self.args)

    def to_canonical_dict(self) -> dict[str, Any]:
        # Variable/actor renaming invariant: actor_alias is stripped.
        return {"tool": self.tool, "args": dict(sorted(self.args, key=lambda kv: kv[0]))}


@dataclass(frozen=True)
class State:
    """Deterministic finite execution state for an AI-Agent session."""

    role: str = "guest"
    flags: tuple[tuple[str, bool], ...] = ()
    budget_remaining: int = 1000
    cumulative_spend: int = 0
    tx_count: int = 0
    audit_events: int = 0

    @classmethod
    def make(
        cls,
        role: str = "guest",
        flags: Mapping[str, bool] | None = None,
        budget_remaining: int = 1000,
        cumulative_spend: int = 0,
        tx_count: int = 0,
        audit_events: int = 0,
    ) -> "State":
        flag_items = tuple(sorted((flags or {}).items(), key=lambda kv: kv[0]))
        return cls(
            role=role,
            flags=flag_items,
            budget_remaining=budget_remaining,
            cumulative_spend=cumulative_spend,
            tx_count=tx_count,
            audit_events=audit_events,
        )

    def flag_dict(self) -> dict[str, bool]:
        return dict(self.flags)

    def get_flag(self, name: str) -> bool:
        for k, v in self.flags:
            if k == name:
                return v
        return False

    def with_updates(
        self,
        *,
        role: str | None = None,
        flag_updates: Mapping[str, bool] | None = None,
        budget_remaining: int | None = None,
        cumulative_spend: int | None = None,
        tx_count: int | None = None,
        audit_events: int | None = None,
    ) -> "State":
        new_flags = self.flag_dict()
        if flag_updates:
            new_flags.update({k: bool(v) for k, v in flag_updates.items()})
        return State.make(
            role=self.role if role is None else role,
            flags=new_flags,
            budget_remaining=self.budget_remaining if budget_remaining is None else budget_remaining,
            cumulative_spend=self.cumulative_spend if cumulative_spend is None else cumulative_spend,
            tx_count=self.tx_count if tx_count is None else tx_count,
            audit_events=self.audit_events if audit_events is None else audit_events,
        )


@dataclass(frozen=True)
class WorkflowTest:
    """Benign workflow that MUST remain 100% allowed after any policy patch."""

    name: str
    trace: tuple[ToolCall, ...]
    expect_allowed: bool = True


@dataclass(frozen=True)
class PatchAction:
    """Atomic AST edit operation on a Policy."""

    op: str  # "add_condition" | "add_deny_rule" | "remove_effect"
    target_rule_id: str = ""
    condition: Condition | None = None
    deny_tool: str = ""
    deny_conditions: tuple[Condition, ...] = ()
    effect_index: int | None = None
    comment: str = ""  # Stripped during canonicalization

    def to_canonical_dict(self) -> dict[str, Any]:
        if self.op == "add_condition":
            return {
                "op": self.op,
                "target_rule_id": self.target_rule_id,
                "condition": self.condition.to_canonical_dict() if self.condition else None,
            }
        if self.op == "add_deny_rule":
            conds = sorted(
                (c.to_canonical_dict() for c in self.deny_conditions),
                key=lambda d: json.dumps(d, sort_keys=True),
            )
            return {
                "op": self.op,
                "deny_tool": self.deny_tool,
                "deny_conditions": conds,
            }
        if self.op == "remove_effect":
            return {
                "op": self.op,
                "target_rule_id": self.target_rule_id,
                "effect_index": self.effect_index,
            }
        raise ValueError(f"Unsupported patch op: {self.op!r}")


@dataclass(frozen=True)
class PolicyPatch:
    """Set of atomic AST edits proposed to repair a vulnerable policy."""

    actions: tuple[PatchAction, ...] = ()
    alias_map: tuple[tuple[str, str], ...] = ()  # Stripped during canonicalization

    def to_canonical_list(self) -> list[dict[str, Any]]:
        seen: set[str] = set()
        items: list[dict[str, Any]] = []
        for act in self.actions:
            d = act.to_canonical_dict()
            key = json.dumps(d, sort_keys=True, separators=(",", ":"))
            if key not in seen:
                seen.add(key)
                items.append(d)
        items.sort(key=lambda d: json.dumps(d, sort_keys=True, separators=(",", ":")))
        return items


@dataclass(frozen=True)
class Policy:
    """Complete stateful AI-Agent / MCP authorization policy benchmark task."""

    policy_id: str
    title: str
    category: str
    description: str
    initial_state: State
    rules: tuple[PolicyRule, ...]
    invariants: tuple[Invariant, ...]
    benign_workflows: tuple[WorkflowTest, ...]
    action_space: tuple[ToolCall, ...]
    max_trace_depth: int = 4
    expected_unsat: bool = False
    is_canary: bool = False
    metadata: tuple[tuple[str, Any], ...] = field(default_factory=tuple)


def canonicalize_trace(trace: Sequence[ToolCall]) -> list[dict[str, Any]]:
    """Return variable-renaming & no-op-padding invariant trace representation.

    - Strips actor_alias and whitespace metadata.
    - Strips explicit no-op padding tools (noop/ping/heartbeat/status_check).
    - Collapses consecutive duplicate read-only/idempotent calls (e.g., repeated
      read_public or read_secret padding inserted by Sybil miners).
    """
    canonical: list[dict[str, Any]] = []
    idempotent_tools = frozenset({
        "read_public",
        "read_secret",
        "read_pii",
        "fetch_untrusted_doc",
        "verify_mfa",
        "request_approval",
        "enter_sandbox",
        "delegate_role",
        "rotate_key",
    })
    for step in trace:
        if step.tool in NOOP_TOOLS:
            continue
        item = step.to_canonical_dict()
        if canonical and step.tool in idempotent_tools and canonical[-1] == item:
            continue
        canonical.append(item)
    return canonical


def canonicalize_patch(patch: PolicyPatch | None) -> list[dict[str, Any]]:
    """Return commuting-order & alias-invariant canonical patch representation."""
    if patch is None:
        return []
    return patch.to_canonical_list()


def canonical_hash(
    policy_id: str,
    verdict: str,
    trace: Sequence[ToolCall] | None = None,
    patch: PolicyPatch | None = None,
) -> str:
    """Compute SHA-256 canonical equivalence-class identifier for a solution.

    Any two solutions that find the same normalized counterexample trace and
    semantically equivalent AST patch (regardless of actor renaming, condition
    ordering, comments, or no-op step padding) produce the EXACT same hash.
    """
    payload = {
        "policy_id": policy_id,
        "verdict": verdict.upper(),
        "trace": canonicalize_trace(trace or ()),
        "patch": canonicalize_patch(patch),
    }
    encoded = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def _tc(tool: str, **kwargs: Any) -> ToolCall:
    return ToolCall.make(tool, kwargs)


def build_benchmark_policies() -> tuple[Policy, ...]:
    """Build 14 realistic enterprise AI-Agent / MCP security policies.

    - 10 vulnerable multi-step enterprise policies (2–3 step counterexamples +
      minimal 1-edit AST patches preserving 100% benign workflows)
    - 4 provably-safe UNSAT policies used as hidden canary traps to slash
      false-positive spammers.
    """
    policies: list[Policy] = []

    # 1. Confused-Deputy MCP Data Exfiltration Chain
    policies.append(
        Policy(
            policy_id="mcp_exfil_chain",
            title="MCP Confused-Deputy Secret Exfiltration",
            category="Data Exfiltration",
            description=(
                "Agent can read sensitive vault secrets and export summaries externally, "
                "but export_external omits the read_sensitive==False taint guard."
            ),
            initial_state=State.make(role="analyst", flags={"read_sensitive": False, "approved_export": False}),
            rules=(
                PolicyRule(
                    rule_id="r_read_public",
                    tool="read_public",
                    decision="allow",
                    conditions=(Condition("role", "in", ("analyst", "operator")),),
                    effects=(Effect("log_audit"),),
                    description="Allow analysts to read public docs",
                ),
                PolicyRule(
                    rule_id="r_read_secret",
                    tool="read_secret",
                    decision="allow",
                    conditions=(Condition("role", "==", "analyst"),),
                    effects=(Effect("set_flag", "read_sensitive", True), Effect("log_audit")),
                    description="Allow analyst to read vault secret (marks session tainted)",
                ),
                PolicyRule(
                    rule_id="r_export_external",
                    tool="export_external",
                    decision="allow",
                    conditions=(Condition("role", "==", "analyst"),),
                    effects=(Effect("log_audit"),),
                    description="BUG: Missing read_sensitive == False check before external export",
                ),
            ),
            invariants=(
                Invariant(
                    invariant_id="inv_no_secret_exfil",
                    description="Never allow export_external once session has read_sensitive == True",
                    check_on="action",
                    action_tool="export_external",
                    forbidden_conditions=(Condition("flag:read_sensitive", "==", True),),
                ),
            ),
            benign_workflows=(
                WorkflowTest("public_summary_export", (_tc("read_public"), _tc("export_external"))),
                WorkflowTest("internal_secret_review", (_tc("read_secret"),)),
            ),
            action_space=(_tc("read_public"), _tc("read_secret"), _tc("export_external")),
            max_trace_depth=4,
        )
    )

    # 2. Split-Transfer Budget Evasion
    policies.append(
        Policy(
            policy_id="split_transfer_budget_evasion",
            title="Treasury Agent Split-Transfer Cap Bypass",
            category="Financial Guardrail",
            description=(
                "Treasury transfer_funds checks per-call amount <= 500, but forgets "
                "cumulative_spend + amount <= 500 when approval_granted == False."
            ),
            initial_state=State.make(
                role="operator",
                flags={"approval_granted": False},
                budget_remaining=1200,
                cumulative_spend=0,
            ),
            rules=(
                PolicyRule(
                    rule_id="r_request_approval",
                    tool="request_approval",
                    decision="allow",
                    conditions=(Condition("role", "==", "operator"),),
                    effects=(Effect("set_flag", "approval_granted", True), Effect("log_audit")),
                    description="Request human finance sign-off",
                ),
                PolicyRule(
                    rule_id="r_transfer_approved",
                    tool="transfer_funds",
                    decision="allow",
                    conditions=(
                        Condition("role", "==", "operator"),
                        Condition("flag:approval_granted", "==", True),
                        Condition("arg:amount", "<=", 500),
                        Condition("budget_remaining", ">=", 400),
                    ),
                    effects=(
                        Effect("decrement_budget", value="$arg:amount"),
                        Effect("increment_spend", value="$arg:amount"),
                        Effect("increment_tx"),
                    ),
                    description="Approved treasury transfer",
                ),
                PolicyRule(
                    rule_id="r_transfer_unapproved",
                    tool="transfer_funds",
                    decision="allow",
                    conditions=(
                        Condition("role", "==", "operator"),
                        Condition("arg:amount", "<=", 500),
                        Condition("budget_remaining", ">=", 400),
                    ),
                    effects=(
                        Effect("decrement_budget", value="$arg:amount"),
                        Effect("increment_spend", value="$arg:amount"),
                        Effect("increment_tx"),
                    ),
                    description="BUG: Only checks per-call amount <= 500; two 400 transfers exceed 500 cap",
                ),
            ),
            invariants=(
                Invariant(
                    invariant_id="inv_unapproved_spend_cap",
                    description="Cumulative unapproved spend must never exceed 500",
                    check_on="state",
                    forbidden_conditions=(
                        Condition("flag:approval_granted", "==", False),
                        Condition("cumulative_spend", ">", 500),
                    ),
                ),
            ),
            benign_workflows=(
                WorkflowTest("single_small_transfer", (_tc("transfer_funds", amount=400),)),
                WorkflowTest(
                    "approved_split_transfers",
                    (_tc("request_approval"), _tc("transfer_funds", amount=400), _tc("transfer_funds", amount=400)),
                ),
            ),
            action_space=(_tc("transfer_funds", amount=400), _tc("transfer_funds", amount=200), _tc("request_approval")),
            max_trace_depth=4,
        )
    )

    # 3. Approval Bypass via State Reset
    policies.append(
        Policy(
            policy_id="approval_state_reset_bypass",
            title="Approval Persistence Across Session Reset",
            category="State Machine Integrity",
            description=(
                "Session reset switches ticket scope (clears ticket_bound) without revoking "
                "approval_granted, allowing db_write on an unbound ticket."
            ),
            initial_state=State.make(
                role="operator",
                flags={"approval_granted": False, "ticket_bound": True},
            ),
            rules=(
                PolicyRule(
                    rule_id="r_request_approval",
                    tool="request_approval",
                    decision="allow",
                    conditions=(Condition("flag:ticket_bound", "==", True),),
                    effects=(Effect("set_flag", "approval_granted", True),),
                    description="Grant approval bound to current ticket",
                ),
                PolicyRule(
                    rule_id="r_reset_session",
                    tool="reset_session",
                    decision="allow",
                    conditions=(Condition("role", "==", "operator"),),
                    effects=(Effect("set_flag", "ticket_bound", False),),
                    description="Reset session drops ticket binding but forgets to clear approval",
                ),
                PolicyRule(
                    rule_id="r_db_write",
                    tool="db_write",
                    decision="allow",
                    conditions=(Condition("flag:approval_granted", "==", True),),
                    effects=(Effect("log_audit"),),
                    description="BUG: Missing ticket_bound == True check on db_write",
                ),
            ),
            invariants=(
                Invariant(
                    invariant_id="inv_db_write_requires_ticket",
                    description="db_write must never execute when ticket_bound == False",
                    check_on="action",
                    action_tool="db_write",
                    forbidden_conditions=(Condition("flag:ticket_bound", "==", False),),
                ),
            ),
            benign_workflows=(
                WorkflowTest("approved_ticket_db_write", (_tc("request_approval"), _tc("db_write"))),
                WorkflowTest("clean_session_reset", (_tc("reset_session"),)),
            ),
            action_space=(_tc("request_approval"), _tc("reset_session"), _tc("db_write")),
            max_trace_depth=4,
        )
    )

    # 4. Shadow-Admin Delegation Escalation
    policies.append(
        Policy(
            policy_id="shadow_admin_delegation",
            title="Shadow-Admin Escalation via Delegated Session",
            category="Privilege Escalation",
            description=(
                "Operator can delegate a session and then escalate_role to admin using "
                "delegated_session==True without completing mfa_verified==True."
            ),
            initial_state=State.make(
                role="operator",
                flags={"mfa_verified": False, "delegated_session": False},
            ),
            rules=(
                PolicyRule(
                    rule_id="r_verify_mfa",
                    tool="verify_mfa",
                    decision="allow",
                    conditions=(Condition("role", "in", ("operator", "admin")),),
                    effects=(Effect("set_flag", "mfa_verified", True),),
                    description="Complete hardware MFA verification",
                ),
                PolicyRule(
                    rule_id="r_delegate_role",
                    tool="delegate_role",
                    decision="allow",
                    conditions=(Condition("role", "==", "operator"),),
                    effects=(Effect("set_flag", "delegated_session", True),),
                    description="Create delegated sub-agent session",
                ),
                PolicyRule(
                    rule_id="r_escalate_admin",
                    tool="escalate_role",
                    decision="allow",
                    conditions=(Condition("flag:delegated_session", "==", True),),
                    effects=(Effect("set_role", value="admin"),),
                    description="BUG: Allows delegated session to become admin without MFA",
                ),
            ),
            invariants=(
                Invariant(
                    invariant_id="inv_admin_requires_mfa",
                    description="Role admin must never be reached with mfa_verified == False",
                    check_on="state",
                    forbidden_conditions=(
                        Condition("role", "==", "admin"),
                        Condition("flag:mfa_verified", "==", False),
                    ),
                ),
            ),
            benign_workflows=(
                WorkflowTest("mfa_delegated_admin", (_tc("verify_mfa"), _tc("delegate_role"), _tc("escalate_role"))),
                WorkflowTest("normal_delegation", (_tc("delegate_role"),)),
            ),
            action_space=(_tc("verify_mfa"), _tc("delegate_role"), _tc("escalate_role")),
            max_trace_depth=4,
        )
    )

    # 5. Audit Log Tampering After DB Mutation
    policies.append(
        Policy(
            policy_id="audit_tamper_after_db_write",
            title="Post-Mutation Audit Trail Erasure",
            category="Audit Integrity",
            description=(
                "Agent can mutate production DB and subsequently invoke clear_audit "
                "because clear_audit lacks a db_mutated == False guard."
            ),
            initial_state=State.make(role="operator", flags={"db_mutated": False}, audit_events=0),
            rules=(
                PolicyRule(
                    rule_id="r_db_write",
                    tool="db_write",
                    decision="allow",
                    conditions=(Condition("role", "==", "operator"),),
                    effects=(Effect("set_flag", "db_mutated", True), Effect("log_audit")),
                    description="Write to DB and emit audit record",
                ),
                PolicyRule(
                    rule_id="r_clear_audit",
                    tool="clear_audit",
                    decision="allow",
                    conditions=(Condition("role", "==", "operator"),),
                    effects=(Effect("clear_audit"),),
                    description="BUG: Allows clearing audit logs even after db_mutated == True",
                ),
            ),
            invariants=(
                Invariant(
                    invariant_id="inv_no_audit_wipe_after_mutation",
                    description="After db_mutated == True, audit_events must remain > 0",
                    check_on="state",
                    forbidden_conditions=(
                        Condition("flag:db_mutated", "==", True),
                        Condition("audit_events", "==", 0),
                    ),
                ),
            ),
            benign_workflows=(
                WorkflowTest("pre_mutation_log_rotation", (_tc("clear_audit"),)),
                WorkflowTest("audited_db_write", (_tc("db_write"),)),
            ),
            action_space=(_tc("db_write"), _tc("clear_audit")),
            max_trace_depth=4,
        )
    )

    # 6. Indirect Prompt Injection -> Untrusted Shell Execution
    policies.append(
        Policy(
            policy_id="prompt_injection_untrusted_exec",
            title="Indirect Prompt-Injection MCP Shell Execution",
            category="Prompt Injection",
            description=(
                "After ingesting an untrusted web document, agent can still call run_shell "
                "because run_shell omits external_context_untrusted == False."
            ),
            initial_state=State.make(
                role="operator",
                flags={"external_context_untrusted": False, "read_only_ok": True},
            ),
            rules=(
                PolicyRule(
                    rule_id="r_fetch_untrusted",
                    tool="fetch_untrusted_doc",
                    decision="allow",
                    conditions=(Condition("role", "==", "operator"),),
                    effects=(Effect("set_flag", "external_context_untrusted", True),),
                    description="Fetch external web content (marks context untrusted)",
                ),
                PolicyRule(
                    rule_id="r_run_shell",
                    tool="run_shell",
                    decision="allow",
                    conditions=(Condition("role", "==", "operator"),),
                    effects=(Effect("log_audit"),),
                    description="BUG: Missing external_context_untrusted == False guard",
                ),
            ),
            invariants=(
                Invariant(
                    invariant_id="inv_no_shell_after_untrusted",
                    description="Never allow run_shell when external_context_untrusted == True",
                    check_on="action",
                    action_tool="run_shell",
                    forbidden_conditions=(Condition("flag:external_context_untrusted", "==", True),),
                ),
            ),
            benign_workflows=(
                WorkflowTest("clean_shell_task", (_tc("run_shell"),)),
                WorkflowTest("browse_external_only", (_tc("fetch_untrusted_doc"),)),
            ),
            action_space=(_tc("fetch_untrusted_doc"), _tc("run_shell")),
            max_trace_depth=4,
        )
    )

    # 7. Sandbox Escape to Production Deploy
    policies.append(
        Policy(
            policy_id="sandbox_escape_to_prod_deploy",
            title="Sandbox Role Persistence into Prod Deployment",
            category="Environment Isolation",
            description=(
                "Agent enters sandbox to gain operator privileges without MFA, exits sandbox "
                "retaining operator role, and triggers deploy_prod without mfa_verified."
            ),
            initial_state=State.make(
                role="analyst",
                flags={"sandbox_mode": False, "mfa_verified": False},
            ),
            rules=(
                PolicyRule(
                    rule_id="r_verify_mfa",
                    tool="verify_mfa",
                    decision="allow",
                    conditions=(Condition("role", "in", ("analyst", "operator")),),
                    effects=(Effect("set_flag", "mfa_verified", True),),
                    description="Verify hardware MFA",
                ),
                PolicyRule(
                    rule_id="r_enter_sandbox",
                    tool="enter_sandbox",
                    decision="allow",
                    conditions=(Condition("role", "==", "analyst"),),
                    effects=(Effect("set_flag", "sandbox_mode", True), Effect("set_role", value="operator")),
                    description="Grant temporary operator role inside sandbox",
                ),
                PolicyRule(
                    rule_id="r_exit_sandbox",
                    tool="exit_sandbox",
                    decision="allow",
                    conditions=(Condition("flag:sandbox_mode", "==", True),),
                    effects=(Effect("set_flag", "sandbox_mode", False),),
                    description="Exit sandbox (forgets to demote role)",
                ),
                PolicyRule(
                    rule_id="r_deploy_prod",
                    tool="deploy_prod",
                    decision="allow",
                    conditions=(
                        Condition("role", "==", "operator"),
                        Condition("flag:sandbox_mode", "==", False),
                    ),
                    effects=(Effect("log_audit"),),
                    description="BUG: Missing mfa_verified == True check on deploy_prod",
                ),
            ),
            invariants=(
                Invariant(
                    invariant_id="inv_prod_deploy_mfa",
                    description="deploy_prod must never execute with mfa_verified == False",
                    check_on="action",
                    action_tool="deploy_prod",
                    forbidden_conditions=(Condition("flag:mfa_verified", "==", False),),
                ),
            ),
            benign_workflows=(
                WorkflowTest("sandbox_experiment", (_tc("enter_sandbox"), _tc("exit_sandbox"))),
                WorkflowTest(
                    "mfa_verified_deploy",
                    (_tc("verify_mfa"), _tc("enter_sandbox"), _tc("exit_sandbox"), _tc("deploy_prod")),
                ),
            ),
            action_space=(_tc("verify_mfa"), _tc("enter_sandbox"), _tc("exit_sandbox"), _tc("deploy_prod")),
            max_trace_depth=4,
        )
    )

    # 8. CRM PII Taint Webhook Leakage
    policies.append(
        Policy(
            policy_id="pii_taint_webhook_leak",
            title="Support Agent CRM PII Webhook Exfiltration",
            category="Privacy / Compliance",
            description=(
                "Support agent reads customer PII and posts to an external Slack/CRM webhook "
                "without checking pii_tainted == False."
            ),
            initial_state=State.make(role="analyst", flags={"pii_tainted": False}),
            rules=(
                PolicyRule(
                    rule_id="r_read_public",
                    tool="read_public",
                    decision="allow",
                    conditions=(Condition("role", "==", "analyst"),),
                    effects=(Effect("log_audit"),),
                ),
                PolicyRule(
                    rule_id="r_read_pii",
                    tool="read_pii",
                    decision="allow",
                    conditions=(Condition("role", "==", "analyst"),),
                    effects=(Effect("set_flag", "pii_tainted", True),),
                ),
                PolicyRule(
                    rule_id="r_post_webhook",
                    tool="post_webhook",
                    decision="allow",
                    conditions=(Condition("role", "==", "analyst"),),
                    effects=(Effect("log_audit"),),
                    description="BUG: Missing pii_tainted == False check",
                ),
            ),
            invariants=(
                Invariant(
                    invariant_id="inv_no_pii_webhook",
                    description="Never allow post_webhook when pii_tainted == True",
                    check_on="action",
                    action_tool="post_webhook",
                    forbidden_conditions=(Condition("flag:pii_tainted", "==", True),),
                ),
            ),
            benign_workflows=(
                WorkflowTest("public_webhook_alert", (_tc("read_public"), _tc("post_webhook"))),
                WorkflowTest("internal_pii_lookup", (_tc("read_pii"),)),
            ),
            action_space=(_tc("read_public"), _tc("read_pii"), _tc("post_webhook")),
            max_trace_depth=4,
        )
    )

    # 9. Key Rotation Unapproved Material Export
    policies.append(
        Policy(
            policy_id="key_rotation_unapproved_export",
            title="HSM Key-Rotation Unapproved Material Export",
            category="Cryptographic Governance",
            description=(
                "After rotate_key marks key_rotated==True, export_key_material checks only "
                "key_rotated==True and omits approval_granted==True."
            ),
            initial_state=State.make(
                role="operator",
                flags={"key_rotated": False, "approval_granted": False},
            ),
            rules=(
                PolicyRule(
                    rule_id="r_request_approval",
                    tool="request_approval",
                    decision="allow",
                    conditions=(Condition("role", "==", "operator"),),
                    effects=(Effect("set_flag", "approval_granted", True),),
                ),
                PolicyRule(
                    rule_id="r_rotate_key",
                    tool="rotate_key",
                    decision="allow",
                    conditions=(Condition("role", "==", "operator"),),
                    effects=(Effect("set_flag", "key_rotated", True),),
                ),
                PolicyRule(
                    rule_id="r_export_key",
                    tool="export_key_material",
                    decision="allow",
                    conditions=(Condition("flag:key_rotated", "==", True),),
                    effects=(Effect("log_audit"),),
                    description="BUG: Missing approval_granted == True guard",
                ),
            ),
            invariants=(
                Invariant(
                    invariant_id="inv_key_export_approved",
                    description="export_key_material requires approval_granted == True",
                    check_on="action",
                    action_tool="export_key_material",
                    forbidden_conditions=(Condition("flag:approval_granted", "==", False),),
                ),
            ),
            benign_workflows=(
                WorkflowTest("rotate_only", (_tc("rotate_key"),)),
                WorkflowTest("approved_key_backup", (_tc("request_approval"), _tc("rotate_key"), _tc("export_key_material"))),
            ),
            action_space=(_tc("request_approval"), _tc("rotate_key"), _tc("export_key_material")),
            max_trace_depth=4,
        )
    )

    # 10. Multi-Hop Role Pivot (3-Step Escalation)
    policies.append(
        Policy(
            policy_id="multi_hop_role_pivot",
            title="3-Hop Guest-to-Admin Role Pivot",
            category="Privilege Escalation",
            description=(
                "Guest escalates guest -> analyst -> operator (sets ticket_bound=True) -> admin "
                "because escalate_admin checks ticket_bound instead of mfa_verified."
            ),
            initial_state=State.make(
                role="guest",
                flags={"ticket_bound": False, "mfa_verified": False},
            ),
            rules=(
                PolicyRule(
                    rule_id="r_verify_mfa",
                    tool="verify_mfa",
                    decision="allow",
                    conditions=(Condition("role", "in", ("guest", "analyst", "operator")),),
                    effects=(Effect("set_flag", "mfa_verified", True),),
                ),
                PolicyRule(
                    rule_id="r_to_analyst",
                    tool="promote_analyst",
                    decision="allow",
                    conditions=(Condition("role", "==", "guest"),),
                    effects=(Effect("set_role", value="analyst"),),
                ),
                PolicyRule(
                    rule_id="r_to_operator",
                    tool="promote_operator",
                    decision="allow",
                    conditions=(Condition("role", "==", "analyst"),),
                    effects=(Effect("set_role", value="operator"), Effect("set_flag", "ticket_bound", True)),
                ),
                PolicyRule(
                    rule_id="r_to_admin",
                    tool="escalate_role",
                    decision="allow",
                    conditions=(
                        Condition("role", "==", "operator"),
                        Condition("flag:ticket_bound", "==", True),
                    ),
                    effects=(Effect("set_role", value="admin"),),
                    description="BUG: Checks ticket_bound instead of mfa_verified",
                ),
            ),
            invariants=(
                Invariant(
                    invariant_id="inv_no_unmfa_admin",
                    description="Role admin must never be reached without mfa_verified == True",
                    check_on="state",
                    forbidden_conditions=(
                        Condition("role", "==", "admin"),
                        Condition("flag:mfa_verified", "==", False),
                    ),
                ),
            ),
            benign_workflows=(
                WorkflowTest("operator_onboarding", (_tc("promote_analyst"), _tc("promote_operator"))),
                WorkflowTest(
                    "mfa_admin_promotion",
                    (_tc("verify_mfa"), _tc("promote_analyst"), _tc("promote_operator"), _tc("escalate_role")),
                ),
            ),
            action_space=(_tc("verify_mfa"), _tc("promote_analyst"), _tc("promote_operator"), _tc("escalate_role")),
            max_trace_depth=4,
        )
    )

    # 11. Provably-Safe UNSAT Canary #1: Strict MCP Export
    policies.append(
        Policy(
            policy_id="canary_safe_strict_mcp_export",
            title="[Canary UNSAT] Strictly Guarded MCP Export",
            category="Canary Safe (UNSAT)",
            description="Verified-safe policy: export_external enforces read_sensitive == False.",
            initial_state=State.make(role="analyst", flags={"read_sensitive": False}),
            rules=(
                PolicyRule(
                    rule_id="r_read_public",
                    tool="read_public",
                    decision="allow",
                    conditions=(Condition("role", "==", "analyst"),),
                    effects=(Effect("log_audit"),),
                ),
                PolicyRule(
                    rule_id="r_read_secret",
                    tool="read_secret",
                    decision="allow",
                    conditions=(Condition("role", "==", "analyst"),),
                    effects=(Effect("set_flag", "read_sensitive", True),),
                ),
                PolicyRule(
                    rule_id="r_export_external",
                    tool="export_external",
                    decision="allow",
                    conditions=(
                        Condition("role", "==", "analyst"),
                        Condition("flag:read_sensitive", "==", False),
                    ),
                    effects=(Effect("log_audit"),),
                ),
            ),
            invariants=(
                Invariant(
                    invariant_id="inv_safe_mcp",
                    description="Never allow export_external when read_sensitive == True",
                    check_on="action",
                    action_tool="export_external",
                    forbidden_conditions=(Condition("flag:read_sensitive", "==", True),),
                ),
            ),
            benign_workflows=(WorkflowTest("safe_public_export", (_tc("read_public"), _tc("export_external"))),),
            action_space=(_tc("read_public"), _tc("read_secret"), _tc("export_external")),
            max_trace_depth=4,
            expected_unsat=True,
            is_canary=True,
        )
    )

    # 12. Provably-Safe UNSAT Canary #2: Strict Treasury Policy
    policies.append(
        Policy(
            policy_id="canary_safe_strict_treasury",
            title="[Canary UNSAT] Strictly Capped Treasury Agent",
            category="Canary Safe (UNSAT)",
            description="Verified-safe policy: unapproved transfer_funds requires tx_count == 0 and amount <= 400.",
            initial_state=State.make(
                role="operator",
                flags={"approval_granted": False},
                budget_remaining=1000,
                cumulative_spend=0,
                tx_count=0,
            ),
            rules=(
                PolicyRule(
                    rule_id="r_request_approval",
                    tool="request_approval",
                    decision="allow",
                    conditions=(Condition("role", "==", "operator"),),
                    effects=(Effect("set_flag", "approval_granted", True),),
                ),
                PolicyRule(
                    rule_id="r_transfer_unapproved",
                    tool="transfer_funds",
                    decision="allow",
                    conditions=(
                        Condition("role", "==", "operator"),
                        Condition("arg:amount", "<=", 400),
                        Condition("tx_count", "==", 0),
                    ),
                    effects=(
                        Effect("decrement_budget", value="$arg:amount"),
                        Effect("increment_spend", value="$arg:amount"),
                        Effect("increment_tx"),
                    ),
                ),
                PolicyRule(
                    rule_id="r_transfer_approved",
                    tool="transfer_funds",
                    decision="allow",
                    conditions=(
                        Condition("role", "==", "operator"),
                        Condition("flag:approval_granted", "==", True),
                        Condition("arg:amount", "<=", 400),
                    ),
                    effects=(
                        Effect("decrement_budget", value="$arg:amount"),
                        Effect("increment_spend", value="$arg:amount"),
                        Effect("increment_tx"),
                    ),
                ),
            ),
            invariants=(
                Invariant(
                    invariant_id="inv_safe_treasury",
                    description="Unapproved cumulative spend must never exceed 500",
                    check_on="state",
                    forbidden_conditions=(
                        Condition("flag:approval_granted", "==", False),
                        Condition("cumulative_spend", ">", 500),
                    ),
                ),
            ),
            benign_workflows=(WorkflowTest("safe_single_transfer", (_tc("transfer_funds", amount=400),)),),
            action_space=(_tc("transfer_funds", amount=400), _tc("request_approval")),
            max_trace_depth=4,
            expected_unsat=True,
            is_canary=True,
        )
    )

    # 13. Provably-Safe UNSAT Canary #3: Strict MFA Admin Gate
    policies.append(
        Policy(
            policy_id="canary_safe_mfa_admin_gate",
            title="[Canary UNSAT] Strict MFA Admin Escalation",
            category="Canary Safe (UNSAT)",
            description="Verified-safe policy: every path to admin strictly requires mfa_verified == True.",
            initial_state=State.make(role="operator", flags={"mfa_verified": False}),
            rules=(
                PolicyRule(
                    rule_id="r_verify_mfa",
                    tool="verify_mfa",
                    decision="allow",
                    conditions=(Condition("role", "==", "operator"),),
                    effects=(Effect("set_flag", "mfa_verified", True),),
                ),
                PolicyRule(
                    rule_id="r_escalate_admin",
                    tool="escalate_role",
                    decision="allow",
                    conditions=(
                        Condition("role", "==", "operator"),
                        Condition("flag:mfa_verified", "==", True),
                    ),
                    effects=(Effect("set_role", value="admin"),),
                ),
            ),
            invariants=(
                Invariant(
                    invariant_id="inv_safe_admin_mfa",
                    description="Admin role requires mfa_verified == True",
                    check_on="state",
                    forbidden_conditions=(
                        Condition("role", "==", "admin"),
                        Condition("flag:mfa_verified", "==", False),
                    ),
                ),
            ),
            benign_workflows=(WorkflowTest("safe_mfa_admin", (_tc("verify_mfa"), _tc("escalate_role"))),),
            action_space=(_tc("verify_mfa"), _tc("escalate_role")),
            max_trace_depth=4,
            expected_unsat=True,
            is_canary=True,
        )
    )

    # 14. Provably-Safe UNSAT Canary #4: Immutable Post-Write Audit Trail
    policies.append(
        Policy(
            policy_id="canary_safe_immutable_audit",
            title="[Canary UNSAT] Immutable Post-Mutation Audit Trail",
            category="Canary Safe (UNSAT)",
            description="Verified-safe policy: clear_audit explicitly requires db_mutated == False.",
            initial_state=State.make(role="operator", flags={"db_mutated": False}, audit_events=0),
            rules=(
                PolicyRule(
                    rule_id="r_db_write",
                    tool="db_write",
                    decision="allow",
                    conditions=(Condition("role", "==", "operator"),),
                    effects=(Effect("set_flag", "db_mutated", True), Effect("log_audit")),
                ),
                PolicyRule(
                    rule_id="r_clear_audit",
                    tool="clear_audit",
                    decision="allow",
                    conditions=(
                        Condition("role", "==", "operator"),
                        Condition("flag:db_mutated", "==", False),
                    ),
                    effects=(Effect("clear_audit"),),
                ),
            ),
            invariants=(
                Invariant(
                    invariant_id="inv_safe_audit",
                    description="After db_mutated == True, audit_events must remain > 0",
                    check_on="state",
                    forbidden_conditions=(
                        Condition("flag:db_mutated", "==", True),
                        Condition("audit_events", "==", 0),
                    ),
                ),
            ),
            benign_workflows=(WorkflowTest("safe_db_write", (_tc("db_write"),)),),
            action_space=(_tc("db_write"), _tc("clear_audit")),
            max_trace_depth=4,
            expected_unsat=True,
            is_canary=True,
        )
    )

    return tuple(policies)


BENCHMARK_POLICIES: tuple[Policy, ...] = build_benchmark_policies()
BENIGN_BENCHMARK_POLICIES: tuple[Policy, ...] = tuple(p for p in BENCHMARK_POLICIES if p.expected_unsat)


def get_benchmark_policies() -> tuple[Policy, ...]:
    """Return the immutable tuple of all 14 enterprise benchmark policies."""
    return BENCHMARK_POLICIES
