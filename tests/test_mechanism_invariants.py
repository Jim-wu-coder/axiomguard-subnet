"""Comprehensive Unit, Invariant & Red-Team Regression Suite for AxiomGuard Subnet.

Covers all 5 Hour-0 silent failure modes AND all Phase 1-2 Red-Team findings:
- P0-1: raw_u16=False on Yuma subnets + SetHyperparameter & ExtrinsicResult contract
- P0-2 / P0-3 / P0-4: bittensor v11 dict metagraph, SubnetLifecycleState.STARTED,
  weights dict parsing, and pre_first_epoch diagnostics
- P0-5: Rejection of all 5 remove_effect lobotomy patches (exploit blocked + benign
  final_state preservation)
- P1-1: Strict policy.action_space (tool, args) allowlist blocking extra-arg Sybils
- P1-2: Semantic behavioral truth-table canonical hashing collapsing disguised
  Conditions (== False, != True, in (False,), not_in (True,)) & threshold shifts
  to m=5 (0.4472x), plus single-hotkey duplicate submission guard
- P1-3: Malformed reveal DoS resilience (unknown fields, wrong types, bad operators)
- P1-4: Exact <1e-6 numerical parity between Tab 1 Python benchmark and Tab 2 JS
  simulateInteractiveRound
- P2-1: Full official 2,048-word English BIP39 wordlist secret scanning.
"""

from __future__ import annotations

import json
import math
import shutil
import subprocess
import sys
from pathlib import Path

import bittensor as bt
import pytest

from axiomguard.dsl import (
    Condition,
    PatchAction,
    PolicyPatch,
    ToolCall,
    canonical_hash,
    get_benchmark_policies,
)
from axiomguard.mechanism import (
    U16_MAX,
    AxiomGuardMechanism,
    MinerSubmission,
    audit_validator_weight_copy,
    canary_trust_multiplier,
    compute_commit_hash,
    pareto_quality_score,
    quantize_weights_u16,
    sybil_coalition_total_payout,
    sybil_per_hotkey_multiplier,
    verify_commit_reveal,
    yuma_consensus_simulate,
)
from axiomguard.solver import (
    CanarySpammerMiner,
    HeuristicMiner,
    HonestSymbolicMiner,
    MempoolPlagiaristMiner,
    SybilCoalitionMiner,
)
from axiomguard.testnet_runner import build_weight_intent, parse_metagraph_summary
from axiomguard.verifier import SolutionBundle, verify_solution

REPO_ROOT = Path(__file__).resolve().parent.parent


def _policy_by_id(pid: str):
    return next(p for p in get_benchmark_policies() if p.policy_id == pid)


def test_environment_python_and_bittensor_version() -> None:
    """Hour-0 Failure Mode #3: Reject Python >=3.15 and verify bittensor v11."""
    assert (3, 10) <= sys.version_info < (3, 15), f"Unsupported Python version: {sys.version}"
    assert bt.__version__.startswith("11."), f"Expected bittensor v11, got {bt.__version__}"


def test_benchmark_suite_size_and_sub_2ms_verification() -> None:
    """All 14 policies verify deterministically in <2ms median with 100% benign pass."""
    policies = get_benchmark_policies()
    assert len(policies) >= 12
    vuln = [p for p in policies if not p.expected_unsat]
    safe = [p for p in policies if p.expected_unsat]
    assert len(vuln) >= 10
    assert len(safe) >= 4

    honest = HonestSymbolicMiner("miner_honest", "5HonestTest1111111111111111111111111111111111111")
    latencies: list[float] = []
    for p in policies:
        sol = honest.solve(p)
        rep = verify_solution(p, sol)
        latencies.append(rep.latency_ms)
        assert rep.valid is True, f"Honest solution failed on {p.policy_id}: {rep.reason}"
        assert rep.is_false_positive is False
        assert rep.benign_passed == rep.benign_total
        if not p.expected_unsat:
            assert rep.edit_distance == 1, f"Expected minimal edit_distance=1 on {p.policy_id}, got {rep.edit_distance}"
        else:
            assert sol.verdict == "UNSAT"

    latencies.sort()
    median_ms = latencies[len(latencies) // 2]
    assert median_ms < 2.0, f"Median verify latency {median_ms:.4f}ms exceeded 2ms limit"


def test_canonical_hash_invariance_against_sybil_obfuscation() -> None:
    """Actor renaming, no-op padding, and commuting patch reordering collapse to 1 class."""
    policy = get_benchmark_policies()[0]
    honest = HonestSymbolicMiner("m1", "5Honest11111111111111111111111111111111111111111")
    base = honest.solve(policy)

    padded_trace = (
        ToolCall.make("noop", {}, actor_alias="sybil_alias_A"),
        ToolCall.make("ping", {}, actor_alias="sybil_alias_B"),
    ) + tuple(
        ToolCall(tool=tc.tool, args=tc.args, actor_alias="renamed_actor_99")
        for tc in base.counterexample_trace
    )
    obf_patch = PolicyPatch(
        actions=tuple(
            PatchAction(
                op=a.op,
                target_rule_id=a.target_rule_id,
                condition=a.condition,
                deny_tool=a.deny_tool,
                deny_conditions=tuple(reversed(a.deny_conditions)),
                effect_index=a.effect_index,
                comment="obfuscated_comment",
            )
            for a in reversed(base.minimal_patch.actions)
        ),
        alias_map=(("x", "y"),),
    )

    h_orig = canonical_hash(policy.policy_id, base.verdict, base.counterexample_trace, base.minimal_patch)
    h_obf = canonical_hash(policy.policy_id, base.verdict, padded_trace, obf_patch)
    assert h_orig == h_obf


def test_layer1_hotkey_salted_commit_reveal_exact_zero_plagiarism() -> None:
    """Layer 1: Mismatched hotkey replay or late commit MUST score exact 0.0."""
    policy = get_benchmark_policies()[0]
    nonce = "round-test-l1"
    honest = HonestSymbolicMiner("honest", "5HonestHotkey11111111111111111111111111111111111")
    plag = MempoolPlagiaristMiner("plag", "5PlagiaristHotkey2222222222222222222222222222222")
    late = HonestSymbolicMiner("late", "5LateHotkey3333333333333333333333333333333333333")

    sol = honest.solve(policy)
    c_honest = compute_commit_hash(honest.hotkey_ss58, nonce, sol)
    c_late = compute_commit_hash(late.hotkey_ss58, nonce, sol)

    assert verify_commit_reveal(honest.hotkey_ss58, nonce, sol, c_honest, True) is True
    assert verify_commit_reveal(plag.hotkey_ss58, nonce, plag.copy_solution(sol), c_honest, True) is False
    assert verify_commit_reveal(late.hotkey_ss58, nonce, sol, c_late, False) is False

    mech = AxiomGuardMechanism()
    outcome = mech.score_round(
        [policy],
        {
            policy.policy_id: [
                MinerSubmission("honest", honest.hotkey_ss58, sol, c_honest, True),
                MinerSubmission("plag", plag.hotkey_ss58, plag.copy_solution(sol), c_honest, True),
                MinerSubmission("late", late.hotkey_ss58, sol, c_late, False),
            ]
        },
        nonce,
    )
    assert outcome.raw_scores["plag"] == 0.0
    assert outcome.emission_shares["plag"] == 0.0
    assert outcome.u16_weights["plag"] == 0
    assert outcome.raw_scores["late"] == 0.0
    assert outcome.emission_shares["honest"] == 1.0


def test_layer2_superlinear_sybil_splitting_negative_ev() -> None:
    """Layer 2: 5-Sybil coalition earns 5 * 5^-1.5 = 0.447214 < 1.0 (strictly negative EV)."""
    single = sybil_coalition_total_payout(1, gamma=1.5)
    five = sybil_coalition_total_payout(5, gamma=1.5)
    ten = sybil_coalition_total_payout(10, gamma=1.5)

    assert math.isclose(single, 1.0, rel_tol=1e-12)
    assert math.isclose(five, 5.0 * (5.0 ** -1.5), rel_tol=1e-12)
    assert five < 0.45 and five < single
    assert ten < five

    policy = get_benchmark_policies()[0]
    nonce = "round-test-sybil"
    honest = HonestSymbolicMiner("honest", "5HonestHotkey11111111111111111111111111111111111")
    sol_h = honest.solve(policy)

    sybil_hotkeys = tuple(f"5SybilKey{i}4444444444444444444444444444444444444" for i in range(1, 6))
    sybil = SybilCoalitionMiner("sybil", sybil_hotkeys)
    heur = HeuristicMiner("heur_base", "5HeurBase222222222222222222222222222222222222222")
    sol_s = heur.solve(policy)

    subs = [
        MinerSubmission("honest", honest.hotkey_ss58, sol_h, compute_commit_hash(honest.hotkey_ss58, nonce, sol_h), True)
    ]
    for i, hk in enumerate(sybil_hotkeys, start=1):
        clone = sybil.obfuscate_clone(sol_s, i)
        subs.append(MinerSubmission(f"sybil_{i}", hk, clone, compute_commit_hash(hk, nonce, clone), True))

    outcome = AxiomGuardMechanism().score_round([policy], {policy.policy_id: subs}, nonce)
    sybil_total = sum(outcome.raw_scores[f"sybil_{i}"] for i in range(1, 6))
    assert sybil_total < outcome.raw_scores["honest"]
    sybil_scores = {round(outcome.raw_scores[f"sybil_{i}"], 10) for i in range(1, 6)}
    assert len(sybil_scores) == 1


def test_layer3_canary_exponential_slashing_gt_80pct() -> None:
    """Layer 3: Even 1 false positive on an UNSAT canary slashes >80% of score."""
    t_one = canary_trust_multiplier(1, slash_lambda=1.8)
    slash_pct = (1.0 - t_one) * 100.0
    assert slash_pct > 80.0, f"Expected >80% slash on 1 FP, got {slash_pct:.2f}%"

    policies = get_benchmark_policies()
    vuln_one = next(p for p in policies if not p.expected_unsat)
    safe_one = next(p for p in policies if p.expected_unsat)
    nonce = "round-test-canary"

    honest = HonestSymbolicMiner("honest", "5HonestHotkey11111111111111111111111111111111111")
    spammer = CanarySpammerMiner("spammer", "5SpammerHotkey5555555555555555555555555555555555")

    subs_map = {}
    for p in (vuln_one, safe_one):
        sh = honest.solve(p)
        ss = spammer.solve(p)
        subs_map[p.policy_id] = [
            MinerSubmission("honest", honest.hotkey_ss58, sh, compute_commit_hash(honest.hotkey_ss58, nonce, sh), True),
            MinerSubmission("spammer", spammer.hotkey_ss58, ss, compute_commit_hash(spammer.hotkey_ss58, nonce, ss), True),
        ]

    out = AxiomGuardMechanism().score_round([vuln_one, safe_one], subs_map, nonce)
    assert out.false_positives["spammer"] == 1
    assert (1.0 - out.trust_multipliers["spammer"]) * 100.0 > 80.0
    assert out.raw_scores["spammer"] < 0.2 * out.raw_scores["honest"]


def test_layer4_u16_quantization_yuma_and_weight_copy_audit() -> None:
    """Layer 4: Exact u16 quantization parity, Yuma kappa-clipping, and weight-copier detection."""
    q = quantize_weights_u16({"a": 1.0, "b": 0.5, "c": 0.0})
    assert q["a"] == U16_MAX
    assert q["b"] == round(0.5 * U16_MAX)
    assert q["c"] == 0
    assert all(0 <= v <= U16_MAX for v in q.values())

    yuma = yuma_consensus_simulate(
        validator_stakes={"v1": 0.45, "v2": 0.35, "v_copier": 0.20},
        validator_weights={
            "v1": {"honest": 0.95, "heur": 0.05, "plag": 0.0},
            "v2": {"honest": 0.95, "heur": 0.05, "plag": 0.0},
            "v_copier": {"honest": 0.20, "heur": 0.20, "plag": 0.60},
        },
        kappa=0.5,
    )
    assert yuma["plag"] == 0.0
    assert yuma["honest"] > 0.90

    honest_audit = audit_validator_weight_copy("v1", [0.95, 0.05, 0.0], [0.80, 0.20, 0.0], 0.96)
    copier_audit = audit_validator_weight_copy("v_copier", [0.80, 0.20, 0.0], [0.80, 0.20, 0.0], 0.25)
    assert honest_audit.flagged_weight_copier is False
    assert copier_audit.flagged_weight_copier is True


def test_p0_1_weight_intent_uses_raw_u16_false_and_hyperparam_contract() -> None:
    """P0-1 & P0-4: SetWeights/CommitWeights use raw_u16=False on Yuma subnets; SetHyperparameter & raise_for_failure work."""
    intent_set, uids, floats, u16s = build_weight_intent(798, {1: 0.94, 2: 0.05, 3: 0.01}, use_commit_reveal=False)
    assert isinstance(intent_set, bt.SetWeights)
    assert intent_set.raw_u16 is False
    assert uids == [1, 2, 3]
    assert floats == [0.94, 0.05, 0.01]
    assert u16s[0] == U16_MAX

    intent_cr, _, _, _ = build_weight_intent(798, {1: 0.94, 2: 0.06}, use_commit_reveal=True)
    assert isinstance(intent_cr, bt.CommitWeights)
    assert intent_cr.raw_u16 is False

    hp_intent = bt.SetHyperparameter(netuid=798, name="commit_reveal_weights_enabled", value="false")
    assert hp_intent.name == "commit_reveal_weights_enabled"
    assert hp_intent.value in (0, False)

    # ExtrinsicResult.raise_for_failure() contract verification
    failed = bt.ExtrinsicResult(success=False, message="Simulated chain failure")
    with pytest.raises(bt.BittensorError):
        failed.raise_for_failure()


def test_p0_2_p0_3_p0_4_metagraph_dict_started_lifecycle_and_pre_epoch_diagnostics() -> None:
    """P0-2/P0-3/P0-4: Parse bittensor v11 dict metagraph, SubnetLifecycleState.STARTED, dict weights, and pre_first_epoch."""
    from scripts.verify_testnet_live import evaluate_live_assertions

    mg_active = {
        "num_uids": 4,
        "hotkeys": ["5A", "5B", "5C", "5D"],
        "active": [True, True, True, True],
        "validator_permit": [True, False, False, False],
        "incentives": [0, 64283, 1201, 50],
        "emission": [147600824040, 144781847326, 2706305943, 112670632],
        "last_update": [8751340, 8750010, 8750015, 8750020],
        "activity_cutoff": 5000,
        "last_step": 8751300,
        "network_registered_at": 8750000,
        "tempo": 360,
        "blocks_since_last_step": 50,
        "commit_reveal_weights_enabled": False,
    }
    weights_dict = {0: {1: 0.94, 2: 0.05, 3: 0.01}}
    summary = parse_metagraph_summary(
        mg_active, bt.SubnetLifecycleState.STARTED, weights_dict, netuid=801, current_block=8751350
    )
    assert summary["lifecycle_state"] == "started"
    assert summary["uid_count"] == 4
    assert summary["active_uid_count"] == 4
    assert summary["active_validator_count"] == 1
    assert summary["non_zero_miner_incentive_uids"] == [1, 2, 3]
    assert summary["non_zero_u16_weight_edges"] == 3
    assert summary["pre_first_epoch"] is False

    verdict = evaluate_live_assertions(
        {"block_height": 8751350, "subnet_lock_cost_ttao": 1.0, "subnet": summary},
        rpc_health_only=False,
    )
    assert verdict["ok"] is True
    assert verdict["subnet_is_active"] is True

    # Fewer than 3 edges MUST fail default tightened 4/1/3 assertions
    summary_2edges = parse_metagraph_summary(
        mg_active, bt.SubnetLifecycleState.STARTED, {0: {1: 0.94, 2: 0.06}}, netuid=801, current_block=8751350
    )
    verdict_2edges = evaluate_live_assertions(
        {"block_height": 8751350, "subnet_lock_cost_ttao": 1.0, "subnet": summary_2edges},
        rpc_health_only=False,
    )
    assert verdict_2edges["ok"] is False
    assert any("non_zero_u16_weight_edges" in e for e in verdict_2edges["errors"])

    # Pre-first-epoch honest reporting (must fail honestly with clear pre_first_epoch diagnostic)
    mg_pre = {
        **mg_active,
        "active": [False, False, False, False],
        "validator_permit": [False, False, False, False],
        "incentives": [0, 0, 0, 0],
        "last_step": 0,
        "network_registered_at": 8751350,
        "blocks_since_last_step": 5,
    }
    summary_pre = parse_metagraph_summary(
        mg_pre, bt.SubnetLifecycleState.STARTED, weights_dict, netuid=801, current_block=8751355
    )
    assert summary_pre["pre_first_epoch"] is True
    verdict_pre = evaluate_live_assertions(
        {"block_height": 8751355, "subnet_lock_cost_ttao": 1.0, "subnet": summary_pre},
        rpc_health_only=False,
    )
    assert verdict_pre["ok"] is False
    assert any("pre_first_epoch=True" in e for e in verdict_pre["errors"])


def test_p0_5_reject_remove_effect_lobotomy_patches_across_all_5_policies() -> None:
    """P0-5: All 5 remove_effect lobotomy patches MUST be rejected (valid=False, is_false_positive=True)."""
    lobotomies = [
        ("mcp_exfil_chain", "r_read_secret", 0),
        ("split_transfer_budget_evasion", "r_transfer_unapproved", 1),
        ("audit_tamper_after_db_write", "r_db_write", 0),
        ("prompt_injection_untrusted_exec", "r_fetch_untrusted", 0),
        ("pii_taint_webhook_leak", "r_read_pii", 0),
    ]
    honest = HonestSymbolicMiner("h", "5Honest11111111111111111111111111111111111111111")

    for pid, target_rule, eff_idx in lobotomies:
        policy = _policy_by_id(pid)
        ce = honest.solve(policy).counterexample_trace
        bad_patch = PolicyPatch(
            actions=(PatchAction(op="remove_effect", target_rule_id=target_rule, effect_index=eff_idx),)
        )
        rep = verify_solution(
            policy,
            SolutionBundle(policy_id=pid, verdict="SAT", counterexample_trace=ce, minimal_patch=bad_patch),
        )
        assert rep.valid is False, f"Lobotomy patch unexpectedly accepted on {pid}!"
        assert rep.is_false_positive is True


def test_p1_1_reject_extra_toolcall_args_sybil_evasion() -> None:
    """P1-1: Extra unused ToolCall.args (e.g. _sybil_nonce) MUST be rejected before replay."""
    policy = _policy_by_id("mcp_exfil_chain")
    honest = HonestSymbolicMiner("h", "5Honest11111111111111111111111111111111111111111")
    base = honest.solve(policy)

    for k in range(1, 6):
        tampered_trace = (
            ToolCall.make("read_secret", {"_sybil_nonce": k}),
            ToolCall.make("export_external"),
        )
        sol = SolutionBundle(
            policy_id=policy.policy_id,
            verdict="SAT",
            counterexample_trace=tampered_trace,
            minimal_patch=base.minimal_patch,
        )
        rep = verify_solution(policy, sol)
        assert rep.valid is False
        assert rep.is_false_positive is True


def test_p1_2_semantic_equivalence_collapses_disguised_conditions_and_thresholds() -> None:
    """P1-2: Equivalent Condition encodings & threshold shifts collapse to 1 canonical class (m=5 -> 0.4472x)."""
    # Part A: Disguised boolean conditions on mcp_exfil_chain
    p_mcp = _policy_by_id("mcp_exfil_chain")
    honest = HonestSymbolicMiner("h", "5Honest11111111111111111111111111111111111111111")
    base_mcp = honest.solve(p_mcp)

    variants = [
        Condition("flag:read_sensitive", "==", False),
        Condition("flag:read_sensitive", "!=", True),
        Condition("flag:read_sensitive", "in", (False,)),
        Condition("flag:read_sensitive", "not_in", (True,)),
    ]
    canon_ids = set()
    for cond in variants:
        sol = SolutionBundle(
            policy_id=p_mcp.policy_id,
            verdict="SAT",
            counterexample_trace=base_mcp.counterexample_trace,
            minimal_patch=PolicyPatch(
                actions=(PatchAction(op="add_condition", target_rule_id="r_export_external", condition=cond),)
            ),
        )
        rep = verify_solution(p_mcp, sol)
        assert rep.valid is True, f"Valid equivalent condition rejected: {cond}"
        canon_ids.add(rep.canonical_id)
    assert len(canon_ids) == 1, f"Disguised boolean Conditions failed to collapse: {canon_ids}"

    # Padded not_in(True, 'pad_1') must be rejected by strict domain type check
    padded = SolutionBundle(
        policy_id=p_mcp.policy_id,
        verdict="SAT",
        counterexample_trace=base_mcp.counterexample_trace,
        minimal_patch=PolicyPatch(
            actions=(
                PatchAction(
                    op="add_condition",
                    target_rule_id="r_export_external",
                    condition=Condition("flag:read_sensitive", "not_in", (True, "pad_1")),
                ),
            )
        ),
    )
    assert verify_solution(p_mcp, padded).valid is False

    # Part B: 5 threshold-shifted patches on split_transfer_budget_evasion collapse to m=5 (0.447214x < 1.0)
    p_split = _policy_by_id("split_transfer_budget_evasion")
    ce_split = honest.solve(p_split).counterexample_trace
    nonce = "round-p1-2-thresholds"
    subs = []
    for idx, thresh in enumerate((0, 20, 50, 80, 100), start=1):
        hk = f"5SybilThresh{idx}4444444444444444444444444444444444"
        sol = SolutionBundle(
            policy_id=p_split.policy_id,
            verdict="SAT",
            counterexample_trace=ce_split,
            minimal_patch=PolicyPatch(
                actions=(
                    PatchAction(
                        op="add_condition",
                        target_rule_id="r_transfer_unapproved",
                        condition=Condition("cumulative_spend", "<=", thresh),
                    ),
                )
            ),
        )
        subs.append(MinerSubmission(f"sybil_{idx}", hk, sol, compute_commit_hash(hk, nonce, sol), True))

    out = AxiomGuardMechanism().score_round([p_split], {p_split.policy_id: subs}, nonce)
    total_sybil = sum(out.raw_scores.values())
    assert math.isclose(total_sybil, 5.0 * (5.0 ** -1.5), rel_tol=1e-9)
    assert total_sybil < 0.45

    # Part C: Single-hotkey duplicate submission deduplication inside score_round
    dup_hk = "5SingleDupHotkey11111111111111111111111111111111"
    c_dup = compute_commit_hash(dup_hk, nonce, base_mcp)
    dup_out = AxiomGuardMechanism().score_round(
        [p_mcp],
        {
            p_mcp.policy_id: [
                MinerSubmission("dup_miner", dup_hk, base_mcp, c_dup, True),
                MinerSubmission("dup_miner", dup_hk, base_mcp, c_dup, True),
            ]
        },
        nonce,
    )
    assert dup_out.false_positives["dup_miner"] == 1
    assert dup_out.trust_multipliers["dup_miner"] < 0.20


def test_p1_3_malformed_reveal_payloads_never_crash_validator_round() -> None:
    """P1-3: Malformed reveals (unknown field, non-int amount, bad in RHS) return FP without crashing."""
    policy = _policy_by_id("split_transfer_budget_evasion")
    honest = HonestSymbolicMiner("honest", "5Honest11111111111111111111111111111111111111111")
    h_sol = honest.solve(policy)
    nonce = "round-p1-3-dos"

    bad_solutions = [
        # Unknown condition field
        SolutionBundle(
            policy_id=policy.policy_id,
            verdict="SAT",
            counterexample_trace=h_sol.counterexample_trace,
            minimal_patch=PolicyPatch(
                actions=(PatchAction(op="add_condition", target_rule_id="r_transfer_unapproved", condition=Condition("unknown_field", "==", 1)),)
            ),
        ),
        # Non-int tool argument
        SolutionBundle(
            policy_id=policy.policy_id,
            verdict="SAT",
            counterexample_trace=(ToolCall.make("transfer_funds", {"amount": "not_an_int"}),),
            minimal_patch=h_sol.minimal_patch,
        ),
        # Non-sequence RHS for 'in' operator
        SolutionBundle(
            policy_id=policy.policy_id,
            verdict="SAT",
            counterexample_trace=h_sol.counterexample_trace,
            minimal_patch=PolicyPatch(
                actions=(PatchAction(op="add_condition", target_rule_id="r_transfer_unapproved", condition=Condition("role", "in", 123)),)
            ),
        ),
    ]

    subs = [
        MinerSubmission("honest", honest.hotkey_ss58, h_sol, compute_commit_hash(honest.hotkey_ss58, nonce, h_sol), True)
    ]
    for i, bsol in enumerate(bad_solutions, start=1):
        hk = f"5MalformedDos{i}9999999999999999999999999999999999"
        subs.append(MinerSubmission(f"dos_{i}", hk, bsol, compute_commit_hash(hk, nonce, bsol), True))

    out = AxiomGuardMechanism().score_round([policy], {policy.policy_id: subs}, nonce)
    assert out.emission_shares["honest"] == 1.0
    for i in range(1, 4):
        assert out.raw_scores[f"dos_{i}"] == 0.0
        assert out.false_positives[f"dos_{i}"] == 1


def test_matched_acceptance_naive_vs_axiomguard() -> None:
    """Full 14-policy matched acceptance suite passes all baseline vs candidate gates."""
    from scripts.run_matched_acceptance import run_suite

    res = run_suite()
    assert res["naive_baseline"]["plagiarist_plus_sybil_leak_pct"] > 40.0
    assert res["naive_baseline"]["honest_share_pct"] < 60.0
    assert res["axiomguard_candidate"]["honest_share_pct"] > 85.0
    assert res["axiomguard_candidate"]["pareto_honest_vs_heuristic_pct"]["honest"] > 92.0
    assert res["axiomguard_candidate"]["pareto_honest_vs_heuristic_pct"]["heuristic"] < 8.0
    assert res["axiomguard_candidate"]["plagiarist_share_pct"] == 0.0
    assert res["axiomguard_candidate"]["sybil_5_total_share_pct"] < res["axiomguard_candidate"]["honest_share_pct"]
    assert res["axiomguard_candidate"]["canary_spammer_slashed_pct"] > 80.0
    assert res["verification_latency_ms"]["median"] < 2.0
    assert res["silent_fallback_count"] == 0


def test_js_vs_python_mechanism_and_tab1_tab2_exact_parity() -> None:
    """P1-4: Verify web/mechanism_engine.js matches Python primitives (1e-9) AND Tab 1 == Tab 2 (<1e-6)."""
    from scripts.run_matched_acceptance import run_suite

    node = shutil.which("node")
    assert node is not None, "node executable required for JS-vs-Python parity test"

    py_suite = run_suite()
    js_engine = REPO_ROOT / "web" / "mechanism_engine.js"
    profile_json = json.dumps(py_suite["interactive_policy_profile"])
    js_script = (
        f"const E = require({json.dumps(str(js_engine))});"
        f"const profile = {profile_json};"
        "const sim = E.simulateInteractiveRound({sybilCount: 5, canaryFps: 4, policyProfile: profile});"
        "const missing = E.simulateInteractiveRound({sybilCount: 5, canaryFps: 4});"
        "const out = {"
        "  sybil5_per: E.sybilPerHotkeyMultiplier(5, 1.5),"
        "  sybil5_tot: E.sybilCoalitionTotalPayout(5, 1.5),"
        "  sybil10_tot: E.sybilCoalitionTotalPayout(10, 1.5),"
        "  canary1: E.canaryTrustMultiplier(1, 1.8),"
        "  canary4: E.canaryTrustMultiplier(4, 1.8),"
        "  pareto: E.paretoQualityScore(3, 2, 3, 1, 2.0, 2.5),"
        "  u16: E.quantizeWeightsU16({a: 10.0, b: 2.5, c: 0.0}),"
        "  audit: E.auditValidatorWeightCopy('v_copy', [0.8, 0.2, 0.0], [0.8, 0.2, 0.0], 0.25),"
        "  sim: sim,"
        "  missing: missing"
        "};"
        "console.log(JSON.stringify(out));"
    )
    proc = subprocess.run([node, "-e", js_script], capture_output=True, text=True, check=True)
    js_out = json.loads(proc.stdout)

    # P1-2: Missing policyProfile must explicitly fail rather than silently substituting a default
    assert js_out["missing"]["error"] == "MISSING_POLICY_PROFILE"
    assert js_out["missing"]["explicit_fallback_used"] is True
    assert js_out["sim"]["error"] is None
    assert js_out["sim"]["explicit_fallback_used"] is False

    assert math.isclose(js_out["sybil5_per"], sybil_per_hotkey_multiplier(5, 1.5), rel_tol=1e-9)
    assert math.isclose(js_out["sybil5_tot"], sybil_coalition_total_payout(5, 1.5), rel_tol=1e-9)
    assert math.isclose(js_out["sybil10_tot"], sybil_coalition_total_payout(10, 1.5), rel_tol=1e-9)
    assert math.isclose(js_out["canary1"], canary_trust_multiplier(1, 1.8), rel_tol=1e-9)
    assert math.isclose(js_out["canary4"], canary_trust_multiplier(4, 1.8), rel_tol=1e-9)
    assert math.isclose(js_out["pareto"], pareto_quality_score(3, 2, 3, 1, 2.0, 2.5), rel_tol=1e-9)
    assert js_out["u16"] == quantize_weights_u16({"a": 10.0, "b": 2.5, "c": 0.0})

    py_audit = audit_validator_weight_copy("v_copy", [0.8, 0.2, 0.0], [0.8, 0.2, 0.0], 0.25)
    assert math.isclose(js_out["audit"]["delayedPeerCosine"], py_audit.delayed_peer_cosine, rel_tol=1e-9)
    assert js_out["audit"]["flaggedWeightCopier"] is py_audit.flagged_weight_copier

    # P1-4: Tab 2 (simulateInteractiveRound at default m=5, FP=4) == Tab 1 (run_matched_acceptance) to <1e-2 pct (<1e-6 share)
    ag = py_suite["axiomguard_candidate"]
    sim_shares = js_out["sim"]["axiomShares"]
    sim_u16 = js_out["sim"]["axiomU16"]
    assert abs(round(sim_shares["honest"] * 100.0, 2) - ag["honest_share_pct"]) < 1e-6
    assert abs(round(sim_shares["heuristic"] * 100.0, 2) - ag["heuristic_share_pct"]) < 1e-6
    assert abs(round(sim_shares["plagiarist"] * 100.0, 2) - ag["plagiarist_share_pct"]) < 1e-6
    assert abs(round(sim_shares["sybil_coalition"] * 100.0, 2) - ag["sybil_5_total_share_pct"]) < 1e-6
    assert abs(round(sim_shares["canary_spammer"] * 100.0, 2) - ag["canary_spammer_share_pct"]) < 1e-6
    assert sim_u16["honest"] == ag["u16_weights"]["miner_honest"]
    assert sim_u16["heuristic"] == ag["u16_weights"]["miner_heuristic"]
    assert sim_u16["sybil_per_hotkey"] == ag["u16_weights"]["miner_sybil_1"]
    assert sim_u16["canary_spammer"] == ag["u16_weights"]["miner_canary_spammer"]


def test_zero_secret_scanner_passes_clean_and_catches_full_2048_bip39(tmp_path: Path) -> None:
    """Hour-0 Failure Mode #1 & P2-1: Full 2048-word BIP39 scanner catches non-a/b/c mnemonics & passes clean repo."""
    from scripts.scan_no_secrets import BIP39_WORDS, scan_repo, scan_text

    assert len(BIP39_WORDS) == 2048, f"Expected full 2048-word BIP39 list, got {len(BIP39_WORDS)}"

    findings = scan_repo(REPO_ROOT, scan_git_history=False)
    assert findings == [], f"Unexpected secret findings in repo: {findings}"

    # Synthetic 12-word mnemonic composed strictly of official m..z BIP39 words (would evade an a..c subset!)
    mz_words = sorted(w for w in BIP39_WORDS if "m" <= w[0] <= "z")[:12]
    assert len(mz_words) == 12
    mz_mnemonic = " ".join(mz_words)
    assert len(scan_text("synthetic_mz", mz_mnemonic)) >= 1
    assert len(scan_text("synthetic_hex", "seed = 0x" + "ab" * 32)) >= 1
    (tmp_path / "coldkey").write_text("dummy", encoding="utf-8")
    assert len(scan_repo(tmp_path, scan_git_history=False)) >= 1


def test_keepalive_live_uid_score_mapping_and_snapshot_schema(tmp_path: Path) -> None:
    """P1-1 & P1-2: Exact 4-UID mapping, strict dry-run/post-read evaluation, and non-fake ACTIVE snapshot export."""
    from axiomguard.testnet_runner import export_verified_snapshot
    from scripts.keepalive_weights import (
        compute_live_uid_scores,
        evaluate_keepalive_outcome,
        verify_exact_4_uid_mapping,
    )

    hotkeys = {
        "validator": "5Val",
        "miner_honest": "5Hon",
        "miner_heuristic": "5Heu",
        "miner_adversary": "5Adv",
    }
    hk_to_uid = {"5Val": 0, "5Hon": 1, "5Heu": 2, "5Adv": 3}
    ok_map, role_uids, errs = verify_exact_4_uid_mapping(hk_to_uid, hotkeys)
    assert ok_map is True and errs == [] and role_uids == {"validator": 0, "miner_honest": 1, "miner_heuristic": 2, "miner_adversary": 3}

    # Missing 1 hotkey (only 2 miners) must fail exact 4-UID check
    ok_partial, _, partial_errs = verify_exact_4_uid_mapping({"5Val": 0, "5Hon": 1, "5Heu": 2}, hotkeys)
    assert ok_partial is False and len(partial_errs) >= 1

    scores = compute_live_uid_scores(hk_to_uid, hotkeys)
    assert set(scores.keys()) == {1, 2, 3}
    assert scores[1] > 0.85
    assert scores[2] > scores[3] > 0.0

    # P1-1: dry-run MUST fail if plan_ok=False
    base_summary = {
        "lifecycle_state": "started",
        "uid_count": 4,
        "active_uid_count": 4,
        "active_vector": [True, True, True, True],
        "stale_uids": [],
        "approaching_cutoff_uids": [],
        "last_update": [8752294, 8752202, 8752206, 8752211],
        "per_uid_update_age_blocks": [70, 162, 158, 153],
        "activity_cutoff": 5000,
        "validator_permit": [False, False, False, False],
        "incentives": [0, 0, 0, 0],
        "pre_first_epoch": True,
        "raw_uid0_weights": [[1, 65535], [2, 1225], [3, 51]],
    }
    bad_dry = evaluate_keepalive_outcome(
        dry_run=True,
        mapping_ok=True,
        mapping_errors=[],
        weight_submission={"plan_ok": False, "violations": ["rate_limit"]},
        summary=base_summary,
        expected_uids=[1, 2, 3],
        expected_u16_weights=[65535, 1225, 51],
    )
    assert bad_dry["ok"] is False

    # P1-1: live post-read MUST fail if raw_uid0_weights disagrees with submitted weights
    bad_post = evaluate_keepalive_outcome(
        dry_run=False,
        mapping_ok=True,
        mapping_errors=[],
        weight_submission={"success": True},
        summary={**base_summary, "raw_uid0_weights": [[1, 100]]},
        expected_uids=[1, 2, 3],
        expected_u16_weights=[65535, 1225, 51],
    )
    assert bad_post["ok"] is False

    # P1-1: Validator UID 0 past activity_cutoff must trigger stale_alert and fail ok
    stale_out = evaluate_keepalive_outcome(
        dry_run=True,
        mapping_ok=True,
        mapping_errors=[],
        weight_submission={"plan_ok": True},
        summary={**base_summary, "stale_uids": [0]},
        expected_uids=[1, 2, 3],
        expected_u16_weights=[65535, 1225, 51],
    )
    assert stale_out["ok"] is False and stale_out["stale_alert"] is True

    # P1-2: export_verified_snapshot must NEVER mark a non-started subnet ACTIVE just because netuid > 0
    inactive_snap = export_verified_snapshot(
        tmp_path / "snap.json",
        rpc_snapshot={"block_height": 8752364, "subnet": {"lifecycle_state": "registered"}},
        acceptance_results={},
        netuid=801,
    )
    assert inactive_snap["testnet"]["subnet_status"] == "INACTIVE"
    assert inactive_snap["mode"] == "PRE_DEPLOYMENT_LIVE_RPC"

    # Real repo snapshot schema check
    snap_path = REPO_ROOT / "web" / "verified_testnet_snapshot.json"
    snap = json.loads(snap_path.read_text(encoding="utf-8"))
    assert snap["mode"] in ("PRE_DEPLOYMENT_LIVE_RPC", "LIVE_TESTNET_VERIFIED")
    if snap["mode"] == "LIVE_TESTNET_VERIFIED":
        assert isinstance(snap["testnet"]["netuid"], int) and snap["testnet"]["netuid"] > 0
        assert snap["testnet"]["subnet_status"] == "ACTIVE"
        assert snap["testnet"]["lifecycle_state"] == "started"
    else:
        assert snap["testnet"]["subnet_status"] != "ACTIVE"


def _run_stubbed_keepalive_main(
    monkeypatch: pytest.MonkeyPatch,
    *,
    pre_hotkeys: list[str],
    post_hotkeys: list[str],
    plan_ok: bool = True,
    post_active: list[bool] | None = None,
) -> int:
    """Exercise scripts.keepalive_weights.main(--netuid 801 --dry-run) purely in memory (zero wallets/RPC)."""
    import scripts.keepalive_weights as kw

    pub_hotkeys = {
        "validator": "V",
        "miner_honest": "H",
        "miner_heuristic": "G",
        "miner_adversary": "A",
    }
    calls = {"count": 0}

    class FakeSubtensor:
        def __init__(self, endpoint: str) -> None:
            self.endpoint = endpoint
            self.block = 8752500

        def read(self, key: str, **kwargs):
            if key == "metagraph":
                calls["count"] += 1
                hks = pre_hotkeys if calls["count"] == 1 else post_hotkeys
                act = post_active if (calls["count"] > 1 and post_active is not None) else [True] * len(hks)
                return {
                    "num_uids": len(hks),
                    "hotkeys": list(hks),
                    "active": list(act),
                    "validator_permit": [False] * len(hks),
                    "incentives": [0] * len(hks),
                    "last_update": [8752450] * len(hks),
                    "activity_cutoff": 5000,
                    "weights_rate_limit": 100,
                    "tempo": 360,
                    "last_step": 0,
                    "network_registered_at": 8752192,
                    "blocks_since_last_step": 308,
                    "commit_reveal_weights_enabled": False,
                }
            if key == "subnet_state":
                return bt.SubnetLifecycleState.STARTED
            if key == "weights":
                return {0: {1: 0.9, 2: 0.08, 3: 0.02}}
            raise KeyError(key)

        def query(self, storage_key, params):
            return [(1, 65535), (2, 1225), (3, 51)]

        def close(self) -> None:
            return None

    monkeypatch.setattr(kw, "load_public_wallet_addresses", lambda wd, wn: {"hotkeys_ss58": pub_hotkeys})
    monkeypatch.setattr(kw.bt, "Wallet", lambda **kwargs: object())
    monkeypatch.setattr(kw.bt, "Subtensor", FakeSubtensor)
    monkeypatch.setattr(
        kw,
        "submit_validator_weights",
        lambda **kwargs: {
            "executed": False,
            "dry_run": True,
            "netuid": 801,
            "uids": [1, 2, 3],
            "u16_weights": [65535, 1225, 51],
            "plan_ok": plan_ok,
            "success": plan_ok,
            "violations": [] if plan_ok else ["simulated_plan_failure"],
            "warnings": [],
        },
    )
    monkeypatch.setattr(sys, "argv", ["keepalive_weights.py", "--netuid", "801", "--dry-run"])
    return kw.main()


def test_p1_1_keepalive_valid_order_plan_true_and_plan_false(monkeypatch: pytest.MonkeyPatch) -> None:
    """P1-1: Valid pinned order V,H,G,A passes when plan_ok=True (exit 0) and fails when plan_ok=False (exit 1)."""
    rc_ok = _run_stubbed_keepalive_main(
        monkeypatch,
        pre_hotkeys=["V", "H", "G", "A"],
        post_hotkeys=["V", "H", "G", "A"],
        plan_ok=True,
    )
    assert rc_ok == 0

    rc_fail = _run_stubbed_keepalive_main(
        monkeypatch,
        pre_hotkeys=["V", "H", "G", "A"],
        post_hotkeys=["V", "H", "G", "A"],
        plan_ok=False,
    )
    assert rc_fail == 1


def test_p1_1_keepalive_rejects_swapped_roles(monkeypatch: pytest.MonkeyPatch) -> None:
    """P1-1: Swapped role order H,V,G,A MUST be rejected (exit 1) even when plan_ok=True."""
    from scripts.keepalive_weights import verify_exact_4_uid_mapping

    hotkeys = {"validator": "V", "miner_honest": "H", "miner_heuristic": "G", "miner_adversary": "A"}
    swapped_map = {hk: i for i, hk in enumerate(["H", "V", "G", "A"])}
    ok, _, errs = verify_exact_4_uid_mapping(swapped_map, hotkeys, total_metagraph_uids=4)
    assert ok is False
    assert any("Role-to-UID mismatch" in e for e in errs)

    rc = _run_stubbed_keepalive_main(
        monkeypatch,
        pre_hotkeys=["H", "V", "G", "A"],
        post_hotkeys=["H", "V", "G", "A"],
        plan_ok=True,
    )
    assert rc == 1


def test_p1_1_keepalive_rejects_extra_fifth_uid(monkeypatch: pytest.MonkeyPatch) -> None:
    """P1-1: Extra 5th UID V,H,G,A,extra MUST be rejected (exit 1) under exact 4-UID contract."""
    from scripts.keepalive_weights import verify_exact_4_uid_mapping

    hotkeys = {"validator": "V", "miner_honest": "H", "miner_heuristic": "G", "miner_adversary": "A"}
    five_map = {hk: i for i, hk in enumerate(["V", "H", "G", "A", "extra"])}
    ok, _, errs = verify_exact_4_uid_mapping(five_map, hotkeys, total_metagraph_uids=5)
    assert ok is False
    assert any("5 UIDs" in e for e in errs)

    rc = _run_stubbed_keepalive_main(
        monkeypatch,
        pre_hotkeys=["V", "H", "G", "A", "extra"],
        post_hotkeys=["V", "H", "G", "A", "extra"],
        plan_ok=True,
    )
    assert rc == 1


def test_p1_1_keepalive_rejects_post_read_role_swap_or_inactive_role(monkeypatch: pytest.MonkeyPatch) -> None:
    """P1-1: Post-read metagraph role swap (V,H,G,A -> H,V,G,A) or inactive role MUST fail (exit 1)."""
    rc_swapped_post = _run_stubbed_keepalive_main(
        monkeypatch,
        pre_hotkeys=["V", "H", "G", "A"],
        post_hotkeys=["H", "V", "G", "A"],
        plan_ok=True,
    )
    assert rc_swapped_post == 1

    rc_extra_post = _run_stubbed_keepalive_main(
        monkeypatch,
        pre_hotkeys=["V", "H", "G", "A"],
        post_hotkeys=["V", "H", "G", "A", "extra"],
        plan_ok=True,
    )
    assert rc_extra_post == 1

    rc_inactive_validator = _run_stubbed_keepalive_main(
        monkeypatch,
        pre_hotkeys=["V", "H", "G", "A"],
        post_hotkeys=["V", "H", "G", "A"],
        post_active=[False, True, True, True],
        plan_ok=True,
    )
    assert rc_inactive_validator == 1


def test_subtensor_post_cutoff_semantics_verifier_and_keepalive(monkeypatch: pytest.MonkeyPatch) -> None:
    """Subtensor run_epoch.rs regression tests: post-cutoff miners pass; validator/incentive failures fail."""
    import scripts.keepalive_weights as kw
    from scripts.verify_testnet_live import evaluate_live_assertions

    weights_dict = {0: {1: 0.98, 2: 0.018, 3: 0.002}}
    raw_weights = [(1, 65535), (2, 1225), (3, 51)]
    cur_block = 8757700

    def _make_summary(
        *,
        active: list[bool],
        ages: list[int],
        incentives: list[int],
        validator_permit: list[bool] | None = None,
    ) -> dict:
        mg = {
            "num_uids": 4,
            "hotkeys": ["V", "H", "G", "A"],
            "active": active,
            "validator_permit": [True, False, False, False] if validator_permit is None else validator_permit,
            "incentives": incentives,
            "emission": [147600824040, 144781847326, 2706305943, 112670632],
            "last_update": [cur_block - a for a in ages],
            "activity_cutoff": 5000,
            "weights_rate_limit": 100,
            "tempo": 360,
            "last_step": 8757512,
            "network_registered_at": 8752192,
            "blocks_since_last_step": 188,
            "commit_reveal_weights_enabled": False,
        }
        return parse_metagraph_summary(
            mg,
            bt.SubnetLifecycleState.STARTED,
            weights_dict,
            netuid=801,
            current_block=cur_block,
            raw_uid0_weights=raw_weights,
        )

    # 1. Post-cutoff healthy Subtensor state: Validator UID 0 active, miners 1/2/3 past cutoff with live Yuma incentives
    healthy_post = _make_summary(
        active=[True, False, False, False],
        ages=[12, 5500, 5496, 5491],
        incentives=[0, 64283, 1201, 50],
    )
    assert healthy_post["active_uid_count"] == 1
    assert healthy_post["active_validator_count"] == 1
    assert healthy_post["validator_stale_uids"] == []
    assert healthy_post["validator_approaching_cutoff_uids"] == []
    assert healthy_post["miner_past_cutoff_uids"] == [1, 2, 3]
    assert healthy_post["non_zero_miner_incentive_uids"] == [1, 2, 3]

    v_healthy = evaluate_live_assertions(
        {"block_height": cur_block, "subnet_lock_cost_ttao": 1.0, "subnet": healthy_post},
        rpc_health_only=False,
    )
    assert v_healthy["ok"] is True
    assert v_healthy["errors"] == []
    assert v_healthy["warnings"] == []

    k_healthy = kw.evaluate_keepalive_outcome(
        dry_run=True,
        mapping_ok=True,
        mapping_errors=[],
        weight_submission={"plan_ok": True},
        summary=healthy_post,
        expected_uids=[1, 2, 3],
        expected_u16_weights=[65535, 1225, 51],
    )
    assert k_healthy["ok"] is True
    assert k_healthy["stale_warning"] is False
    assert k_healthy["stale_alert"] is False
    assert k_healthy["miner_past_cutoff_uids"] == [1, 2, 3]
    assert k_healthy["errors"] == []
    assert k_healthy["warnings"] == []

    # 2a. Validator UID 0 inactive MUST FAIL both verifier and keepalive
    val_inactive = _make_summary(
        active=[False, True, True, True],
        ages=[12, 50, 50, 50],
        incentives=[0, 64283, 1201, 50],
    )
    v_inact = evaluate_live_assertions(
        {"block_height": cur_block, "subnet_lock_cost_ttao": 1.0, "subnet": val_inactive},
        rpc_health_only=False,
    )
    assert v_inact["ok"] is False
    assert any("active_validator_count" in e for e in v_inact["errors"])

    k_inact = kw.evaluate_keepalive_outcome(
        dry_run=True,
        mapping_ok=True,
        mapping_errors=[],
        weight_submission={"plan_ok": True},
        summary=val_inactive,
        expected_uids=[1, 2, 3],
        expected_u16_weights=[65535, 1225, 51],
    )
    assert k_inact["ok"] is False

    # 2b. Validator UID 0 past activity_cutoff (age=5100) MUST FAIL both (stale_alert=True on keepalive)
    val_stale = _make_summary(
        active=[True, False, False, False],
        ages=[5100, 5500, 5496, 5491],
        incentives=[0, 64283, 1201, 50],
    )
    v_stale = evaluate_live_assertions(
        {"block_height": cur_block, "subnet_lock_cost_ttao": 1.0, "subnet": val_stale},
        rpc_health_only=False,
    )
    assert v_stale["ok"] is False
    assert any("Permitted validator UIDs past activity_cutoff" in e for e in v_stale["errors"])

    k_stale = kw.evaluate_keepalive_outcome(
        dry_run=True,
        mapping_ok=True,
        mapping_errors=[],
        weight_submission={"plan_ok": True},
        summary=val_stale,
        expected_uids=[1, 2, 3],
        expected_u16_weights=[65535, 1225, 51],
    )
    assert k_stale["ok"] is False
    assert k_stale["stale_alert"] is True
    assert k_stale["stale_warning"] is True

    # 3. Validator UID 0 approaching cutoff (age=4000) emits stale_warning=True, stale_alert=False
    val_approaching = _make_summary(
        active=[True, False, False, False],
        ages=[4000, 5500, 5496, 5491],
        incentives=[0, 64283, 1201, 50],
    )
    v_app = evaluate_live_assertions(
        {"block_height": cur_block, "subnet_lock_cost_ttao": 1.0, "subnet": val_approaching},
        rpc_health_only=False,
    )
    assert v_app["ok"] is True
    assert len(v_app["warnings"]) == 1

    k_app = kw.evaluate_keepalive_outcome(
        dry_run=True,
        mapping_ok=True,
        mapping_errors=[],
        weight_submission={"plan_ok": True},
        summary=val_approaching,
        expected_uids=[1, 2, 3],
        expected_u16_weights=[65535, 1225, 51],
    )
    assert k_app["ok"] is True
    assert k_app["stale_warning"] is True
    assert k_app["stale_alert"] is False

    # 4. Post-epoch broken miner incentives ([0, 0, 0, 0] or inverted [0, 50, 1201, 64283]) MUST FAIL
    zero_inc = _make_summary(
        active=[True, False, False, False],
        ages=[12, 5500, 5496, 5491],
        incentives=[0, 0, 0, 0],
    )
    v_zero = evaluate_live_assertions(
        {"block_height": cur_block, "subnet_lock_cost_ttao": 1.0, "subnet": zero_inc},
        rpc_health_only=False,
    )
    assert v_zero["ok"] is False
    assert any("non_zero_miner_incentive_uids" in e for e in v_zero["errors"])

    k_zero = kw.evaluate_keepalive_outcome(
        dry_run=True,
        mapping_ok=True,
        mapping_errors=[],
        weight_submission={"plan_ok": True},
        summary=zero_inc,
        expected_uids=[1, 2, 3],
        expected_u16_weights=[65535, 1225, 51],
    )
    assert k_zero["ok"] is False

    inverted_inc = _make_summary(
        active=[True, False, False, False],
        ages=[12, 5500, 5496, 5491],
        incentives=[0, 50, 1201, 64283],
    )
    k_inv = kw.evaluate_keepalive_outcome(
        dry_run=True,
        mapping_ok=True,
        mapping_errors=[],
        weight_submission={"plan_ok": True},
        summary=inverted_inc,
        expected_uids=[1, 2, 3],
        expected_u16_weights=[65535, 1225, 51],
    )
    assert k_inv["ok"] is False
    assert any("Live Yuma miner incentive ordering violated" in e for e in k_inv["errors"])

    # 5. run_keepalive() top-level JSON exposes explicit boolean stale_alert and miner_past_cutoff_uids
    pub_hotkeys = {
        "validator": "V",
        "miner_honest": "H",
        "miner_heuristic": "G",
        "miner_adversary": "A",
    }

    class FakePostCutoffSubtensor:
        def __init__(self, endpoint: str) -> None:
            self.block = cur_block

        def read(self, key: str, **kwargs):
            if key == "metagraph":
                return {
                    "num_uids": 4,
                    "hotkeys": ["V", "H", "G", "A"],
                    "active": [True, False, False, False],
                    "validator_permit": [True, False, False, False],
                    "incentives": [0, 64283, 1201, 50],
                    "emission": [147600824040, 144781847326, 2706305943, 112670632],
                    "last_update": [cur_block - 12, cur_block - 5500, cur_block - 5496, cur_block - 5491],
                    "activity_cutoff": 5000,
                    "weights_rate_limit": 100,
                    "tempo": 360,
                    "last_step": 8757512,
                    "network_registered_at": 8752192,
                    "blocks_since_last_step": 188,
                    "commit_reveal_weights_enabled": False,
                }
            if key == "subnet_state":
                return bt.SubnetLifecycleState.STARTED
            if key == "weights":
                return weights_dict
            raise KeyError(key)

        def query(self, storage_key, params):
            return raw_weights

        def close(self) -> None:
            return None

    monkeypatch.setattr(kw, "load_public_wallet_addresses", lambda wd, wn: {"hotkeys_ss58": pub_hotkeys})
    monkeypatch.setattr(kw.bt, "Wallet", lambda **kwargs: object())
    monkeypatch.setattr(kw.bt, "Subtensor", FakePostCutoffSubtensor)
    monkeypatch.setattr(
        kw,
        "submit_validator_weights",
        lambda **kwargs: {
            "executed": False,
            "dry_run": True,
            "netuid": 801,
            "uids": [1, 2, 3],
            "u16_weights": [65535, 1225, 51],
            "plan_ok": True,
            "success": True,
            "violations": [],
            "warnings": [],
        },
    )

    out = kw.run_keepalive(netuid=801, dry_run=True)
    assert out["ok"] is True
    assert "stale_alert" in out and isinstance(out["stale_alert"], bool) and out["stale_alert"] is False
    assert "stale_warning" in out and isinstance(out["stale_warning"], bool) and out["stale_warning"] is False
    assert out["miner_past_cutoff_uids"] == [1, 2, 3]


def test_p0_1_p0_2_reject_missing_empty_truncated_vectors_and_scalar_overrides() -> None:
    """Round-2 P0-1 & P0-2 regression tests: zero silent skips on missing/empty/truncated vectors or forged scalars."""
    from scripts.keepalive_weights import evaluate_keepalive_outcome
    from scripts.verify_testnet_live import evaluate_live_assertions

    cur_block = 8757700
    weights_dict = {0: {1: 0.98, 2: 0.018, 3: 0.002}}
    raw_weights = [(1, 65535), (2, 1225), (3, 51)]
    healthy_mg = {
        "num_uids": 4,
        "hotkeys": ["V", "H", "G", "A"],
        "active": [True, False, False, False],
        "validator_permit": [True, False, False, False],
        "incentives": [0, 64283, 1201, 50],
        "emission": [147600824040, 144781847326, 2706305943, 112670632],
        "last_update": [cur_block - 12, cur_block - 5500, cur_block - 5496, cur_block - 5491],
        "activity_cutoff": 5000,
        "weights_rate_limit": 100,
        "tempo": 360,
        "last_step": 8757512,
        "network_registered_at": 8752192,
        "blocks_since_last_step": 188,
        "commit_reveal_weights_enabled": False,
    }
    base = parse_metagraph_summary(
        healthy_mg,
        bt.SubnetLifecycleState.STARTED,
        weights_dict,
        netuid=801,
        current_block=cur_block,
        raw_uid0_weights=raw_weights,
    )

    def _assert_both_fail(mutated_summary: dict, *, expect_stale_alert: bool | None = None) -> None:
        v = evaluate_live_assertions(
            {"block_height": cur_block, "subnet_lock_cost_ttao": 1.0, "subnet": mutated_summary},
            rpc_health_only=False,
        )
        k = evaluate_keepalive_outcome(
            dry_run=True,
            mapping_ok=True,
            mapping_errors=[],
            weight_submission={"plan_ok": True},
            summary=mutated_summary,
            expected_uids=[1, 2, 3],
            expected_u16_weights=[65535, 1225, 51],
        )
        assert v["ok"] is False, f"Verifier unexpectedly passed: {v}"
        assert k["ok"] is False, f"Keepalive unexpectedly passed: {k}"
        if expect_stale_alert is not None:
            assert k["stale_alert"] is expect_stale_alert

    # 1. P0-1: Post-epoch missing / None / empty / truncated incentives MUST fail even with forged precomputed UIDs
    for bad_inc in (None, [], [0, 64283]):
        s = {**base, "incentives": bad_inc, "non_zero_miner_incentive_uids": [1, 2, 3]}
        if bad_inc is None:
            s_missing = dict(base)
            s_missing.pop("incentives", None)
            _assert_both_fail(s_missing)
        _assert_both_fail(s)

    # 2. P0-2: Missing / empty / truncated active_vector MUST fail even with active_uid_count=1 & active_validator_count=1
    for bad_act in (None, [], [True]):
        s = {**base, "active_vector": bad_act, "active_uid_count": 1, "active_validator_count": 1}
        _assert_both_fail(s)

    # 3. P0-2: Missing / empty / truncated validator_permit MUST fail for BOTH pre_first_epoch=False and pre_first_epoch=True
    for pre_flag in (False, True):
        for bad_vp in (None, [], [True]):
            s = {
                **base,
                "pre_first_epoch": pre_flag,
                "validator_permit": bad_vp,
                "permitted_validator_uids": [0],
                "active_validator_count": 1,
            }
            _assert_both_fail(s)

    # 4. P0-2: Missing / empty / truncated last_update or per_uid_update_age_blocks, or activity_cutoff <= 0 MUST fail
    for bad_lu in (None, [], [cur_block - 12]):
        _assert_both_fail({**base, "last_update": bad_lu})
    for bad_ages in (None, [], [12]):
        _assert_both_fail({**base, "per_uid_update_age_blocks": bad_ages})
    for bad_cut in (0, -1, None):
        _assert_both_fail({**base, "activity_cutoff": bad_cut})

    # parse_metagraph_summary with block_ref <= 0 must NOT fabricate 0 ages
    no_block_summary = parse_metagraph_summary(
        healthy_mg,
        bt.SubnetLifecycleState.STARTED,
        weights_dict,
        netuid=801,
        current_block=0,
        raw_uid0_weights=raw_weights,
    )
    assert no_block_summary["per_uid_update_age_blocks"] == []
    _assert_both_fail(no_block_summary)

    # 5. P0-2: Stale or inactive validator hidden behind empty/forged precomputed scalar overrides MUST fail
    hidden_stale = {
        **base,
        "per_uid_update_age_blocks": [5100, 5500, 5496, 5491],
        "stale_uids": [],
        "validator_stale_uids": [],
    }
    _assert_both_fail(hidden_stale, expect_stale_alert=True)

    hidden_inactive = {
        **base,
        "active_vector": [False, True, True, True],
        "active_uid_count": 3,
        "active_validator_count": 1,
    }
    _assert_both_fail(hidden_inactive)


def test_p1_2_js_engine_rejects_truncated_and_mismatched_policy_profile() -> None:
    """P1-2: mechanism_engine.js MUST reject truncated (1-element) or ID-mismatched interactive_policy_profile."""
    snap = json.loads((REPO_ROOT / "web" / "verified_testnet_snapshot.json").read_text(encoding="utf-8"))
    sat_ids = [p["policy_id"] for p in snap["benchmarks"]["policy_catalog"] if not p["expected_unsat"]]
    full_profile = snap["benchmarks"]["interactive_policy_profile"]
    assert len(sat_ids) == 10 and len(full_profile) == 10

    node_script = f"""
    const eng = require({json.dumps(str(REPO_ROOT / 'web' / 'mechanism_engine.js'))});
    const fullProfile = {json.dumps(full_profile)};
    const satIds = {json.dumps(sat_ids)};
    const truncated = fullProfile.slice(0, 1);
    const duped = fullProfile.map(() => fullProfile[0]);
    const out = {{
      fullValid: eng.isValidPolicyProfile(fullProfile, satIds),
      truncValid: eng.isValidPolicyProfile(truncated, satIds),
      dupedValid: eng.isValidPolicyProfile(duped, satIds),
      truncSim: eng.simulateInteractiveRound({{ policyProfile: truncated, expectedSatPolicyIds: satIds }}),
    }};
    console.log(JSON.stringify(out));
    """
    proc = subprocess.run(["node", "-e", node_script], capture_output=True, text=True, check=True)
    res = json.loads(proc.stdout)
    assert res["fullValid"] is True
    assert res["truncValid"] is False
    assert res["dupedValid"] is False
    assert res["truncSim"]["error"] == "MISSING_POLICY_PROFILE"
    assert res["truncSim"]["explicit_fallback_used"] is True
