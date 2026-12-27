"""Comprehensive Unit & Invariant Test Suite for AxiomGuard Subnet.

Covers all 5 Hour-0 silent failure modes & mathematical invariants:
1. Environment invariant: (3, 10) <= Python < (3, 15) and bittensor==11.3.17 importable.
2. DSL & Verifier <2ms deterministic verification across all 14 enterprise policies.
3. Canonical equivalence-class invariance under actor renaming, no-op padding, and
   commuting condition/patch reordering.
4. Layer 1 Hotkey-Salted Commit-Reveal: mismatched hotkey replay scores exact 0.0.
5. Layer 2 Superlinear Sybil Splitting: 5-Sybil coalition total 5 * 5^-1.5 = 0.4472 < 1.0.
6. Layer 3 Hidden UNSAT Canary Slashing: even 1 FP slashes >80% (83.47%).
7. Layer 4 Exact Bittensor u16 quantization (0..65535), Yuma kappa-clipping, and
   delayed cosine vs private canary weight-copy auditor.
8. Matched acceptance parity: Naive baseline leaks >40% vs AxiomGuard >85% honest
   (>92% Pareto honest vs <8% heuristic).
9. Exact JS (web/mechanism_engine.js) vs Python (axiomguard/mechanism.py) numerical parity.
10. Zero-secret scanner verification (clean repo passes; injected mnemonic/seed fails).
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
    NaiveUnprotectedMechanism,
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
from axiomguard.verifier import SolutionBundle, verify_solution

REPO_ROOT = Path(__file__).resolve().parent.parent


def test_environment_python_and_bittensor_version() -> None:
    """Hour-0 Failure Mode #3: Reject Python >=3.15 and verify bittensor v11."""
    assert (3, 10) <= sys.version_info < (3, 15), f"Unsupported Python version: {sys.version}"
    assert bt.__version__.startswith("11."), f"Expected bittensor v11, got {bt.__version__}"


def test_benchmark_suite_size_and_sub_2ms_verification() -> None:
    """All >=12 policies verify deterministically in <2ms median with 100% benign pass."""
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

    # End-to-end verification: 1 honest miner vs 5 Sybil clones of equal quality in separate classes
    policy = get_benchmark_policies()[0]
    nonce = "round-test-sybil"
    honest = HonestSymbolicMiner("honest", "5HonestHotkey11111111111111111111111111111111111")
    sol_h = honest.solve(policy)

    # Create a distinct valid equal-quality patch class for the 5-Sybil coalition
    sybil_hotkeys = tuple(f"5SybilKey{i}4444444444444444444444444444444444444" for i in range(1, 6))
    sybil = SybilCoalitionMiner("sybil", sybil_hotkeys)
    # Use HeuristicMiner solution as Sybil base so they occupy a separate canonical class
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
    # All 5 Sybil clones received identical score despite renaming & noop padding
    sybil_scores = {round(outcome.raw_scores[f"sybil_{i}"], 10) for i in range(1, 6)}
    assert len(sybil_scores) == 1


def test_layer3_canary_exponential_slashing_gt_80pct() -> None:
    """Layer 3: Even 1 false positive on an UNSAT canary slashes >80% of score."""
    t_one = canary_trust_multiplier(1, slash_lambda=1.8)
    slash_pct = (1.0 - t_one) * 100.0
    assert slash_pct > 80.0, f"Expected >80% slash on 1 FP, got {slash_pct:.2f}%"

    # Verify CanarySpammerMiner gets slashed >80% on real policies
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


def test_js_vs_python_mechanism_numerical_parity() -> None:
    """Verify web/mechanism_engine.js matches axiomguard/mechanism.py to 1e-9 precision."""
    node = shutil.which("node")
    assert node is not None, "node executable required for JS-vs-Python parity test"

    js_engine = REPO_ROOT / "web" / "mechanism_engine.js"
    js_script = (
        f"const E = require({json.dumps(str(js_engine))});"
        "const out = {"
        "  sybil5_per: E.sybilPerHotkeyMultiplier(5, 1.5),"
        "  sybil5_tot: E.sybilCoalitionTotalPayout(5, 1.5),"
        "  sybil10_tot: E.sybilCoalitionTotalPayout(10, 1.5),"
        "  canary1: E.canaryTrustMultiplier(1, 1.8),"
        "  canary4: E.canaryTrustMultiplier(4, 1.8),"
        "  pareto: E.paretoQualityScore(3, 2, 3, 1, 2.0, 2.5),"
        "  u16: E.quantizeWeightsU16({a: 10.0, b: 2.5, c: 0.0}),"
        "  audit: E.auditValidatorWeightCopy('v_copy', [0.8, 0.2, 0.0], [0.8, 0.2, 0.0], 0.25)"
        "};"
        "console.log(JSON.stringify(out));"
    )
    proc = subprocess.run([node, "-e", js_script], capture_output=True, text=True, check=True)
    js_out = json.loads(proc.stdout)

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


def test_zero_secret_scanner_passes_clean_and_catches_injected_secret(tmp_path: Path) -> None:
    """Hour-0 Failure Mode #1: Scanner passes clean repo and rejects synthetic BIP39/seed leaks."""
    from scripts.scan_no_secrets import scan_repo, scan_text

    # 1. Current repo must have 0 findings
    findings = scan_repo(REPO_ROOT, scan_git_history=False)
    assert findings == [], f"Unexpected secret findings in repo: {findings}"

    # 2. Positive detection check on synthetic mnemonic & hex seed in isolated tmp dir
    fake_mnemonic = " ".join([
        "abandon", "ability", "able", "about", "above", "absent",
        "absorb", "abstract", "absurd", "abuse", "access", "accident",
    ])
    assert len(scan_text("synthetic", fake_mnemonic)) >= 1
    assert len(scan_text("synthetic", "seed = 0x" + "ab" * 32)) >= 1
    (tmp_path / "coldkey").write_text("dummy", encoding="utf-8")
    assert len(scan_repo(tmp_path, scan_git_history=False)) >= 1
