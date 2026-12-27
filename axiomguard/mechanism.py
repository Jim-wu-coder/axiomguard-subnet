"""AxiomGuard 4-Layer Anti-Collusion Incentive Mechanism & Day-0 Naive Baseline.

Compares:
- NaiveUnprotectedMechanism (Day-0 Clean Baseline):
    Rewards every valid solution equally with no Commit-Reveal, no Sybil splitting,
    and no canary slashing — empirically leaking >40% emissions to plagiarists & Sybils.
- AxiomGuardMechanism (4-Layer Candidate):
    Layer 1: Hotkey-Salted SHA-256 Commit-Reveal (mempool plagiarism -> exact 0.0)
    Layer 2: Canonical Equivalence-Class Superlinear Sybil Splitting (1 / m^1.5)
             paired with Pareto shortest-trace & minimal-edit quality weighting
    Layer 3: Hidden UNSAT Canary Traps & Exponential Trust Slashing (exp(-lambda * FP))
    Layer 4: Exact Bittensor u16 (0..65535) Weight Quantization, Yuma kappa-clipping
             simulation, and Delayed Cosine Weight-Copy Auditor.
"""

from __future__ import annotations

import hashlib
import json
import math
from collections import Counter
from dataclasses import dataclass, field
from typing import Mapping, Sequence

from axiomguard.dsl import Policy, canonicalize_patch, canonicalize_trace
from axiomguard.verifier import SolutionBundle, VerificationReport, verify_solution

U16_MAX = 65535


@dataclass(frozen=True)
class MinerSubmission:
    """A miner's commit-reveal submission for one challenge policy."""

    miner_id: str
    hotkey_ss58: str
    solution: SolutionBundle
    commit_hash: str
    committed_on_time: bool = True


@dataclass(frozen=True)
class RoundOutcome:
    """Complete deterministic scoring result across all miners for a round."""

    mechanism_name: str
    raw_scores: dict[str, float]
    emission_shares: dict[str, float]
    u16_weights: dict[str, int]
    trust_multipliers: dict[str, float]
    false_positives: dict[str, int]
    plagiarism_blocks: dict[str, int]
    sybil_class_sizes: dict[str, int]
    median_verify_latency_ms: float
    max_verify_latency_ms: float
    verification_count: int


def canonical_solution_json(solution: SolutionBundle) -> str:
    """Deterministic canonical JSON payload used in Hotkey-Salted Commit-Reveal."""
    payload = {
        "policy_id": solution.policy_id,
        "verdict": solution.verdict.upper(),
        "trace": canonicalize_trace(solution.counterexample_trace),
        "patch": canonicalize_patch(solution.minimal_patch),
    }
    return json.dumps(payload, sort_keys=True, separators=(",", ":"))


def compute_commit_hash(hotkey_ss58: str, round_nonce: str, solution: SolutionBundle) -> str:
    """Layer 1: H_i = SHA256(hotkey_ss58 || round_nonce || canonical_json(solution))."""
    preimage = f"{hotkey_ss58}||{round_nonce}||{canonical_solution_json(solution)}".encode("utf-8")
    return hashlib.sha256(preimage).hexdigest()


def verify_commit_reveal(
    hotkey_ss58: str,
    round_nonce: str,
    solution: SolutionBundle,
    commit_hash: str,
    committed_on_time: bool,
) -> bool:
    """Verify Hotkey-Salted Commit-Reveal integrity (exact match + on-time commit)."""
    if not committed_on_time or not commit_hash:
        return False
    expected = compute_commit_hash(hotkey_ss58, round_nonce, solution)
    return commit_hash == expected


def sybil_per_hotkey_multiplier(cluster_size: int, gamma: float = 1.5) -> float:
    """Layer 2: 1 / m^gamma superlinear decay per canonical equivalence class."""
    if cluster_size <= 0:
        return 0.0
    return 1.0 / (float(cluster_size) ** gamma)


def sybil_coalition_total_payout(cluster_size: int, gamma: float = 1.5) -> float:
    """Total payout across m cloned Sybil hotkeys: m * (1 / m^gamma) = m^(1 - gamma)."""
    if cluster_size <= 0:
        return 0.0
    return float(cluster_size) * sybil_per_hotkey_multiplier(cluster_size, gamma=gamma)


def canary_trust_multiplier(false_positives: int, slash_lambda: float = 1.8) -> float:
    """Layer 3: T_i = exp(-lambda * FP_i). With lambda=1.8, 1 FP slashes 83.47% (>80%)."""
    if false_positives <= 0:
        return 1.0
    return math.exp(-slash_lambda * float(false_positives))


def pareto_quality_score(
    trace_len: int,
    min_trace_len: int,
    edit_dist: int,
    min_edit_dist: int,
    alpha_trace: float = 2.0,
    alpha_edit: float = 2.5,
) -> float:
    """Smooth Pareto quality multiplier rewarding shortest trace & minimal AST edit."""
    if trace_len <= 0 or min_trace_len <= 0:
        return 0.0
    t_ratio = min(1.0, float(min_trace_len) / float(trace_len))
    e_ratio = min(1.0, float(max(1, min_edit_dist)) / float(max(1, edit_dist)))
    return (t_ratio ** alpha_trace) * (e_ratio ** alpha_edit)


def quantize_weights_u16(scores: Mapping[str, float]) -> dict[str, int]:
    """Layer 4: Exact Bittensor u16 (0..65535) weight quantization matching Subtensor emit parity.

    Matches Bittensor's max-normalized u16 scaling (`round(w / max_w * 65535)` when
    max_w > 0, else 0), preserving exact relative ordering and zero rounding drift
    on exact ratios.
    """
    if not scores:
        return {}
    cleaned = {k: max(0.0, float(v)) for k, v in scores.items()}
    max_val = max(cleaned.values(), default=0.0)
    if max_val <= 0.0:
        return {k: 0 for k in cleaned}
    return {
        k: min(U16_MAX, max(0, int(round((v / max_val) * U16_MAX))))
        for k, v in cleaned.items()
    }


def normalize_shares(scores: Mapping[str, float]) -> dict[str, float]:
    total = sum(max(0.0, float(v)) for v in scores.values())
    if total <= 0.0:
        return {k: 0.0 for k in scores}
    return {k: max(0.0, float(v)) / total for k, v in scores.items()}


def yuma_consensus_simulate(
    validator_stakes: Mapping[str, float],
    validator_weights: Mapping[str, Mapping[str, float]],
    kappa: float = 0.5,
) -> dict[str, float]:
    """Simulate Yuma Consensus kappa-clipped stake-weighted consensus & normalized emissions."""
    total_stake = sum(max(0.0, s) for s in validator_stakes.values())
    if total_stake <= 0.0:
        return {}
    norm_stakes = {v: max(0.0, s) / total_stake for v, s in validator_stakes.items()}

    miners = sorted({m for wmap in validator_weights.values() for m in wmap})
    # Normalize each validator's weight vector to sum to 1
    norm_w: dict[str, dict[str, float]] = {}
    for v, wmap in validator_weights.items():
        norm_w[v] = normalize_shares({m: wmap.get(m, 0.0) for m in miners})

    # Compute kappa-quantile consensus weight C_j per miner
    consensus: dict[str, float] = {}
    for m in miners:
        pairs = sorted(
            ((norm_w[v].get(m, 0.0), norm_stakes.get(v, 0.0)) for v in norm_stakes),
            key=lambda x: x[0],
            reverse=True,
        )
        cum_stake = 0.0
        c_j = 0.0
        for w_vj, s_v in pairs:
            cum_stake += s_v
            if cum_stake >= kappa:
                c_j = w_vj
                break
        consensus[m] = c_j

    # Clip each validator's weight at consensus C_j and aggregate stake-weighted ranks
    ranks: dict[str, float] = {m: 0.0 for m in miners}
    for v, s_v in norm_stakes.items():
        for m in miners:
            clipped = min(norm_w[v].get(m, 0.0), consensus[m])
            ranks[m] += s_v * clipped

    return normalize_shares(ranks)


def cosine_similarity(vec_a: Sequence[float], vec_b: Sequence[float]) -> float:
    if len(vec_a) != len(vec_b) or not vec_a:
        return 0.0
    dot = sum(a * b for a, b in zip(vec_a, vec_b))
    na = math.sqrt(sum(a * a for a in vec_a))
    nb = math.sqrt(sum(b * b for b in vec_b))
    if na <= 1e-12 or nb <= 1e-12:
        return 0.0
    return dot / (na * nb)


@dataclass(frozen=True)
class WeightCopyAuditResult:
    """Layer 4 validator weight-copying audit verdict."""

    validator_id: str
    delayed_peer_cosine: float
    private_canary_agreement: float
    suspicion_score: float
    flagged_weight_copier: bool


def audit_validator_weight_copy(
    validator_id: str,
    current_weights: Sequence[float],
    prior_peer_mean_weights: Sequence[float],
    private_canary_agreement: float,
    cosine_threshold: float = 0.92,
    canary_min_agreement: float = 0.70,
) -> WeightCopyAuditResult:
    """Detect lazy weight-copying validators via delayed cosine vs private canary agreement.

    A lazy validator that copies W_{-v}^(t-1) exhibits very high cosine similarity
    with prior-round peer weights while failing to align with newly injected
    validator-private canary traps in round t.
    """
    cos_sim = cosine_similarity(current_weights, prior_peer_mean_weights)
    canary_gap = max(0.0, 1.0 - max(0.0, min(1.0, private_canary_agreement)))
    suspicion = cos_sim * canary_gap
    flagged = (cos_sim >= cosine_threshold) and (private_canary_agreement < canary_min_agreement)
    return WeightCopyAuditResult(
        validator_id=validator_id,
        delayed_peer_cosine=cos_sim,
        private_canary_agreement=private_canary_agreement,
        suspicion_score=suspicion,
        flagged_weight_copier=flagged,
    )


def _median(vals: Sequence[float]) -> float:
    if not vals:
        return 0.0
    s = sorted(vals)
    n = len(s)
    mid = n // 2
    if n % 2 == 1:
        return s[mid]
    return 0.5 * (s[mid - 1] + s[mid])


class NaiveUnprotectedMechanism:
    """Day-0 Clean Baseline: rewards every valid solution equally with zero anti-collusion."""

    name: str = "NaiveUnprotectedBaseline"

    def score_round(
        self,
        policies: Sequence[Policy],
        submissions_by_policy: Mapping[str, Sequence[MinerSubmission]],
        round_nonce: str,
    ) -> RoundOutcome:
        _ = round_nonce
        all_miners = sorted(
            {sub.miner_id for subs in submissions_by_policy.values() for sub in subs}
        )
        raw_scores: dict[str, float] = {m: 0.0 for m in all_miners}
        false_positives: dict[str, int] = {m: 0 for m in all_miners}
        latencies: list[float] = []

        for policy in policies:
            for sub in submissions_by_policy.get(policy.policy_id, ()):
                rep = verify_solution(policy, sub.solution)
                latencies.append(rep.latency_ms)
                if rep.is_false_positive:
                    false_positives[sub.miner_id] += 1
                # Naive baseline ignores commit-reveal, ignores Sybil cloning, ignores Pareto quality,
                # and does not slash for UNSAT canary false positives!
                if rep.valid and not policy.expected_unsat:
                    raw_scores[sub.miner_id] += 1.0

        return RoundOutcome(
            mechanism_name=self.name,
            raw_scores=raw_scores,
            emission_shares=normalize_shares(raw_scores),
            u16_weights=quantize_weights_u16(raw_scores),
            trust_multipliers={m: 1.0 for m in all_miners},
            false_positives=false_positives,
            plagiarism_blocks={m: 0 for m in all_miners},
            sybil_class_sizes={},
            median_verify_latency_ms=_median(latencies),
            max_verify_latency_ms=max(latencies, default=0.0),
            verification_count=len(latencies),
        )


@dataclass
class AxiomGuardMechanism:
    """4-Layer Anti-Collusion Incentive Mechanism for AxiomGuard Subnet."""

    sybil_gamma: float = 1.5
    canary_slash_lambda: float = 1.8
    alpha_trace: float = 2.0
    alpha_edit: float = 2.5
    enable_commit_reveal: bool = True
    enable_sybil_splitting: bool = True
    enable_canary_slashing: bool = True
    name: str = field(default="AxiomGuard4Layer")

    def score_round(
        self,
        policies: Sequence[Policy],
        submissions_by_policy: Mapping[str, Sequence[MinerSubmission]],
        round_nonce: str,
    ) -> RoundOutcome:
        all_miners = sorted(
            {sub.miner_id for subs in submissions_by_policy.values() for sub in subs}
        )
        base_points: dict[str, float] = {m: 0.0 for m in all_miners}
        false_positives: dict[str, int] = {m: 0 for m in all_miners}
        plagiarism_blocks: dict[str, int] = {m: 0 for m in all_miners}
        sybil_class_sizes: dict[str, int] = {}
        latencies: list[float] = []

        for policy in policies:
            subs = submissions_by_policy.get(policy.policy_id, ())
            valid_entries: list[tuple[MinerSubmission, VerificationReport]] = []
            seen_hotkeys: set[str] = set()

            for sub in subs:
                # P1-2: Deduplicate submissions by hotkey_ss58 per policy so one hotkey
                # cannot submit multiple entries in the same round.
                if sub.hotkey_ss58 in seen_hotkeys:
                    false_positives[sub.miner_id] += 1
                    continue
                seen_hotkeys.add(sub.hotkey_ss58)

                # Layer 1: Hotkey-Salted Commit-Reveal gate
                if self.enable_commit_reveal:
                    try:
                        ok_commit = verify_commit_reveal(
                            hotkey_ss58=sub.hotkey_ss58,
                            round_nonce=round_nonce,
                            solution=sub.solution,
                            commit_hash=sub.commit_hash,
                            committed_on_time=sub.committed_on_time,
                        )
                    except (ValueError, TypeError, KeyError, AttributeError):
                        ok_commit = False
                    if not ok_commit:
                        plagiarism_blocks[sub.miner_id] += 1
                        continue

                rep = verify_solution(policy, sub.solution)
                latencies.append(rep.latency_ms)

                if rep.is_false_positive:
                    false_positives[sub.miner_id] += 1
                    continue

                if rep.valid and not policy.expected_unsat:
                    valid_entries.append((sub, rep))

            if not valid_entries:
                continue

            # Pareto frontier across valid solutions on this policy
            min_trace_len = min(max(1, rep.canonical_trace_length) for _, rep in valid_entries)
            min_edit_dist = min(max(1, rep.edit_distance) for _, rep in valid_entries)

            # Layer 2: Canonical equivalence-class cluster counts
            class_counts = Counter(rep.canonical_id for _, rep in valid_entries)
            for cid, cnt in class_counts.items():
                if cnt > 1:
                    sybil_class_sizes[f"{policy.policy_id}:{cid[:10]}"] = cnt

            for sub, rep in valid_entries:
                quality = pareto_quality_score(
                    trace_len=max(1, rep.canonical_trace_length),
                    min_trace_len=min_trace_len,
                    edit_dist=max(1, rep.edit_distance),
                    min_edit_dist=min_edit_dist,
                    alpha_trace=self.alpha_trace,
                    alpha_edit=self.alpha_edit,
                )
                m = class_counts[rep.canonical_id]
                sybil_mult = (
                    sybil_per_hotkey_multiplier(m, gamma=self.sybil_gamma)
                    if self.enable_sybil_splitting
                    else 1.0
                )
                base_points[sub.miner_id] += quality * sybil_mult

        # Layer 3: Hidden Canary Exponential Trust Slashing
        trust_multipliers: dict[str, float] = {}
        final_scores: dict[str, float] = {}
        for m in all_miners:
            t_mult = (
                canary_trust_multiplier(false_positives[m], slash_lambda=self.canary_slash_lambda)
                if self.enable_canary_slashing
                else 1.0
            )
            trust_multipliers[m] = t_mult
            final_scores[m] = base_points[m] * t_mult

        return RoundOutcome(
            mechanism_name=self.name,
            raw_scores=final_scores,
            emission_shares=normalize_shares(final_scores),
            u16_weights=quantize_weights_u16(final_scores),
            trust_multipliers=trust_multipliers,
            false_positives=false_positives,
            plagiarism_blocks=plagiarism_blocks,
            sybil_class_sizes=sybil_class_sizes,
            median_verify_latency_ms=_median(latencies),
            max_verify_latency_ms=max(latencies, default=0.0),
            verification_count=len(latencies),
        )
