#!/usr/bin/env python3
"""Validator UID 0 Weight-Refresh & Subtensor Yuma Activity-Cutoff Monitor.

Honest scope (Bittensor Subtensor `pallets/subtensor/src/epoch/run_epoch.rs` semantics):
- Calling set_weights signed by Validator UID 0 ONLY updates LastUpdate[netuid][0]
  and refreshes on-chain Weights[netuid, 0]. Miners do not call set_weights, so after
  activity_cutoff (5,000 blocks, ~16.67h) Subtensor naturally sets active[miner] = False
  while continuing to distribute live Yuma incentives & emissions as long as Validator UID 0
  remains active with validator_permit[0] == True.
- Strict 4-UID Operator Identity Contract (pinned to NetUID 801 deployment):
  - Requires exact metagraph size len(hotkeys) == 4 (rejects missing or extra UIDs).
  - Pins exact role-to-UID order:
      UID 0 = validator, UID 1 = miner_honest, UID 2 = miner_heuristic, UID 3 = miner_adversary
    (rejects swapped roles such as H,V,G,A on BOTH pre-write AND post-read metagraphs!).
  - Verifies Validator UID 0 is active (active_vector[0] is True, active_uid_count >= 1),
    holds validator_permit[0] == True post-epoch, and live Yuma miner incentives obey
    strict ranking incentives[1] > incentives[2] > incentives[3] > 0.
  - Scopes stale_alert and stale_warning strictly to Validator UID 0 (and any permitted
    validators), surfacing miner_past_cutoff_uids transparently without false alerts.
  - In --dry-run mode, fails non-zero if plan_ok is False or ANY identity/lifecycle/validator check fails.
  - In live mode, executes SetWeights (raw_u16=False) and re-reads metagraph role identities,
    lifecycle_state, validator activity/permit, Yuma incentives, and raw SubtensorModule.Weights[netuid, 0],
    failing non-zero on any mismatch.

Usage:
  ../.venv/bin/python scripts/keepalive_weights.py --netuid 801 [--dry-run]
"""

from __future__ import annotations

import argparse
import datetime
import json
import sys
from pathlib import Path
from typing import Any, Mapping, Sequence

REPO_ROOT = Path(__file__).resolve().parent.parent
WORKSPACE_ROOT = REPO_ROOT.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

import bittensor as bt

from axiomguard.testnet_runner import (
    DEFAULT_TESTNET_ENDPOINT,
    is_lifecycle_active,
    parse_metagraph_summary,
    submit_validator_weights,
)
from scripts.deploy_and_activate import DEFAULT_WALLET_DIR, HOTKEY_ROLES, load_public_wallet_addresses
from scripts.run_matched_acceptance import run_suite

MINER_ROLES = ("miner_honest", "miner_heuristic", "miner_adversary")
EXPECTED_ROLE_UIDS: dict[str, int] = {
    "validator": 0,
    "miner_honest": 1,
    "miner_heuristic": 2,
    "miner_adversary": 3,
}


def verify_exact_4_uid_mapping(
    hk_to_uid: Mapping[str, int],
    hotkeys_ss58: Mapping[str, str],
    *,
    expected_role_uids: Mapping[str, int] = EXPECTED_ROLE_UIDS,
    total_metagraph_uids: int | None = None,
) -> tuple[bool, dict[str, int], list[str]]:
    """Enforce exact 4-UID deployment contract: exact 4 UIDs in pinned 0/1/2/3 role order."""
    role_uids: dict[str, int] = {}
    errors: list[str] = []

    expected_count = len(HOTKEY_ROLES)
    observed_count = int(total_metagraph_uids) if total_metagraph_uids is not None else len(hk_to_uid)
    if observed_count != expected_count:
        errors.append(
            f"Exact 4-UID contract violated: metagraph has {observed_count} UIDs (expected exactly {expected_count})"
        )
    if len(hk_to_uid) != expected_count:
        errors.append(
            f"Exact 4-UID contract violated: unique hotkey mapping has {len(hk_to_uid)} entries (expected {expected_count})"
        )

    for role in HOTKEY_ROLES:
        addr = hotkeys_ss58.get(role, "")
        expected_uid = int(expected_role_uids[role])
        if not addr:
            errors.append(f"Missing public address configuration for role {role!r}")
            continue
        uid = hk_to_uid.get(addr)
        if uid is None:
            errors.append(f"Missing expected hotkey for role {role!r} ({addr})")
        else:
            uid_int = int(uid)
            role_uids[role] = uid_int
            if uid_int != expected_uid:
                errors.append(
                    f"Role-to-UID mismatch for {role!r}: expected UID {expected_uid}, found UID {uid_int} ({addr})"
                )

    if len(role_uids) == expected_count and set(role_uids.values()) != set(expected_role_uids.values()):
        errors.append(f"Role UID set mismatch: got {role_uids}, expected {dict(expected_role_uids)}")

    return len(errors) == 0, role_uids, errors


def compute_live_uid_scores(
    hk_to_uid: Mapping[str, int],
    hotkeys_ss58: Mapping[str, str],
    *,
    total_metagraph_uids: int | None = None,
) -> dict[int, float]:
    """Run deterministic PoC AxiomGuardMechanism scoring round and map scores to pinned miner UIDs 1/2/3."""
    mapping_ok, role_uids, map_errors = verify_exact_4_uid_mapping(
        hk_to_uid, hotkeys_ss58, total_metagraph_uids=total_metagraph_uids
    )
    if not mapping_ok:
        raise RuntimeError(f"Exact 4-UID mapping failed: {'; '.join(map_errors)}")

    suite_res = run_suite()
    ag = suite_res["axiomguard_candidate"]
    role_score_map = {
        "miner_honest": float(ag["honest_share_pct"]) / 100.0,
        "miner_heuristic": float(ag["heuristic_share_pct"]) / 100.0,
        "miner_adversary": max(0.0007, float(ag["canary_spammer_share_pct"]) / 100.0),
    }
    return {role_uids[role]: score for role, score in role_score_map.items()}


def evaluate_keepalive_outcome(
    *,
    dry_run: bool,
    mapping_ok: bool,
    mapping_errors: Sequence[str],
    weight_submission: Mapping[str, Any],
    summary: Mapping[str, Any],
    expected_uids: Sequence[int],
    expected_u16_weights: Sequence[int],
    validator_uid: int = 0,
    post_mapping_ok: bool | None = None,
    post_mapping_errors: Sequence[str] = (),
) -> dict[str, Any]:
    """Strictly evaluate dry-run or live post-read state (zero false-green exits)."""
    errors: list[str] = list(mapping_errors)
    if post_mapping_ok is False:
        errors.extend(post_mapping_errors or ["Post-read metagraph failed exact 4-UID role-to-UID check"])
    elif post_mapping_errors:
        errors.extend(post_mapping_errors)
    warnings: list[str] = []

    if validator_uid != EXPECTED_ROLE_UIDS["validator"]:
        errors.append(
            f"Validator UID mismatch: expected pinned UID {EXPECTED_ROLE_UIDS['validator']}, got {validator_uid}"
        )

    lifecycle_ok = is_lifecycle_active(summary.get("lifecycle_state"))
    if not lifecycle_ok:
        errors.append(f"Subnet lifecycle not active: {summary.get('lifecycle_state')!r}")

    uid_count = int(summary.get("uid_count", 0))
    active_count = int(summary.get("active_uid_count", 0))
    if uid_count != 4:
        errors.append(f"Exact 4-UID contract violated on post-read: uid_count={uid_count} (expected exactly 4)")
    if active_count < 1:
        errors.append(f"Validator activity check failed on post-read: active_uid_count={active_count} (expected >= 1)")

    active_vec_raw = summary.get("active_vector")
    active_vector = (
        [bool(a) for a in active_vec_raw]
        if isinstance(active_vec_raw, (list, tuple))
        else []
    )
    if len(active_vector) != 4:
        errors.append(
            f"Exact 4-UID contract violated on post-read: active_vector has length {len(active_vector)} (expected 4)"
        )
    else:
        derived_active_count = sum(1 for a in active_vector if a)
        if derived_active_count != active_count:
            errors.append(
                f"active_uid_count mismatch on post-read: summary={active_count} vs "
                f"active_vector={derived_active_count}"
            )
        if validator_uid < 0 or validator_uid >= len(active_vector) or not active_vector[validator_uid]:
            errors.append(
                f"Validator UID {validator_uid} is inactive on post-read (active_vector={active_vector})"
            )

    val_permits_raw = summary.get("validator_permit")
    val_permits = (
        [bool(p) for p in val_permits_raw]
        if isinstance(val_permits_raw, (list, tuple))
        else []
    )
    if len(val_permits) != 4:
        errors.append(
            f"Exact 4-UID contract violated on post-read: validator_permit has length {len(val_permits)} (expected 4)"
        )
    elif not summary.get("pre_first_epoch"):
        if validator_uid < 0 or validator_uid >= len(val_permits) or not val_permits[validator_uid]:
            errors.append(
                f"Validator UID {validator_uid} lacks validator_permit on post-read "
                f"(validator_permit={val_permits})"
            )
    elif 0 <= validator_uid < len(val_permits) and not val_permits[validator_uid]:
        warnings.append(
            f"Validator UID {validator_uid} validator_permit=False (pre_first_epoch={summary.get('pre_first_epoch')})."
        )

    last_update_raw = summary.get("last_update")
    last_update = (
        [int(u) for u in last_update_raw]
        if isinstance(last_update_raw, (list, tuple))
        else []
    )
    if len(last_update) != 4:
        errors.append(
            f"Exact 4-UID contract violated on post-read: last_update has length {len(last_update)} (expected 4)"
        )

    per_uid_ages_raw = summary.get("per_uid_update_age_blocks")
    per_uid_ages = (
        [int(a) for a in per_uid_ages_raw]
        if isinstance(per_uid_ages_raw, (list, tuple))
        else []
    )
    if len(per_uid_ages) != 4:
        errors.append(
            "Exact 4-UID contract violated on post-read: per_uid_update_age_blocks has length "
            f"{len(per_uid_ages)} (expected 4)"
        )

    raw_cutoff = summary.get("activity_cutoff")
    activity_cutoff = 0 if raw_cutoff is None else int(raw_cutoff)
    if activity_cutoff <= 0:
        errors.append(f"Invalid activity_cutoff on post-read: {activity_cutoff} (expected > 0)")

    permitted_validators = {u for u, p in enumerate(val_permits) if p}
    explicit_stale = [int(u) for u in (summary.get("stale_uids") or [])]
    explicit_approaching = [int(u) for u in (summary.get("approaching_cutoff_uids") or [])]

    derived_stale: list[int] = []
    derived_approaching: list[int] = []
    if len(per_uid_ages) == 4 and activity_cutoff > 0:
        derived_stale = [u for u, age in enumerate(per_uid_ages) if age >= activity_cutoff]
        derived_approaching = [
            u
            for u, age in enumerate(per_uid_ages)
            if age >= int(activity_cutoff * 0.75) and age < activity_cutoff
        ]

    all_stale = sorted(set(derived_stale) | set(explicit_stale))
    all_approaching = sorted((set(derived_approaching) | set(explicit_approaching)) - set(all_stale))

    val_stale = [u for u in all_stale if u == validator_uid or u in permitted_validators]
    val_approaching = [u for u in all_approaching if u == validator_uid or u in permitted_validators]
    miner_past_cutoff_uids = [
        u for u in all_stale if u != validator_uid and u not in permitted_validators
    ]

    stale_alert = len(val_stale) > 0
    stale_warning = len(val_approaching) > 0 or stale_alert
    if val_stale:
        errors.append(
            f"Validator UID(s) exceeded activity_cutoff ({activity_cutoff} blocks): {val_stale}"
        )
    if val_approaching:
        warnings.append(
            f"Validator UID(s) approaching activity_cutoff ({activity_cutoff} blocks): "
            f"{val_approaching}"
        )

    incentives_raw = summary.get("incentives")
    incentives = (
        [int(v) for v in incentives_raw]
        if isinstance(incentives_raw, (list, tuple))
        else []
    )
    if not summary.get("pre_first_epoch"):
        if len(incentives) != 4:
            errors.append(
                f"Exact 4-UID contract violated on post-read: incentives has length {len(incentives)} "
                f"(expected 4, incentives={incentives})"
            )
        elif not (incentives[1] > incentives[2] > incentives[3] > 0):
            errors.append(
                "Live Yuma miner incentive ordering violated on post-read: "
                f"expected incentives[1] > incentives[2] > incentives[3] > 0, got {incentives}"
            )

    if dry_run:
        plan_ok = bool(weight_submission.get("plan_ok", False))
        if not plan_ok:
            errors.append(
                f"SetWeights dry-run plan_ok is False (violations={weight_submission.get('violations')}, "
                f"warnings={weight_submission.get('warnings')}, error={weight_submission.get('error')})"
            )
    else:
        if not bool(weight_submission.get("success", False)):
            errors.append(f"SetWeights extrinsic failed: {weight_submission.get('message')}")
        raw_row = summary.get("raw_uid0_weights")
        expected_pairs = [[int(u), int(w)] for u, w in zip(expected_uids, expected_u16_weights)]
        if raw_row is None:
            errors.append("Post-read failed: raw_uid0_weights unavailable from SubtensorModule.Weights")
        elif sorted(raw_row) != sorted(expected_pairs):
            errors.append(f"Post-read raw_uid0_weights mismatch: on-chain={raw_row} vs submitted={expected_pairs}")

    effective_mapping_ok = bool(mapping_ok and (post_mapping_ok is not False))
    return {
        "ok": len(errors) == 0,
        "mapping_ok": effective_mapping_ok,
        "post_mapping_ok": post_mapping_ok if post_mapping_ok is not None else mapping_ok,
        "lifecycle_ok": lifecycle_ok,
        "stale_alert": stale_alert,
        "stale_warning": stale_warning,
        "miner_past_cutoff_uids": miner_past_cutoff_uids,
        "errors": errors,
        "warnings": warnings,
    }


def _extract_hotkey_map(mg: Any) -> tuple[dict[str, int], int]:
    hk_list = list(mg.get("hotkeys", []) if isinstance(mg, Mapping) else [])
    return {str(addr): idx for idx, addr in enumerate(hk_list)}, len(hk_list)


def run_keepalive(
    netuid: int,
    *,
    endpoint: str = DEFAULT_TESTNET_ENDPOINT,
    wallet_dir: Path = DEFAULT_WALLET_DIR,
    wallet_name: str = "axiomguard_owner",
    dry_run: bool = False,
) -> dict[str, Any]:
    pub = load_public_wallet_addresses(wallet_dir, wallet_name)
    val_wallet = bt.Wallet(name=wallet_name, hotkey="validator", path=str(wallet_dir))

    st = bt.Subtensor(endpoint)
    try:
        mg = st.read("metagraph", netuid=netuid)
        hk_to_uid, pre_total = _extract_hotkey_map(mg)
    finally:
        st.close()

    mapping_ok, role_uids, map_errors = verify_exact_4_uid_mapping(
        hk_to_uid, pub["hotkeys_ss58"], total_metagraph_uids=pre_total
    )
    if not mapping_ok:
        return {
            "ok": False,
            "timestamp_utc": datetime.datetime.now(datetime.timezone.utc).isoformat(),
            "netuid": netuid,
            "dry_run": dry_run,
            "scope_note": (
                "Refreshes Validator UID 0 weight freshness & audits Validator UID 0 activity_cutoff "
                "and live Yuma miner incentives."
            ),
            "role_uids": role_uids,
            "miner_past_cutoff_uids": [],
            "stale_warning": False,
            "stale_alert": False,
            "errors": map_errors,
            "warnings": [],
        }

    uid_scores = compute_live_uid_scores(hk_to_uid, pub["hotkeys_ss58"], total_metagraph_uids=pre_total)
    try:
        res = submit_validator_weights(
            netuid=netuid,
            uid_scores=uid_scores,
            wallet=val_wallet,
            endpoint=endpoint,
            use_commit_reveal=False,
            dry_run=dry_run,
        )
    except Exception as exc:
        res = {
            "executed": False,
            "dry_run": dry_run,
            "netuid": netuid,
            "uids": list(uid_scores.keys()),
            "u16_weights": [],
            "plan_ok": False,
            "success": False,
            "error": str(exc),
        }

    st2 = bt.Subtensor(endpoint)
    try:
        blk = int(st2.block)
        mg2 = st2.read("metagraph", netuid=netuid)
        state2 = st2.read("subnet_state", netuid=netuid)
        weights2 = st2.read("weights", netuid=netuid, mechid=0)
        hk_to_uid_post, post_total = _extract_hotkey_map(mg2)
        post_mapping_ok, post_role_uids, post_map_errors = verify_exact_4_uid_mapping(
            hk_to_uid_post, pub["hotkeys_ss58"], total_metagraph_uids=post_total
        )
        raw_row_0 = None
        if post_mapping_ok:
            try:
                raw_q = st2.query(
                    ("SubtensorModule", "Weights"),
                    [netuid, post_role_uids["validator"]],
                )
                if isinstance(raw_q, Sequence):
                    raw_row_0 = [(int(pair[0]), int(pair[1])) for pair in raw_q]
            except Exception:
                raw_row_0 = None
        summary = parse_metagraph_summary(
            mg2,
            state2,
            weights2,
            netuid,
            current_block=blk,
            raw_uid0_weights=raw_row_0,
        )
    finally:
        st2.close()

    eval_out = evaluate_keepalive_outcome(
        dry_run=dry_run,
        mapping_ok=mapping_ok,
        mapping_errors=map_errors,
        weight_submission=res,
        summary=summary,
        expected_uids=res.get("uids", []),
        expected_u16_weights=res.get("u16_weights", []),
        validator_uid=post_role_uids.get("validator", -1) if post_mapping_ok else role_uids["validator"],
        post_mapping_ok=post_mapping_ok,
        post_mapping_errors=[f"Post-read identity check failed: {e}" for e in post_map_errors],
    )

    return {
        "ok": eval_out["ok"],
        "timestamp_utc": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "netuid": netuid,
        "dry_run": dry_run,
        "scope_note": (
            "Refreshes Validator UID 0 LastUpdate & on-chain Weights[netuid, 0], audits Validator UID 0 "
            "activity_cutoff/permit and live Yuma miner incentive ranking. Miners do not call set_weights "
            "and continue earning live Yuma incentives post-cutoff per Subtensor run_epoch.rs."
        ),
        "role_uids": role_uids,
        "post_role_uids": post_role_uids,
        "uid_scores": uid_scores,
        "weight_submission": res,
        "subnet_summary": summary,
        "miner_past_cutoff_uids": eval_out["miner_past_cutoff_uids"],
        "stale_warning": eval_out["stale_warning"],
        "stale_alert": eval_out["stale_alert"],
        "errors": eval_out["errors"],
        "warnings": eval_out["warnings"],
    }


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Validator UID 0 weight-refresh & per-UID activity_cutoff monitor."
    )
    parser.add_argument("--netuid", type=int, required=True, help="Live Testnet NetUID.")
    parser.add_argument("--endpoint", default=DEFAULT_TESTNET_ENDPOINT)
    parser.add_argument("--wallet-dir", type=Path, default=DEFAULT_WALLET_DIR)
    parser.add_argument("--wallet-name", default="axiomguard_owner")
    parser.add_argument("--dry-run", action="store_true", help="Plan and audit without submitting extrinsic.")
    args = parser.parse_args()

    out = run_keepalive(
        netuid=args.netuid,
        endpoint=args.endpoint,
        wallet_dir=args.wallet_dir,
        wallet_name=args.wallet_name,
        dry_run=args.dry_run,
    )
    print(json.dumps(out, indent=2))
    return 0 if out["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
