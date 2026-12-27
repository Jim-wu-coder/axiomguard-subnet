#!/usr/bin/env python3
"""Validator UID 0 Weight-Refresh & Per-UID Activity-Cutoff Monitor.

Honest scope (Bittensor Subtensor semantics):
- Calling set_weights signed by Validator UID 0 ONLY updates LastUpdate[netuid][0]
  and refreshes on-chain Weights[netuid, 0]. It does NOT refresh LastUpdate for
  miner UIDs 1, 2, or 3 (Subtensor checks each UID's LastUpdate independently
  against activity_cutoff during epoch evaluation).
- This utility:
  1. Verifies exact 4-UID hotkey mapping (validator + miner_honest + miner_heuristic
     + miner_adversary) — fails non-zero if any expected UID is missing.
  2. Monitors per-UID LastUpdate age vs activity_cutoff and validator_permit,
     emitting explicit stale_warning alerts before cutoff.
  3. In --dry-run mode, verifies plan_ok, exact 4-UID mapping, active lifecycle,
     and non-stale validator state — failing non-zero if ANY check fails.
  4. In live mode, executes SetWeights (raw_u16=False) and immediately re-reads
     lifecycle_state, active vector, and raw SubtensorModule.Weights[netuid, 0],
     failing non-zero if post-read chain state disagrees with submitted weights.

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


def verify_exact_4_uid_mapping(
    hk_to_uid: Mapping[str, int],
    hotkeys_ss58: Mapping[str, str],
) -> tuple[bool, dict[str, int], list[str]]:
    """Require exact 4-role hotkey mapping (validator + 3 distinct miner UIDs)."""
    role_uids: dict[str, int] = {}
    errors: list[str] = []
    for role in HOTKEY_ROLES:
        addr = hotkeys_ss58.get(role, "")
        uid = hk_to_uid.get(addr)
        if uid is None:
            errors.append(f"Missing expected hotkey for role {role!r} ({addr})")
        else:
            role_uids[role] = int(uid)
    if len(set(role_uids.values())) != len(HOTKEY_ROLES):
        errors.append(f"Expected 4 distinct UIDs for {HOTKEY_ROLES}, got {role_uids}")
    return len(errors) == 0, role_uids, errors


def compute_live_uid_scores(
    hk_to_uid: Mapping[str, int],
    hotkeys_ss58: Mapping[str, str],
) -> dict[int, float]:
    """Run deterministic PoC AxiomGuardMechanism scoring round and map scores to exact 3 miner UIDs."""
    mapping_ok, role_uids, map_errors = verify_exact_4_uid_mapping(hk_to_uid, hotkeys_ss58)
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
) -> dict[str, Any]:
    """Strictly evaluate dry-run or live post-read state (zero false-green exits)."""
    errors: list[str] = list(mapping_errors)
    warnings: list[str] = []

    lifecycle_ok = is_lifecycle_active(summary.get("lifecycle_state"))
    if not lifecycle_ok:
        errors.append(f"Subnet lifecycle not active: {summary.get('lifecycle_state')!r}")

    uid_count = int(summary.get("uid_count", 0))
    active_count = int(summary.get("active_uid_count", 0))
    if uid_count < 4:
        errors.append(f"uid_count < 4 (got {uid_count})")
    if active_count < 4:
        errors.append(f"active_uid_count < 4 (got {active_count})")

    stale_uids = list(summary.get("stale_uids") or [])
    approaching_uids = list(summary.get("approaching_cutoff_uids") or [])
    stale_alert = len(stale_uids) > 0
    if stale_uids:
        errors.append(
            f"Stale UIDs exceeded activity_cutoff ({summary.get('activity_cutoff')} blocks): {stale_uids}"
        )
    if approaching_uids:
        warnings.append(
            f"UIDs approaching activity_cutoff ({summary.get('activity_cutoff')} blocks): {approaching_uids}. "
            "Note: validator set_weights only refreshes Validator UID 0; miner UIDs require their own activity."
        )

    val_permits = list(summary.get("validator_permit") or [])
    if validator_uid < len(val_permits) and not val_permits[validator_uid]:
        warnings.append(
            f"Validator UID {validator_uid} validator_permit=False (pre_first_epoch={summary.get('pre_first_epoch')})."
        )

    if dry_run:
        plan_ok = bool(weight_submission.get("plan_ok", False))
        if not plan_ok:
            errors.append(
                f"SetWeights dry-run plan_ok is False (violations={weight_submission.get('violations')}, "
                f"warnings={weight_submission.get('warnings')})"
            )
    else:
        if not bool(weight_submission.get("success", False)):
            errors.append(f"SetWeights extrinsic failed: {weight_submission.get('message')}")
        # Post-read verification of raw Weights[netuid, validator_uid]
        raw_row = summary.get("raw_uid0_weights")
        expected_pairs = [[int(u), int(w)] for u, w in zip(expected_uids, expected_u16_weights)]
        if raw_row is None:
            errors.append("Post-read failed: raw_uid0_weights unavailable from SubtensorModule.Weights")
        elif sorted(raw_row) != sorted(expected_pairs):
            errors.append(f"Post-read raw_uid0_weights mismatch: on-chain={raw_row} vs submitted={expected_pairs}")

    return {
        "ok": len(errors) == 0,
        "mapping_ok": mapping_ok,
        "lifecycle_ok": lifecycle_ok,
        "stale_alert": stale_alert,
        "stale_warning": len(approaching_uids) > 0 or stale_alert,
        "errors": errors,
        "warnings": warnings,
    }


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
        hk_list = list(mg.get("hotkeys", []) if isinstance(mg, dict) else [])
        hk_to_uid = {addr: idx for idx, addr in enumerate(hk_list)}
    finally:
        st.close()

    mapping_ok, role_uids, map_errors = verify_exact_4_uid_mapping(hk_to_uid, pub["hotkeys_ss58"])
    if not mapping_ok:
        return {
            "ok": False,
            "timestamp_utc": datetime.datetime.now(datetime.timezone.utc).isoformat(),
            "netuid": netuid,
            "dry_run": dry_run,
            "scope_note": "Refreshes Validator UID 0 weight freshness & monitors per-UID LastUpdate age vs activity_cutoff.",
            "errors": map_errors,
            "warnings": [],
        }

    uid_scores = compute_live_uid_scores(hk_to_uid, pub["hotkeys_ss58"])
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
        raw_row_0 = None
        try:
            raw_q = st2.query(("SubtensorModule", "Weights"), [netuid, role_uids["validator"]])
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
        validator_uid=role_uids["validator"],
    )

    return {
        "ok": eval_out["ok"],
        "timestamp_utc": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "netuid": netuid,
        "dry_run": dry_run,
        "scope_note": (
            "Refreshes Validator UID 0 LastUpdate & on-chain Weights[netuid, 0], and audits per-UID "
            "LastUpdate age vs activity_cutoff. Does NOT refresh miner UIDs 1/2/3."
        ),
        "role_uids": role_uids,
        "uid_scores": uid_scores,
        "weight_submission": res,
        "subnet_summary": summary,
        "stale_warning": eval_out["stale_warning"],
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
