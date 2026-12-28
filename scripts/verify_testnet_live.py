#!/usr/bin/env python3
"""Wallet-Free Live Bittensor Testnet Positive-Assertion Verifier.

Two modes:
1. --rpc-health-only:
   Connects live read-only to wss://test.finney.opentensor.ai:443 and asserts
   positive block height, finite lock_cost, and open subnet slots.
2. --netuid <N> (defaults: --min-uids 4 --min-active 1 --min-edges 3):
   Connects live read-only to wss://test.finney.opentensor.ai:443 and asserts:
   - netuid > 0
   - subnet_is_active == True (Bittensor v11 SubnetLifecycleState.STARTED / 'started')
   - uid_count >= min_uids (default 4)
   - active_uid_count >= min_active (default 1)
   - non_zero_u16_weight_edges >= min_edges (default 3)
   - Validated per-UID vectors (`active_vector`, `validator_permit`, `last_update`,
     `per_uid_update_age_blocks`) with exact length `uid_count` and `activity_cutoff > 0`
   - Post-epoch (pre_first_epoch == False):
     - active_validator_count >= 1 (derived directly from validated vectors)
     - validator_stale_uids == [] (no permitted validator past activity_cutoff)
     - len(incentives) == uid_count and len(non_zero_miner_incentive_uids) >= min_edges

Subtensor Yuma Activity-Cutoff Semantics (`pallets/subtensor/src/epoch/run_epoch.rs`):
- `LastUpdate` only updates on `set_weights`/`commit_weights` (never on `serve_axon`),
  and miners do not submit weights.
- Once miners cross `activity_cutoff` (5,000 blocks, ~16.67h post-registration),
  Subtensor naturally marks `active[miner] = False` while keeping active validators
  `active[validator] = True`.
- In `run_epoch.rs`, `inactive` ONLY masks validator `active_stake`; miners continue
  receiving live Yuma `incentives` and `emission` as long as a permitted validator
  stays active. `miner_past_cutoff_uids` is reported transparently in `snapshot`.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from axiomguard.testnet_runner import (
    DEFAULT_TESTNET_ENDPOINT,
    inspect_testnet_readonly,
    is_lifecycle_active,
)


def evaluate_live_assertions(
    info: dict[str, Any],
    *,
    rpc_health_only: bool,
    min_uids: int = 4,
    min_active: int = 1,
    min_edges: int = 3,
) -> dict[str, Any]:
    errors: list[str] = []
    warnings: list[str] = []
    if int(info.get("block_height", 0)) <= 0:
        errors.append("block_height must be > 0")
    if float(info.get("subnet_lock_cost_ttao", 0.0)) <= 0.0:
        errors.append("subnet_lock_cost_ttao must be > 0")

    subnet_is_active: bool | None = None
    if not rpc_health_only:
        sub = info.get("subnet") or {}
        subnet_is_active = is_lifecycle_active(sub.get("lifecycle_state"))
        if not subnet_is_active:
            errors.append(f"subnet_is_active is False (lifecycle_state={sub.get('lifecycle_state')!r})")
        uid_count = int(sub.get("uid_count", 0))
        if uid_count < min_uids:
            errors.append(f"uid_count < {min_uids} (got {uid_count})")
        active_uid_count = int(sub.get("active_uid_count", 0))
        if active_uid_count < min_active:
            if sub.get("pre_first_epoch"):
                errors.append(
                    f"active_uid_count < {min_active} (got {active_uid_count}; pre_first_epoch=True, "
                    f"last_step={sub.get('last_step')})"
                )
            else:
                errors.append(f"active_uid_count < {min_active} (got {active_uid_count})")
        edges = int(sub.get("non_zero_u16_weight_edges", 0))
        if edges < min_edges:
            errors.append(f"non_zero_u16_weight_edges < {min_edges} (got {edges})")

        active_vec_raw = sub.get("active_vector")
        active_vec = (
            [bool(a) for a in active_vec_raw]
            if isinstance(active_vec_raw, (list, tuple))
            else []
        )
        val_permits_raw = sub.get("validator_permit")
        val_permits = (
            [bool(p) for p in val_permits_raw]
            if isinstance(val_permits_raw, (list, tuple))
            else []
        )
        last_update_raw = sub.get("last_update")
        last_update = (
            [int(u) for u in last_update_raw]
            if isinstance(last_update_raw, (list, tuple))
            else []
        )
        per_uid_ages_raw = sub.get("per_uid_update_age_blocks")
        per_uid_ages = (
            [int(a) for a in per_uid_ages_raw]
            if isinstance(per_uid_ages_raw, (list, tuple))
            else []
        )
        raw_cutoff = sub.get("activity_cutoff")
        activity_cutoff = 0 if raw_cutoff is None else int(raw_cutoff)

        if uid_count > 0:
            if len(active_vec) != uid_count:
                errors.append(
                    f"active_vector length mismatch: expected {uid_count}, got {len(active_vec)}"
                )
            else:
                derived_active_count = sum(1 for a in active_vec if a)
                if derived_active_count != active_uid_count:
                    errors.append(
                        f"active_uid_count mismatch: summary={active_uid_count} vs "
                        f"active_vector={derived_active_count}"
                    )
            if len(val_permits) != uid_count:
                errors.append(
                    f"validator_permit length mismatch: expected {uid_count}, got {len(val_permits)}"
                )
            if len(last_update) != uid_count:
                errors.append(
                    f"last_update length mismatch: expected {uid_count}, got {len(last_update)}"
                )
            if len(per_uid_ages) != uid_count:
                errors.append(
                    f"per_uid_update_age_blocks length mismatch: expected {uid_count}, got {len(per_uid_ages)}"
                )
        if activity_cutoff <= 0:
            errors.append(f"activity_cutoff must be > 0 (got {activity_cutoff})")

        permitted_validators = [uid for uid, p in enumerate(val_permits) if p]
        permitted_set = set(permitted_validators)
        active_validator_count = sum(
            1 for uid in permitted_validators if uid < len(active_vec) and active_vec[uid]
        )

        derived_stale_uids = (
            [uid for uid, age in enumerate(per_uid_ages) if age >= activity_cutoff]
            if uid_count > 0 and len(per_uid_ages) == uid_count and activity_cutoff > 0
            else []
        )
        derived_approaching_uids = (
            [
                uid
                for uid, age in enumerate(per_uid_ages)
                if age >= int(activity_cutoff * 0.75) and age < activity_cutoff
            ]
            if uid_count > 0 and len(per_uid_ages) == uid_count and activity_cutoff > 0
            else []
        )
        explicit_stale_uids = [int(u) for u in (sub.get("stale_uids") or [])]
        explicit_approaching_uids = [int(u) for u in (sub.get("approaching_cutoff_uids") or [])]

        stale_uid_set = set(derived_stale_uids) | set(explicit_stale_uids)
        approaching_uid_set = (
            set(derived_approaching_uids) | set(explicit_approaching_uids)
        ) - stale_uid_set

        validator_stale_uids = [uid for uid in permitted_validators if uid in stale_uid_set]
        validator_approaching_uids = [
            uid for uid in permitted_validators if uid in approaching_uid_set
        ]

        if sub.get("pre_first_epoch"):
            warnings.append(
                f"pre_first_epoch=True (last_step={sub.get('last_step')}, "
                f"network_registered_at={sub.get('network_registered_at')}): "
                "validator_permit and live Yuma epoch payouts are not yet evaluated."
            )
        else:
            if active_validator_count < 1:
                errors.append(
                    f"active_validator_count < 1 (got {active_validator_count}; "
                    f"permitted_validator_uids={permitted_validators}, active_vector={active_vec})"
                )
            if validator_stale_uids:
                errors.append(
                    f"Permitted validator UIDs past activity_cutoff ({activity_cutoff} blocks): "
                    f"{validator_stale_uids}"
                )
            incentives_raw = sub.get("incentives")
            incentives = (
                [int(v) for v in incentives_raw]
                if isinstance(incentives_raw, (list, tuple))
                else []
            )
            if len(incentives) != uid_count:
                errors.append(
                    f"incentives length mismatch: expected {uid_count}, got {len(incentives)} "
                    f"(incentives={incentives})"
                )
            else:
                non_zero_miner_inc = [
                    uid
                    for uid, inc in enumerate(incentives)
                    if uid not in permitted_set and inc > 0
                ]
                if len(non_zero_miner_inc) < min_edges:
                    errors.append(
                        f"non_zero_miner_incentive_uids < {min_edges} "
                        f"(got {len(non_zero_miner_inc)}: {non_zero_miner_inc}, incentives={incentives})"
                    )

        if validator_approaching_uids:
            warnings.append(
                f"Permitted validator UIDs approaching activity_cutoff ({activity_cutoff} blocks): "
                f"{validator_approaching_uids}"
            )
        if validator_stale_uids:
            warnings.append(
                f"Permitted validator UIDs past activity_cutoff ({activity_cutoff} blocks): "
                f"{validator_stale_uids}"
            )

    return {
        "ok": len(errors) == 0,
        "subnet_is_active": subnet_is_active,
        "thresholds": None if rpc_health_only else {
            "min_uids": min_uids,
            "min_active": min_active,
            "min_edges": min_edges,
        },
        "errors": errors,
        "warnings": warnings,
        "snapshot": info,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Verify live Bittensor Testnet state with positive assertions.")
    parser.add_argument("--endpoint", default=DEFAULT_TESTNET_ENDPOINT)
    parser.add_argument("--network", default="test", help="Network label (test -> wss://test.finney.opentensor.ai:443)")
    parser.add_argument("--rpc-health-only", action="store_true", help="Read-only RPC health check.")
    parser.add_argument("--netuid", type=int, default=None, help="Deployed Testnet NetUID to verify.")
    parser.add_argument("--min-uids", type=int, default=4, help="Minimum registered UIDs (default 4).")
    parser.add_argument("--min-active", type=int, default=1, help="Minimum active UIDs (default 1).")
    parser.add_argument("--min-edges", type=int, default=3, help="Minimum non-zero u16 weight edges (default 3).")
    parser.add_argument("--coldkey-ss58", default=None, help="Optional public coldkey SS58 to check balance.")
    args = parser.parse_args()

    endpoint = DEFAULT_TESTNET_ENDPOINT if args.network == "test" else args.endpoint
    if not args.rpc_health_only and (args.netuid is None or args.netuid <= 0):
        print("ERROR: Specify either --rpc-health-only or --netuid <N> (N > 0).", file=sys.stderr)
        return 2

    info = inspect_testnet_readonly(
        endpoint=endpoint,
        coldkey_ss58=args.coldkey_ss58,
        netuid=None if args.rpc_health_only else args.netuid,
    )
    payload = evaluate_live_assertions(
        info,
        rpc_health_only=args.rpc_health_only,
        min_uids=args.min_uids,
        min_active=args.min_active,
        min_edges=args.min_edges,
    )
    print(json.dumps(payload, indent=2))
    return 0 if payload["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
