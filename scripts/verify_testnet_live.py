#!/usr/bin/env python3
"""Live Bittensor Testnet Positive-Assertion Verifier.

Two modes:
1. --rpc-health-only (Phase 1-2 pre-funding):
   Connects live to wss://test.finney.opentensor.ai:443 and asserts positive block
   height, finite lock_cost, and open subnet slots.
2. --netuid <N> (Phase 3 post-deployment & live active subnet verification):
   Connects live to wss://test.finney.opentensor.ai:443 and asserts:
   - netuid > 0
   - subnet_is_active == True (recognizing Bittensor v11 SubnetLifecycleState.STARTED / 'started')
   - uid_count >= 4
   - active_uid_count >= 2 (with explicit pre_first_epoch diagnostic if still before first epoch)
   - non_zero_u16_weight_edges >= 2
   Exits non-zero immediately if any assertion fails (never fabricates or mocks active state).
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

from axiomguard.testnet_runner import DEFAULT_TESTNET_ENDPOINT, inspect_testnet_readonly

ACTIVE_LIFECYCLE_STATES = frozenset({"started", "subnetlifecyclestate.started", "active"})


def evaluate_live_assertions(info: dict[str, Any], *, rpc_health_only: bool) -> dict[str, Any]:
    errors: list[str] = []
    if int(info.get("block_height", 0)) <= 0:
        errors.append("block_height must be > 0")
    if float(info.get("subnet_lock_cost_ttao", 0.0)) <= 0.0:
        errors.append("subnet_lock_cost_ttao must be > 0")

    subnet_is_active: bool | None = None
    if not rpc_health_only:
        sub = info.get("subnet") or {}
        state_val = str(sub.get("lifecycle_state", "")).strip().lower()
        subnet_is_active = state_val in ACTIVE_LIFECYCLE_STATES
        if not subnet_is_active:
            errors.append(f"subnet_is_active is False (lifecycle_state={sub.get('lifecycle_state')!r})")
        uid_count = int(sub.get("uid_count", 0))
        if uid_count < 4:
            errors.append(f"uid_count < 4 (got {uid_count})")
        active_uid_count = int(sub.get("active_uid_count", 0))
        if active_uid_count < 2:
            if sub.get("pre_first_epoch"):
                rem = sub.get("blocks_until_next_epoch", "unknown")
                errors.append(
                    f"active_uid_count < 2 (got {active_uid_count}; pre_first_epoch=True, "
                    f"~{rem} blocks until first epoch step)"
                )
            else:
                errors.append(f"active_uid_count < 2 (got {active_uid_count})")
        edges = int(sub.get("non_zero_u16_weight_edges", 0))
        if edges < 2:
            errors.append(f"non_zero_u16_weight_edges < 2 (got {edges})")

    return {
        "ok": len(errors) == 0,
        "subnet_is_active": subnet_is_active,
        "errors": errors,
        "snapshot": info,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Verify live Bittensor Testnet state with positive assertions.")
    parser.add_argument("--endpoint", default=DEFAULT_TESTNET_ENDPOINT)
    parser.add_argument("--network", default="test", help="Network label (test -> wss://test.finney.opentensor.ai:443)")
    parser.add_argument("--rpc-health-only", action="store_true", help="Pre-funding read-only RPC health check.")
    parser.add_argument("--netuid", type=int, default=None, help="Deployed Testnet NetUID to verify.")
    parser.add_argument("--coldkey-ss58", default=None, help="Optional coldkey SS58 to check balance.")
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
    payload = evaluate_live_assertions(info, rpc_health_only=args.rpc_health_only)
    print(json.dumps(payload, indent=2))
    return 0 if payload["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
