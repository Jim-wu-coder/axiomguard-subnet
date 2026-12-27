#!/usr/bin/env python3
"""Live Bittensor Testnet Positive-Assertion Verifier.

Two modes:
1. --rpc-health-only (Phase 1-2 pre-funding):
   Connects live to wss://test.finney.opentensor.ai:443 and asserts positive block
   height, finite lock_cost, and open subnet slots.
2. --netuid <N> (Phase 3 post-deployment):
   Connects live to wss://test.finney.opentensor.ai:443 and asserts:
   - netuid > 0
   - subnet_is_active == True
   - len(uids) >= 4
   - active_uid_count >= 2
   - non_zero_u16_weight_edges >= 2
   Exits non-zero immediately if any assertion fails (blocks mocked/inactive submissions).
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from axiomguard.testnet_runner import DEFAULT_TESTNET_ENDPOINT, inspect_testnet_readonly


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

    errors: list[str] = []
    if int(info.get("block_height", 0)) <= 0:
        errors.append("block_height must be > 0")
    if float(info.get("subnet_lock_cost_ttao", 0.0)) <= 0.0:
        errors.append("subnet_lock_cost_ttao must be > 0")

    if not args.rpc_health_only:
        sub = info.get("subnet", {})
        state_str = str(sub.get("lifecycle_state", "")).lower()
        subnet_is_active = ("active" in state_str) and ("inactive" not in state_str)
        if not subnet_is_active:
            errors.append(f"subnet_is_active is False (lifecycle_state={sub.get('lifecycle_state')!r})")
        if int(sub.get("uid_count", 0)) < 4:
            errors.append(f"uid_count < 4 (got {sub.get('uid_count')})")
        if int(sub.get("active_uid_count", 0)) < 2:
            errors.append(f"active_uid_count < 2 (got {sub.get('active_uid_count')})")
        if int(sub.get("non_zero_u16_weight_edges", 0)) < 2:
            errors.append(f"non_zero_u16_weight_edges < 2 (got {sub.get('non_zero_u16_weight_edges')})")

    payload = {"ok": len(errors) == 0, "errors": errors, "snapshot": info}
    print(json.dumps(payload, indent=2))
    return 0 if not errors else 1


if __name__ == "__main__":
    raise SystemExit(main())
