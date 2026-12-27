#!/usr/bin/env python3
"""Zero-LLM 3-Second Bittensor Testnet Keep-Alive Weight Updater.

Designed for 12-hour cron execution through judging (2027-01-23) so AxiomGuard's
Testnet UIDs never exceed activity_cutoff (5,000 blocks ~ 16.7h) and remain
active=True with fresh on-chain u16 weights.

Usage:
  ../.venv/bin/python scripts/keepalive_weights.py --netuid <N> [--dry-run]
"""

from __future__ import annotations

import argparse
import datetime
import json
import os
import sys
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent
WORKSPACE_ROOT = REPO_ROOT.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

import bittensor as bt

from axiomguard.testnet_runner import (
    DEFAULT_TESTNET_ENDPOINT,
    parse_metagraph_summary,
    submit_validator_weights,
)
from scripts.deploy_and_activate import DEFAULT_WALLET_DIR, load_public_wallet_addresses
from scripts.run_matched_acceptance import run_suite


def compute_live_uid_scores(
    hk_to_uid: dict[str, int],
    hotkeys_ss58: dict[str, str],
) -> dict[int, float]:
    """Run deterministic AxiomGuardMechanism scoring round and map scores to live registered UIDs."""
    suite_res = run_suite()
    ag = suite_res["axiomguard_candidate"]
    role_score_map = {
        "miner_honest": float(ag["honest_share_pct"]) / 100.0,
        "miner_heuristic": float(ag["heuristic_share_pct"]) / 100.0,
        "miner_adversary": max(0.0007, float(ag["canary_spammer_share_pct"]) / 100.0),
    }
    uid_scores: dict[int, float] = {}
    for role, score in role_score_map.items():
        uid = hk_to_uid.get(hotkeys_ss58.get(role, ""))
        if uid is not None:
            uid_scores[uid] = score
    return uid_scores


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

    uid_scores = compute_live_uid_scores(hk_to_uid, pub["hotkeys_ss58"])
    if len(uid_scores) < 2:
        raise RuntimeError(f"Expected >=2 registered miner UIDs on netuid {netuid}, found {uid_scores}")

    res = submit_validator_weights(
        netuid=netuid,
        uid_scores=uid_scores,
        wallet=val_wallet,
        endpoint=endpoint,
        use_commit_reveal=False,
        dry_run=dry_run,
    )

    st2 = bt.Subtensor(endpoint)
    try:
        mg2 = st2.read("metagraph", netuid=netuid)
        state2 = st2.read("subnet_state", netuid=netuid)
        weights2 = st2.read("weights", netuid=netuid, mechid=0)
        summary = parse_metagraph_summary(mg2, state2, weights2, netuid)
    finally:
        st2.close()

    return {
        "ok": True if dry_run else bool(res.get("success", False)),
        "timestamp_utc": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "netuid": netuid,
        "dry_run": dry_run,
        "uid_scores": uid_scores,
        "weight_submission": res,
        "subnet_summary": summary,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Zero-LLM Bittensor Testnet keep-alive weight updater.")
    parser.add_argument("--netuid", type=int, required=True, help="Live Testnet NetUID.")
    parser.add_argument("--endpoint", default=DEFAULT_TESTNET_ENDPOINT)
    parser.add_argument("--wallet-dir", type=Path, default=DEFAULT_WALLET_DIR)
    parser.add_argument("--wallet-name", default="axiomguard_owner")
    parser.add_argument("--dry-run", action="store_true", help="Plan only without submitting extrinsic.")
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
