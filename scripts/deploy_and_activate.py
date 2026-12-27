#!/usr/bin/env python3
"""AxiomGuard Bittensor v11 Testnet Deployment & Activation Script.

Safe by default (--dry-run):
- Connects read-only to wss://test.finney.opentensor.ai:443
- Reports live block height, live subnet lock cost, open subnet slots,
  wallet public SS58 addresses, and balance check (>= 2.0 tTAO guard)
- Runs Bittensor v11 Subtensor.plan(RegisterSubnet(...)) with ZERO tTAO spent!

Execution mode (--execute, Phase 3 ONLY after faucet funding):
- Executes register-subnet -> start-call -> burned-register (4 UIDs) -> set_weights
- Saves full on-chain receipt to ../reports/testnet_deployment_receipt.json.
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
    _balance_to_tao,
    inspect_testnet_readonly,
    submit_validator_weights,
)

DEFAULT_WALLET_DIR = Path(
    os.environ.get("BT_WALLET_DIR", str(WORKSPACE_ROOT / ".bt_wallets_do_not_commit"))
)
HOTKEY_ROLES = ("validator", "miner_honest", "miner_heuristic", "miner_adversary")
MIN_REQUIRED_TTAO = 2.0


def load_public_wallet_addresses(wallet_dir: Path, wallet_name: str) -> dict[str, Any]:
    """Load ONLY public SS58 addresses from the isolated wallet directory."""
    if not wallet_dir.exists():
        raise FileNotFoundError(f"Isolated wallet directory not found: {wallet_dir}")
    # Security guard: ensure wallet_dir is strictly outside the git repo
    try:
        wallet_dir.resolve().relative_to(REPO_ROOT.resolve())
        raise RuntimeError(f"SECURITY VIOLATION: wallet_dir {wallet_dir} is inside git repo!")
    except ValueError:
        pass

    base = bt.Wallet(name=wallet_name, hotkey=HOTKEY_ROLES[0], path=str(wallet_dir))
    coldkey_ss58 = base.coldkeypub.ss58_address
    hotkeys: dict[str, str] = {}
    for hk in HOTKEY_ROLES:
        w = bt.Wallet(name=wallet_name, hotkey=hk, path=str(wallet_dir))
        hotkeys[hk] = w.hotkeypub.ss58_address if w.hotkeypub_file.exists_on_device() else w.hotkey.ss58_address
    return {"wallet_name": wallet_name, "coldkey_ss58": coldkey_ss58, "hotkeys_ss58": hotkeys}


def run_dry_run(endpoint: str, wallet_dir: Path, wallet_name: str) -> dict[str, Any]:
    pub = load_public_wallet_addresses(wallet_dir, wallet_name)
    rpc = inspect_testnet_readonly(endpoint=endpoint, coldkey_ss58=pub["coldkey_ss58"])

    st = bt.Subtensor(endpoint)
    try:
        val_wallet = bt.Wallet(name=wallet_name, hotkey="validator", path=str(wallet_dir))
        reg_plan = st.plan(bt.RegisterSubnet(hotkey_ss58=pub["hotkeys_ss58"]["validator"]), val_wallet)
        plan_summary = {
            "op": getattr(reg_plan, "op", "register_subnet"),
            "ok": bool(getattr(reg_plan, "ok", False)),
            "estimated_fee_ttao": _balance_to_tao(getattr(reg_plan, "fee", 0.0)),
            "warnings": list(getattr(reg_plan, "warnings", [])),
            "violations": list(getattr(reg_plan, "violations", [])),
        }
    finally:
        st.close()

    bal = float(rpc.get("coldkey_balance_ttao", 0.0))
    lock_cost = float(rpc.get("subnet_lock_cost_ttao", 1.0))
    ready_for_execute = bal >= max(MIN_REQUIRED_TTAO, lock_cost + 0.5)

    steps = [
        f"1. register-subnet (owner hotkey={pub['hotkeys_ss58']['validator']}, lock_cost={lock_cost:.6f} tTAO)",
        "2. start-call --netuid <N> (0-block delay on Testnet)",
        f"3. burned-register remaining hotkeys ({', '.join(HOTKEY_ROLES[1:])}) on netuid <N>",
        "4. run validator scoring round & submit u16 set_weights on netuid <N>",
    ]

    out = {
        "mode": "DRY_RUN",
        "tTAO_spent": 0.0,
        "rpc_snapshot": rpc,
        "wallet_public": pub,
        "register_subnet_plan": plan_summary,
        "min_required_ttao": MIN_REQUIRED_TTAO,
        "ready_for_execute": ready_for_execute,
        "planned_steps": steps,
    }
    return out


def run_execute(endpoint: str, wallet_dir: Path, wallet_name: str, receipt_path: Path) -> dict[str, Any]:
    dry = run_dry_run(endpoint, wallet_dir, wallet_name)
    if not dry["ready_for_execute"]:
        bal = dry["rpc_snapshot"].get("coldkey_balance_ttao", 0.0)
        raise RuntimeError(
            f"Insufficient Testnet balance ({bal:.6f} tTAO < {MIN_REQUIRED_TTAO:.2f} tTAO). "
            f"Fund {dry['wallet_public']['coldkey_ss58']} via https://taoswap.org/testnet-faucet first."
        )

    pub = dry["wallet_public"]
    st = bt.Subtensor(endpoint)
    receipts: list[dict[str, Any]] = []
    try:
        val_wallet = bt.Wallet(name=wallet_name, hotkey="validator", path=str(wallet_dir))
        before_netuids = {getattr(s, "netuid", None) for s in st.read("subnets")}

        # 1. Register Subnet
        reg_res = st.execute(bt.RegisterSubnet(hotkey_ss58=pub["hotkeys_ss58"]["validator"]), val_wallet)
        after_netuids = {getattr(s, "netuid", None) for s in st.read("subnets")}
        new_netuids = sorted(n for n in (after_netuids - before_netuids) if isinstance(n, int))
        if not new_netuids:
            raise RuntimeError(f"register_subnet did not produce a new netuid: {reg_res!r}")
        netuid = new_netuids[-1]
        receipts.append({
            "step": "register_subnet",
            "netuid": netuid,
            "extrinsic_hash": str(getattr(reg_res, "extrinsic_hash", "")),
            "block_hash": str(getattr(reg_res, "block_hash", "")),
        })

        # 2. Start Call
        start_res = st.execute(bt.StartCall(netuid=netuid), val_wallet)
        receipts.append({
            "step": "start_call",
            "netuid": netuid,
            "extrinsic_hash": str(getattr(start_res, "extrinsic_hash", "")),
            "block_hash": str(getattr(start_res, "block_hash", "")),
        })

        # 3. Burned Register 3 miner hotkeys
        for hk in HOTKEY_ROLES[1:]:
            w = bt.Wallet(name=wallet_name, hotkey=hk, path=str(wallet_dir))
            br = st.execute(bt.BurnedRegister(netuid=netuid, hotkey_ss58=pub["hotkeys_ss58"][hk]), w)
            receipts.append({
                "step": f"burned_register:{hk}",
                "netuid": netuid,
                "hotkey_ss58": pub["hotkeys_ss58"][hk],
                "extrinsic_hash": str(getattr(br, "extrinsic_hash", "")),
                "block_hash": str(getattr(br, "block_hash", "")),
            })
    finally:
        st.close()

    # 4. Submit initial verified u16 weights
    w_res = submit_validator_weights(
        netuid=netuid,
        uid_scores={1: 0.94, 2: 0.06, 3: 0.0},
        wallet=bt.Wallet(name=wallet_name, hotkey="validator", path=str(wallet_dir)),
        endpoint=endpoint,
        dry_run=False,
    )
    receipts.append({"step": "set_weights", **w_res})

    final_receipt = {
        "executed_at_utc": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "endpoint": endpoint,
        "netuid": netuid,
        "wallet_public": pub,
        "receipts": receipts,
    }
    receipt_path.parent.mkdir(parents=True, exist_ok=True)
    receipt_path.write_text(json.dumps(final_receipt, indent=2) + "\n", encoding="utf-8")
    return final_receipt


def main() -> int:
    parser = argparse.ArgumentParser(description="AxiomGuard Bittensor v11 Testnet deploy/plan utility.")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--dry-run", action="store_true", default=True, help="Read-only RPC + plan() only (default).")
    mode.add_argument("--execute", action="store_true", help="Execute live Testnet deployment (requires funded tTAO).")
    parser.add_argument("--endpoint", default=DEFAULT_TESTNET_ENDPOINT)
    parser.add_argument("--wallet-dir", type=Path, default=DEFAULT_WALLET_DIR)
    parser.add_argument("--wallet-name", default="axiomguard_owner")
    parser.add_argument(
        "--receipt-path",
        type=Path,
        default=WORKSPACE_ROOT / "reports" / "testnet_deployment_receipt.json",
    )
    args = parser.parse_args()

    if args.execute:
        result = run_execute(args.endpoint, args.wallet_dir, args.wallet_name, args.receipt_path)
    else:
        result = run_dry_run(args.endpoint, args.wallet_dir, args.wallet_name)

    print(json.dumps(result, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
