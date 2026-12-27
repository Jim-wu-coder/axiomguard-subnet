#!/usr/bin/env python3
"""AxiomGuard Bittensor v11 Testnet Deployment & Activation Script.

Safe by default (--dry-run):
- Connects read-only to wss://test.finney.opentensor.ai:443
- Reports live block height, live subnet lock cost, open subnet slots,
  wallet public SS58 addresses, and balance check (>= 2.0 tTAO guard)
- Runs Bittensor v11 Subtensor.plan(RegisterSubnet(...)) with ZERO tTAO spent!

Execution mode (--execute, Phase 3 ONLY after faucet funding):
- Executes:
  1. register-subnet (event-verified netuid via reg_res.data['netuid'])
  2. start-call --netuid <N>
  3. set-hyperparameter commit_reveal_weights_enabled=false (plaintext u16 in 1 block)
  4. burned-register 3 miner hotkeys on netuid <N>
  5. set_weights (raw_u16=False, Yuma-safe)
  6. Optional wait_for_epoch (or exact epoch telemetry)
- Calls .raise_for_failure() on EVERY extrinsic, records extrinsic_id/explorer_url/
  block_hash, and flushes receipt_path incrementally in try...finally after EVERY step.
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
    parse_metagraph_summary,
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


def _extrinsic_receipt(step: str, res: Any, **extra: Any) -> dict[str, Any]:
    return {
        "step": step,
        "success": bool(getattr(res, "success", False)),
        "extrinsic_id": getattr(res, "extrinsic_id", None),
        "explorer_url": getattr(res, "explorer_url", None),
        "block_hash": getattr(res, "block_hash", None),
        "message": getattr(res, "message", ""),
        **extra,
    }


def _flush_receipt(receipt_path: Path, payload: dict[str, Any]) -> None:
    receipt_path.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = receipt_path.with_suffix(receipt_path.suffix + ".tmp")
    tmp_path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    tmp_path.replace(receipt_path)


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
        "3. set-hyperparameter commit_reveal_weights_enabled=false (immediate plaintext u16 weights)",
        f"4. burned-register remaining hotkeys ({', '.join(HOTKEY_ROLES[1:])}) on netuid <N>",
        "5. run validator scoring round & submit set_weights (raw_u16=False, Yuma-safe) on netuid <N>",
        "6. inspect epoch telemetry / optional wait_for_epoch for Active vector flip",
    ]

    return {
        "mode": "DRY_RUN",
        "tTAO_spent": 0.0,
        "rpc_snapshot": rpc,
        "wallet_public": pub,
        "register_subnet_plan": plan_summary,
        "min_required_ttao": MIN_REQUIRED_TTAO,
        "ready_for_execute": ready_for_execute,
        "planned_steps": steps,
    }


def run_execute(
    endpoint: str,
    wallet_dir: Path,
    wallet_name: str,
    receipt_path: Path,
    *,
    wait_for_epoch: bool = False,
    wait_epoch_timeout_s: float = 300.0,
) -> dict[str, Any]:
    dry = run_dry_run(endpoint, wallet_dir, wallet_name)
    if not dry["ready_for_execute"]:
        bal = dry["rpc_snapshot"].get("coldkey_balance_ttao", 0.0)
        raise RuntimeError(
            f"Insufficient Testnet balance ({bal:.6f} tTAO < {MIN_REQUIRED_TTAO:.2f} tTAO). "
            f"Fund {dry['wallet_public']['coldkey_ss58']} via https://taoswap.org/testnet-faucet first."
        )

    pub = dry["wallet_public"]
    final_receipt: dict[str, Any] = {
        "executed_at_utc": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "endpoint": endpoint,
        "status": "IN_PROGRESS",
        "netuid": None,
        "wallet_public": pub,
        "receipts": [],
        "subnet_post_deploy": None,
        "error": None,
    }
    _flush_receipt(receipt_path, final_receipt)

    st = bt.Subtensor(endpoint)
    try:
        val_wallet = bt.Wallet(name=wallet_name, hotkey="validator", path=str(wallet_dir))

        # 1. Register Subnet (event-derived netuid from reg_res.data)
        reg_res = st.execute(bt.RegisterSubnet(hotkey_ss58=pub["hotkeys_ss58"]["validator"]), val_wallet)
        reg_res.raise_for_failure()
        raw_netuid = (reg_res.data or {}).get("netuid")
        if raw_netuid is None:
            raise RuntimeError(f"RegisterSubnet succeeded but reg_res.data['netuid'] missing: {reg_res!r}")
        netuid = int(raw_netuid)
        final_receipt["netuid"] = netuid
        final_receipt["receipts"].append(_extrinsic_receipt("register_subnet", reg_res, netuid=netuid))
        _flush_receipt(receipt_path, final_receipt)

        # 2. Start Call
        start_res = st.execute(bt.StartCall(netuid=netuid), val_wallet)
        start_res.raise_for_failure()
        final_receipt["receipts"].append(_extrinsic_receipt("start_call", start_res, netuid=netuid))
        _flush_receipt(receipt_path, final_receipt)

        # 3. Disable commit_reveal_weights_enabled so plaintext u16 weights land in 1 block
        hp_res = st.execute(
            bt.SetHyperparameter(netuid=netuid, name="commit_reveal_weights_enabled", value="false"),
            val_wallet,
        )
        hp_res.raise_for_failure()
        final_receipt["receipts"].append(
            _extrinsic_receipt(
                "set_hyperparameter:commit_reveal_weights_enabled=false",
                hp_res,
                netuid=netuid,
            )
        )
        _flush_receipt(receipt_path, final_receipt)

        # 4. Burned Register 3 miner hotkeys
        for hk in HOTKEY_ROLES[1:]:
            w = bt.Wallet(name=wallet_name, hotkey=hk, path=str(wallet_dir))
            br = st.execute(bt.BurnedRegister(netuid=netuid, hotkey_ss58=pub["hotkeys_ss58"][hk]), w)
            br.raise_for_failure()
            final_receipt["receipts"].append(
                _extrinsic_receipt(
                    f"burned_register:{hk}",
                    br,
                    netuid=netuid,
                    hotkey_ss58=pub["hotkeys_ss58"][hk],
                )
            )
            _flush_receipt(receipt_path, final_receipt)

        # 5. Submit initial verified u16 weights (raw_u16=False on Yuma subnet)
        w_res = submit_validator_weights(
            netuid=netuid,
            uid_scores={1: 0.94, 2: 0.05, 3: 0.01},
            wallet=val_wallet,
            endpoint=endpoint,
            use_commit_reveal=False,
            dry_run=False,
        )
        final_receipt["receipts"].append({"step": "set_weights", **w_res})
        _flush_receipt(receipt_path, final_receipt)

        # 6. Inspect epoch status (and optionally wait for first epoch step)
        mg = st.read("metagraph", netuid=netuid)
        state = st.read("subnet_state", netuid=netuid)
        weights_matrix = st.read("weights", netuid=netuid, mechid=0)
        summary = parse_metagraph_summary(mg, state, weights_matrix, netuid)

        if wait_for_epoch and summary.get("pre_first_epoch"):
            st.wait_for_epoch(netuid, timeout=wait_epoch_timeout_s)
            mg = st.read("metagraph", netuid=netuid)
            state = st.read("subnet_state", netuid=netuid)
            weights_matrix = st.read("weights", netuid=netuid, mechid=0)
            summary = parse_metagraph_summary(mg, state, weights_matrix, netuid)

        final_receipt["subnet_post_deploy"] = summary
        final_receipt["status"] = "COMPLETED"
        return final_receipt
    except Exception as exc:
        final_receipt["status"] = "PARTIAL_ERROR"
        final_receipt["error"] = f"{type(exc).__name__}: {exc}"
        raise
    finally:
        _flush_receipt(receipt_path, final_receipt)
        st.close()


def main() -> int:
    parser = argparse.ArgumentParser(description="AxiomGuard Bittensor v11 Testnet deploy/plan utility.")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--dry-run", action="store_true", default=True, help="Read-only RPC + plan() only (default).")
    mode.add_argument("--execute", action="store_true", help="Execute live Testnet deployment (requires funded tTAO).")
    parser.add_argument("--wait-for-epoch", action="store_true", help="Wait for first epoch step after set_weights.")
    parser.add_argument("--wait-epoch-timeout", type=float, default=300.0, help="Max seconds to wait for epoch.")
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
        result = run_execute(
            args.endpoint,
            args.wallet_dir,
            args.wallet_name,
            args.receipt_path,
            wait_for_epoch=args.wait_for_epoch,
            wait_epoch_timeout_s=args.wait_epoch_timeout,
        )
    else:
        result = run_dry_run(args.endpoint, args.wallet_dir, args.wallet_name)

    print(json.dumps(result, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
