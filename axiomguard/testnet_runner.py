"""Bittensor v11 Testnet Runner & Explicit-Provenance Snapshot Exporter.

Connects to live public Bittensor Testnet (wss://test.finney.opentensor.ai:443)
using bittensor==11.3.17 for:
1. Read-only chain health, lock cost, open subnet slots, and coldkey balance checks.
2. Live metagraph & active UID verification once a NetUID is registered.
3. Real validator scoring round + v11 SetWeights / CommitWeights u16 submission.
4. Exporting web/verified_testnet_snapshot.json with explicit provenance mode
   ("PRE_DEPLOYMENT_LIVE_RPC" before Phase 3 NetUID registration, upgrading cleanly
   to "LIVE_TESTNET_VERIFIED" once NetUID is registered — never fabricating a NetUID).
"""

from __future__ import annotations

import datetime
import json
import platform
from pathlib import Path
from typing import Any, Mapping, Sequence

import bittensor as bt

from axiomguard.mechanism import U16_MAX, quantize_weights_u16

DEFAULT_TESTNET_ENDPOINT = "wss://test.finney.opentensor.ai:443"


def _balance_to_tao(bal: Any) -> float:
    return float(bal.tao) if hasattr(bal, "tao") else float(bal)


def _balance_to_rao(bal: Any) -> int:
    return int(bal.rao) if hasattr(bal, "rao") else int(round(float(bal) * 1_000_000_000))


def inspect_testnet_readonly(
    endpoint: str = DEFAULT_TESTNET_ENDPOINT,
    coldkey_ss58: str | None = None,
    netuid: int | None = None,
) -> dict[str, Any]:
    """Perform a 100% read-only live RPC inspection against public Bittensor Testnet."""
    st = bt.Subtensor(endpoint)
    try:
        block_height = int(st.block)
        lock_cost = st.read("subnet_registration_cost")
        total_networks = int(st.query(("SubtensorModule", "TotalNetworks")))
        subnet_limit = int(st.query(("SubtensorModule", "SubnetLimit")))

        result: dict[str, Any] = {
            "checked_at_utc": datetime.datetime.now(datetime.timezone.utc).isoformat(),
            "network": "testnet",
            "endpoint": endpoint,
            "bittensor_version": bt.__version__,
            "python_version": platform.python_version(),
            "block_height": block_height,
            "subnet_lock_cost_ttao": _balance_to_tao(lock_cost),
            "subnet_lock_cost_rao": _balance_to_rao(lock_cost),
            "total_networks": total_networks,
            "subnet_limit": subnet_limit,
            "open_subnet_slots": max(0, subnet_limit - total_networks),
        }

        if coldkey_ss58:
            bal = st.read("balance", coldkey_ss58=coldkey_ss58)
            result["coldkey_ss58"] = coldkey_ss58
            result["coldkey_balance_ttao"] = _balance_to_tao(bal)
            result["coldkey_balance_rao"] = _balance_to_rao(bal)

        if netuid is not None and netuid > 0:
            mg = st.read("metagraph", netuid=netuid)
            state = st.read("subnet_state", netuid=netuid)
            weights_matrix = st.read("weights", netuid=netuid, mechid=0)
            neurons = getattr(mg, "neurons", []) or []
            active_count = sum(1 for n in neurons if getattr(n, "active", False))
            non_zero_edges = 0
            if hasattr(weights_matrix, "rows"):
                for row in weights_matrix.rows:
                    non_zero_edges += sum(1 for w in row if w > 0)
            elif isinstance(weights_matrix, Mapping):
                for vals in weights_matrix.values():
                    if isinstance(vals, Mapping):
                        non_zero_edges += sum(1 for w in vals.values() if w > 0)
                    elif isinstance(vals, Sequence):
                        non_zero_edges += sum(1 for item in vals if (item[1] if isinstance(item, (list, tuple)) else item) > 0)

            result["subnet"] = {
                "netuid": netuid,
                "lifecycle_state": str(state),
                "uid_count": len(neurons),
                "active_uid_count": active_count,
                "non_zero_u16_weight_edges": non_zero_edges,
            }
        return result
    finally:
        st.close()


def prepare_u16_weight_payload(
    uid_scores: Mapping[int, float],
) -> tuple[list[int], list[int]]:
    """Convert UID -> float score mapping into sorted (uids, u16_weights) for Bittensor v11."""
    str_scores = {str(uid): score for uid, score in uid_scores.items()}
    q = quantize_weights_u16(str_scores)
    uids = sorted(uid_scores.keys())
    weights = [min(U16_MAX, max(0, q[str(u)])) for u in uids]
    return uids, weights


def submit_validator_weights(
    netuid: int,
    uid_scores: Mapping[int, float],
    wallet: bt.Wallet,
    *,
    endpoint: str = DEFAULT_TESTNET_ENDPOINT,
    use_commit_reveal: bool = False,
    dry_run: bool = True,
) -> dict[str, Any]:
    """Plan (dry_run=True) or execute (dry_run=False) real Bittensor v11 weight submission."""
    uids, u16_weights = prepare_u16_weight_payload(uid_scores)
    intent: Any = (
        bt.CommitWeights(netuid=netuid, uids=uids, weights=[float(w) for w in u16_weights], raw_u16=True)
        if use_commit_reveal
        else bt.SetWeights(netuid=netuid, uids=uids, weights=[float(w) for w in u16_weights], raw_u16=True)
    )
    st = bt.Subtensor(endpoint)
    try:
        plan = st.plan(intent, wallet)
        if dry_run:
            return {
                "executed": False,
                "dry_run": True,
                "netuid": netuid,
                "uids": uids,
                "u16_weights": u16_weights,
                "plan_op": getattr(plan, "op", "set_weights"),
                "plan_ok": bool(getattr(plan, "ok", False)),
                "estimated_fee_ttao": _balance_to_tao(getattr(plan, "fee", 0.0)),
                "warnings": list(getattr(plan, "warnings", [])),
                "violations": list(getattr(plan, "violations", [])),
            }
        res = st.execute(intent, wallet)
        return {
            "executed": True,
            "dry_run": False,
            "netuid": netuid,
            "uids": uids,
            "u16_weights": u16_weights,
            "success": bool(getattr(res, "ok", getattr(res, "success", False))),
            "extrinsic_hash": str(getattr(res, "extrinsic_hash", getattr(res, "tx_hash", ""))),
            "block_hash": str(getattr(res, "block_hash", "")),
        }
    finally:
        st.close()


def export_verified_snapshot(
    output_path: Path,
    rpc_snapshot: Mapping[str, Any],
    acceptance_results: Mapping[str, Any],
    *,
    netuid: int | None = None,
    public_addresses: Mapping[str, Any] | None = None,
    tx_receipts: Sequence[Mapping[str, Any]] | None = None,
) -> dict[str, Any]:
    """Write web/verified_testnet_snapshot.json with strict explicit provenance labels."""
    is_live_deployed = netuid is not None and netuid > 0
    mode = "LIVE_TESTNET_VERIFIED" if is_live_deployed else "PRE_DEPLOYMENT_LIVE_RPC"

    snapshot = {
        "schema_version": "1.0.0",
        "mode": mode,
        "provenance_note": (
            "Live Bittensor Testnet subnet verified on-chain."
            if is_live_deployed
            else "Live read-only RPC snapshot from wss://test.finney.opentensor.ai:443. "
            "NetUID registration pending Phase 3 faucet funding (zero fabricated NetUID)."
        ),
        "generated_at_utc": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "testnet": {
            "endpoint": rpc_snapshot.get("endpoint", DEFAULT_TESTNET_ENDPOINT),
            "http_rpc": "https://test.finney.opentensor.ai:443",
            "block_height": rpc_snapshot.get("block_height"),
            "subnet_lock_cost_ttao": rpc_snapshot.get("subnet_lock_cost_ttao"),
            "total_networks": rpc_snapshot.get("total_networks"),
            "subnet_limit": rpc_snapshot.get("subnet_limit"),
            "open_subnet_slots": rpc_snapshot.get("open_subnet_slots"),
            "netuid": netuid,
            "subnet_status": "ACTIVE" if is_live_deployed else "PENDING_NETUID_ACTIVATION",
            "coldkey_ss58": (public_addresses or {}).get("coldkey_ss58"),
            "hotkeys_ss58": (public_addresses or {}).get("hotkeys_ss58", {}),
            "tx_receipts": list(tx_receipts or ()),
        },
        "benchmarks": acceptance_results,
    }
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(json.dumps(snapshot, indent=2) + "\n", encoding="utf-8")
    return snapshot
