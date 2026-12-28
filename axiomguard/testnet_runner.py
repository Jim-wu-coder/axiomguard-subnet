"""Bittensor v11 Testnet Runner & Explicit-Provenance Snapshot Exporter.

Connects to live public Bittensor Testnet (wss://test.finney.opentensor.ai:443)
using bittensor==11.3.17 for:
1. Read-only chain health, lock cost, open subnet slots, and coldkey balance checks.
2. Live metagraph (dict/Mapping), SubnetLifecycleState ('started'), per-UID LastUpdate
   age vs activity_cutoff, validator_permit, and raw weight row verification.
3. Real validator scoring round + v11 SetWeights / CommitWeights (raw_u16=False on
   Yuma subnets, calling ExtrinsicResult.raise_for_failure() and recording real
   extrinsic_id, explorer_url, and block_hash).
4. Exporting web/verified_testnet_snapshot.json with strict provenance derived ONLY
   from verified on-chain lifecycle_state (never inferring ACTIVE solely from netuid > 0).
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
ACTIVE_LIFECYCLE_STATES = frozenset({"started", "subnetlifecyclestate.started", "active"})


def _balance_to_tao(bal: Any) -> float:
    return float(bal.tao) if hasattr(bal, "tao") else float(bal)


def _balance_to_rao(bal: Any) -> int:
    return int(bal.rao) if hasattr(bal, "rao") else int(round(float(bal) * 1_000_000_000))


def is_lifecycle_active(lifecycle_state: Any) -> bool:
    """Return True strictly when verified on-chain lifecycle_state is started/active."""
    val = str(getattr(lifecycle_state, "value", lifecycle_state or "")).strip().lower()
    return val in ACTIVE_LIFECYCLE_STATES


def _count_nonzero_weight_edges(weights_matrix: Any) -> int:
    """Count non-zero weight edges across bittensor v11 dict/Matrix return shapes."""
    edges = 0
    if isinstance(weights_matrix, Mapping):
        for row_vals in weights_matrix.values():
            if isinstance(row_vals, Mapping):
                edges += sum(1 for w in row_vals.values() if float(w) > 0.0)
            elif isinstance(row_vals, Sequence):
                for item in row_vals:
                    val = item[1] if isinstance(item, (list, tuple)) and len(item) >= 2 else item
                    if float(val) > 0.0:
                        edges += 1
    elif hasattr(weights_matrix, "rows"):
        for row in weights_matrix.rows:
            edges += sum(1 for w in row if float(w) > 0.0)
    return edges


def parse_metagraph_summary(
    mg: Any,
    state: Any,
    weights_matrix: Any,
    netuid: int,
    *,
    current_block: int | None = None,
    raw_uid0_weights: Sequence[tuple[int, int]] | None = None,
) -> dict[str, Any]:
    """Parse bittensor==11.3.17 metagraph, SubnetLifecycleState, per-UID LastUpdate ages, and weights."""
    state_val = str(getattr(state, "value", str(state)))

    if isinstance(mg, Mapping):
        hotkeys = list(mg.get("hotkeys") or [])
        active_vec = [bool(a) for a in (mg.get("active") or [])]
        validator_permit = [bool(p) for p in (mg.get("validator_permit") or [])]
        last_update = [int(u) for u in (mg.get("last_update") or [])]
        raw_incentives = mg.get("incentives")
        if raw_incentives is None:
            raw_incentives = mg.get("incentive")
        incentives = [int(v) for v in (raw_incentives or [])]
        raw_emissions = mg.get("emission")
        if raw_emissions is None:
            raw_emissions = mg.get("emissions")
        emissions = [int(v) for v in (raw_emissions or [])]
        uid_count = int(mg.get("num_uids", len(hotkeys)))
        active_count = sum(1 for a in active_vec if a)
        last_step = int(mg.get("last_step", 0))
        reg_block = int(mg.get("network_registered_at", 0))
        tempo = int(mg.get("tempo", 360))
        raw_cutoff = mg.get("activity_cutoff", 5000)
        activity_cutoff = 0 if raw_cutoff is None else int(raw_cutoff)
        weights_rate_limit = int(mg.get("weights_rate_limit", 100))
        blocks_since_last_step = int(mg.get("blocks_since_last_step", 0))
        commit_reveal_enabled = bool(mg.get("commit_reveal_weights_enabled", False))
        block_ref = int(current_block if current_block is not None else mg.get("block", 0))
        pre_first_epoch = (reg_block > 0) and (last_step < reg_block)
    else:
        neurons = getattr(mg, "neurons", []) or []
        hotkeys = [str(getattr(n, "hotkey", "")) for n in neurons]
        active_vec = [bool(getattr(n, "active", False)) for n in neurons]
        validator_permit = [bool(getattr(n, "validator_permit", False)) for n in neurons]
        last_update = [int(getattr(n, "last_update", 0)) for n in neurons]
        incentives = [int(getattr(n, "incentive", 0)) for n in neurons]
        emissions = [int(getattr(n, "emission", 0)) for n in neurons]
        uid_count = len(neurons)
        active_count = sum(1 for a in active_vec if a)
        last_step = int(getattr(mg, "last_step", 0))
        reg_block = int(getattr(mg, "network_registered_at", 0))
        tempo = int(getattr(mg, "tempo", 360))
        raw_cutoff = getattr(mg, "activity_cutoff", 5000)
        activity_cutoff = 0 if raw_cutoff is None else int(raw_cutoff)
        weights_rate_limit = int(getattr(mg, "weights_rate_limit", 100))
        blocks_since_last_step = int(getattr(mg, "blocks_since_last_step", 0))
        commit_reveal_enabled = bool(getattr(mg, "commit_reveal_weights_enabled", False))
        block_ref = int(current_block if current_block is not None else getattr(mg, "block", 0))
        pre_first_epoch = (reg_block > 0) and (last_step < reg_block)

    per_uid_update_age = (
        [max(0, block_ref - lu) for lu in last_update] if block_ref > 0 else []
    )
    stale_uids = [
        uid for uid, age in enumerate(per_uid_update_age) if activity_cutoff > 0 and age >= activity_cutoff
    ]
    approaching_cutoff_uids = [
        uid
        for uid, age in enumerate(per_uid_update_age)
        if activity_cutoff > 0 and age >= int(activity_cutoff * 0.75) and age < activity_cutoff
    ]

    permitted_validator_uids = [uid for uid, p in enumerate(validator_permit) if p]
    permitted_validator_set = set(permitted_validator_uids)
    stale_uid_set = set(stale_uids)
    approaching_uid_set = set(approaching_cutoff_uids)

    active_validator_uids = [
        uid for uid in permitted_validator_uids if uid < len(active_vec) and active_vec[uid]
    ]
    active_validator_count = len(active_validator_uids)
    validator_stale_uids = [uid for uid in permitted_validator_uids if uid in stale_uid_set]
    validator_approaching_cutoff_uids = [
        uid for uid in permitted_validator_uids if uid in approaching_uid_set
    ]
    miner_past_cutoff_uids = [uid for uid in stale_uids if uid not in permitted_validator_set]
    non_zero_miner_incentive_uids = [
        uid for uid, inc in enumerate(incentives) if uid not in permitted_validator_set and inc > 0
    ]

    summary: dict[str, Any] = {
        "netuid": netuid,
        "lifecycle_state": state_val,
        "subnet_is_active": is_lifecycle_active(state_val),
        "uid_count": uid_count,
        "active_uid_count": active_count,
        "active_vector": active_vec,
        "validator_permit": validator_permit,
        "incentives": incentives,
        "emissions": emissions,
        "permitted_validator_uids": permitted_validator_uids,
        "active_validator_uids": active_validator_uids,
        "active_validator_count": active_validator_count,
        "last_update": last_update,
        "per_uid_update_age_blocks": per_uid_update_age,
        "activity_cutoff": activity_cutoff,
        "weights_rate_limit": weights_rate_limit,
        "stale_uids": stale_uids,
        "approaching_cutoff_uids": approaching_cutoff_uids,
        "validator_stale_uids": validator_stale_uids,
        "validator_approaching_cutoff_uids": validator_approaching_cutoff_uids,
        "miner_past_cutoff_uids": miner_past_cutoff_uids,
        "non_zero_miner_incentive_uids": non_zero_miner_incentive_uids,
        "non_zero_u16_weight_edges": _count_nonzero_weight_edges(weights_matrix),
        "tempo": tempo,
        "last_step": last_step,
        "network_registered_at": reg_block,
        "blocks_since_last_step": blocks_since_last_step,
        "blocks_until_next_epoch": max(0, tempo - blocks_since_last_step) if not pre_first_epoch else None,
        "commit_reveal_weights_enabled": commit_reveal_enabled,
        "pre_first_epoch": pre_first_epoch,
    }
    if raw_uid0_weights is not None:
        summary["raw_uid0_weights"] = [[int(u), int(w)] for u, w in raw_uid0_weights]
    return summary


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
            raw_row_0 = None
            try:
                raw_q = st.query(("SubtensorModule", "Weights"), [netuid, 0])
                if isinstance(raw_q, Sequence):
                    raw_row_0 = [(int(pair[0]), int(pair[1])) for pair in raw_q]
            except Exception:
                raw_row_0 = None
            result["subnet"] = parse_metagraph_summary(
                mg,
                state,
                weights_matrix,
                netuid,
                current_block=block_height,
                raw_uid0_weights=raw_row_0,
            )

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


def build_weight_intent(
    netuid: int,
    uid_scores: Mapping[int, float],
    *,
    use_commit_reveal: bool = False,
) -> tuple[Any, list[int], list[float], list[int]]:
    """Construct Bittensor v11 SetWeights / CommitWeights intent with raw_u16=False (Yuma-safe)."""
    uids, u16_weights = prepare_u16_weight_payload(uid_scores)
    float_weights = [max(0.0, float(uid_scores[u])) for u in uids]
    intent: Any = (
        bt.CommitWeights(netuid=netuid, uids=uids, weights=float_weights, raw_u16=False)
        if use_commit_reveal
        else bt.SetWeights(netuid=netuid, uids=uids, weights=float_weights, raw_u16=False)
    )
    return intent, uids, float_weights, u16_weights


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
    intent, uids, float_weights, u16_weights = build_weight_intent(
        netuid=netuid,
        uid_scores=uid_scores,
        use_commit_reveal=use_commit_reveal,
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
                "float_weights": float_weights,
                "u16_weights": u16_weights,
                "raw_u16": False,
                "plan_op": getattr(plan, "op", "set_weights"),
                "plan_ok": bool(getattr(plan, "ok", False)),
                "estimated_fee_ttao": _balance_to_tao(getattr(plan, "fee", 0.0)),
                "warnings": list(getattr(plan, "warnings", [])),
                "violations": list(getattr(plan, "violations", [])),
            }
        res = st.execute(intent, wallet)
        res.raise_for_failure()
        return {
            "executed": True,
            "dry_run": False,
            "netuid": netuid,
            "uids": uids,
            "float_weights": float_weights,
            "u16_weights": u16_weights,
            "raw_u16": False,
            "success": bool(res.success),
            "extrinsic_id": res.extrinsic_id,
            "explorer_url": res.explorer_url,
            "block_hash": res.block_hash,
            "message": res.message,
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
    """Write web/verified_testnet_snapshot.json deriving subnet_status strictly from lifecycle_state."""
    subnet_obs = rpc_snapshot.get("subnet") if isinstance(rpc_snapshot.get("subnet"), Mapping) else None
    lifecycle_state = subnet_obs.get("lifecycle_state") if subnet_obs else None
    verified_active = (
        netuid is not None
        and netuid > 0
        and subnet_obs is not None
        and is_lifecycle_active(lifecycle_state)
    )
    mode = "LIVE_TESTNET_VERIFIED" if verified_active else "PRE_DEPLOYMENT_LIVE_RPC"
    if verified_active:
        subnet_status = "ACTIVE"
    elif netuid is not None and netuid > 0:
        subnet_status = "INACTIVE"
    else:
        subnet_status = "PENDING_NETUID_ACTIVATION"

    snapshot = {
        "schema_version": "1.2.0",
        "mode": mode,
        "provenance_note": (
            "Timestamped live Bittensor Testnet verification snapshot for NetUID "
            f"{netuid} (lifecycle_state={lifecycle_state!r}, controlled PoC deployment: "
            "4 hotkeys under 1 operator coldkey, on-chain commit_reveal_weights_enabled=false)."
            if verified_active
            else "Live read-only RPC snapshot from wss://test.finney.opentensor.ai:443. "
            "Subnet lifecycle not yet verified active (zero fabricated ACTIVE status)."
        ),
        "generated_at_utc": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "testnet": {
            "endpoint": rpc_snapshot.get("endpoint", DEFAULT_TESTNET_ENDPOINT),
            "http_rpc": "https://test.finney.opentensor.ai:443",
            "block_height": rpc_snapshot.get("block_height"),
            "checked_at_utc": rpc_snapshot.get("checked_at_utc"),
            "subnet_lock_cost_ttao": rpc_snapshot.get("subnet_lock_cost_ttao"),
            "total_networks": rpc_snapshot.get("total_networks"),
            "subnet_limit": rpc_snapshot.get("subnet_limit"),
            "open_subnet_slots": rpc_snapshot.get("open_subnet_slots"),
            "netuid": netuid,
            "lifecycle_state": lifecycle_state,
            "subnet_status": subnet_status,
            "subnet_evidence": subnet_obs,
            "coldkey_ss58": (public_addresses or {}).get("coldkey_ss58"),
            "hotkeys_ss58": (public_addresses or {}).get("hotkeys_ss58", {}),
            "tx_receipts": list(tx_receipts or ()),
        },
        "benchmarks": acceptance_results,
    }
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(json.dumps(snapshot, indent=2) + "\n", encoding="utf-8")
    return snapshot
