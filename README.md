# AxiomGuard — Verifiable AI-Agent Authorization Counterexample & Minimal-Patch Subnet

> **2026 Bittensor Global Hackathon · Track 1: Build a Subnet (Controlled PoC + Live Bittensor Testnet NetUID `801`)**  
> MIT-Licensed · Deterministic Pure-CPU Verification (median under `2 ms` on the fixed 14-policy suite) · Bittensor v11 (`bittensor==11.3.17`)

**AxiomGuard** is a clean-room Proof-of-Concept (PoC) Bittensor subnet that turns formal security auditing of stateful AI-Agent & MCP tool-authorization policies into a deterministic, machine-verifiable workflow. Miners search a bounded combinatorial state-and-patch space to find:

1. The **shortest multi-step counterexample trace** that violates a stateful authorization safety invariant, and
2. A **minimal-edit sound AST patch** (`EditDist(P₀, P′)`) that blocks the violation within the bounded horizon while passing **100% of benign enterprise workflows** and preserving exact benign state transitions — or accurately certify **`UNSAT`** on provably-safe canary policies.

Validators verify candidate traces and patches deterministically on pure CPU via state-machine replay, benign workflow state checks, and bounded reachable-state traversal (`0` GPU, `0` closed LLM APIs). On our fixed 14-policy benchmark run (`2026-12-27T11:56Z`, `n = 112` scored candidate verifications), median verification latency is **`0.190 ms`** (`0.968 ms` max), while a standalone full inspector check on `split_transfer_budget_evasion` measures **`2.270 ms`**.

---

## Scope & Controlled PoC Disclosure

To ensure complete technical transparency for judges:
- **Controlled Deterministic PoC Benchmark**: The 14 enterprise policies (10 vulnerable `SAT` + 4 public labeled `UNSAT` canaries), 9 simulated miner roles, and simulated Yuma calculation in `scripts/run_matched_acceptance.py` constitute a **reproducible deterministic PoC regression suite** — distinct from blind hidden production miner evaluation or live mainnet Yuma emissions. In production deployment, canary policies and nonces are validator-private and rotated per round.
- **Live Testnet NetUID `801` Topology**: All 4 registered hotkeys (`validator` UID `0`, `miner_honest` UID `1`, `miner_heuristic` UID `2`, `miner_adversary` UID `3`) currently share a single operator coldkey on Testnet. On-chain `commit_reveal_weights_enabled` was explicitly set to `false` (`8752198-0006`) so judges can inspect raw plaintext `u16` weights (`[(1, 65535), (2, 1225), (3, 51)]`) immediately without a 360-block delay; this chain hyperparameter is separate from the application-layer Hotkey-Salted Commit–Reveal protocol implemented in `axiomguard/mechanism.py`.
- **Deployment Snapshot vs. Live Post-Epoch Testnet State**: The bundled deployment-time static UI snapshot (`web/verified_testnet_snapshot.json`, block `8752364`) captures Testnet `NetUID 801` weights (`8752294-0010`, mapped deterministic PoC scores `89.84 / 1.68 / 0.07` → `65535 / 1225 / 51`) prior to the first epoch (`last_step = 0`, `validator_permit = [false, false, false, false]`). Live Testnet RPC has since progressed into post-epoch Testnet Yuma evaluation (`validator_permit[0] = true`, live miner `incentives = [0, 64283, 1201, 50]`); this remains a single-operator PoC Testnet deployment, distinct from mainnet Yuma emissions.

---

## Architecture

```mermaid
flowchart LR
    ENT["Stateful AI-Agent / MCP Policy (P0)\n+ Benign Workflows + Safety Invariants"] --> VAL["AxiomGuard Validator\n(Pure CPU Replay + Bounded Traversal)"]
    VAL -->|"Round Nonce + Policy Batch"| M1["Honest Symbolic Miner\n(Bounded BFS + CEGIS)"]
    VAL -->|"Round Nonce + Policy Batch"| M2["Simulated Benchmark Roles\n(Heuristic / Plagiarist / 5-Sybil / Spammer)"]
    M1 -->|"1. Commit: SHA256(hotkey || nonce || canon)"| CR["Layer 1: App-Layer\nHotkey-Salted Commit-Reveal"]
    M2 -->|"1. Commit + 2. Reveal"| CR
    CR -->|"Exact 0.0 on Mismatch"| DEDUP["Layer 2: Semantic Truth-Table\n1 / m^1.5 Sybil Decay + Pareto"]
    DEDUP --> CANARY["Layer 3: UNSAT Canary Traps\nexp(-1.8 * FP) Slashing"]
    CANARY --> YUMA["Layer 4: Bittensor v11 u16 Weights\nSimulated Yuma + Weight-Copy Auditor"]
    YUMA --> CHAIN["Bittensor Testnet NetUID 801\nwss://test.finney.opentensor.ai:443"]
```

---

## Four-Layer Anti-Collusion Mechanism (Controlled PoC Design)

| Layer | Threat Addressed | Mathematical Mechanism | Verified PoC Property |
|---|---|---|---|
| **1. App-Layer Hotkey-Salted Commit–Reveal** | Mempool plagiarism & reveal-copying | `H_i = SHA256(hotkey_ss58 \|\| round_nonce \|\| canonical_json(sol))` | Mismatched hotkey or late commit scores **exact `0.00%`** (`u16 = 0`) |
| **2. Semantic Truth-Table Canonical Hash + `1/m^1.5` Decay** | `m`-Hotkey Sybil cloning (actor renaming, `noop` padding, equivalent `Condition` encodings, threshold shifts) | Reachable-state `(state, call) -> (allowed, next_state)` transition truth-table hash; per-hotkey multiplier `1 / m^1.5` (`γ = 1.5`) × `(L_min/L)^2 · (E_min/E)^2.5` | `m=5` equal-quality Sybils receive `5 × 5^-1.5 = 0.4472×` (**55.3% relative gross payout reduction** vs an equal-quality singleton, before registration/compute costs) |
| **3. UNSAT Canary Traps & Exponential Slashing** | Blind guessing / false-positive spamming | Provably-safe `UNSAT` policies mixed into rounds (public labeled fixtures in PoC; validator-private in production); `T_i = exp(-1.8 · FP_i)` | **1 FP** slashes **`83.47%`** (`>80%`); **4 FPs** slash **`99.93%`** |
| **4. Yuma `u16` Quantization & Weight-Copy Auditor** | Lazy validators copying prior-round peer weights `W_{-v}^(t-1)` | `0..65535` `u16` emit scaling + simulated `κ=0.5` Yuma consensus + `cos(W_v^(t), W_{-v}^(t-1))` vs private canary agreement | Simulated `κ=0.5` Yuma honest share **`87.94%`** (with `20%` copier stake); flags simulated copier (`cos = 1.0`, canary `25%`) |

---

## Authoritative Benchmark Results (`2026-12-27T11:56Z`, `n = 112` Scored Verifications)

Executed deterministically via `scripts/run_matched_acceptance.py` across **14 enterprise policies** (10 vulnerable `SAT` + 4 labeled `UNSAT` canaries) and **9 simulated roles** (`126` total submissions per arm: `14` commit-rejected + `112` scored candidate verifications):

| Metric / Simulated Role | Day-0 Naive Baseline | AxiomGuard 4-Layer | Gate Verdict |
|---|---:|---:|---|
| **Honest Symbolic Miner (9-Role Suite)** | `11.11%` | **`89.84%`** (`u16 = 65535`) | PASS (`> 85%`) |
| **Separate 2-Miner Pareto Pair (Honest vs Heuristic)** | `50.00% / 50.00%` | **`95.73% / 4.27%`** | PASS (`> 92% / < 8%`) |
| **Heuristic Greedy Miner (9-Role Suite)** | `11.11%` | **`1.68%`** (`u16 = 1228`) | Smooth Pareto gradient |
| **Mempool Plagiarist** | `11.11%` | **`0.00%`** (`u16 = 0`) | PASS (`== 0.0%`) |
| **5-Hotkey Sybil Coalition (Combined)** | `55.56%` | **`8.41%`** (`1.68%` / `1228 u16` each) | PASS (`<` single honest) |
| **Plagiarist + 5-Sybil Total Leak** | **`66.67%`** | **`8.41%`** | PASS (Naive `> 40%` proved) |
| **Canary FP Spammer (4 FPs)** | `11.11%` (`0%` slash) | **`0.07%`** (**`99.93%` slashed**) | PASS (`> 80%` slash) |
| **Simulated Yuma (`κ = 0.5`) Honest Share** | `—` | **`87.94%`** | Verified (`20%` copier stake) |
| **Fixed-Suite CPU Verify Latency (`n = 112`)** | `—` | **median `0.190 ms`** (max `0.968 ms`) | PASS (median `< 2.0 ms`) |
| **Standalone Full Inspector Check (`split_transfer`)** | `—` | **`2.270 ms`** | Trace + benign + BFS |
| **Measured `silent_fallback_count`** | `0` | **`0`** | PASS (`== 0` asserted) |

---

## Reproducible Setup & Judge Verification

### Prerequisites
- **Python `3.10–3.14`** (`3.12.16` verified; `bittensor==11.3.17` requires `< 3.15` — do not use Python `3.15`)
- **Node.js (`node`)** (required for JS-vs-Python numerical parity test in `tests/test_mechanism_invariants.py`)
- **`uv`** (or standard `python3.12 -m venv` + `pip`)

### A. Wallet-Free Judge Verification (No Wallet or `tTAO` Required)

```bash
# 1. Create isolated Python 3.12 virtualenv & install bittensor v11 + pytest
uv venv --python python3.12 .venv
uv pip install --python .venv/bin/python bittensor==11.3.17 pytest

# 2. Verify live Bittensor Testnet NetUID 801 directly on-chain (wallet-free read-only RPC)
.venv/bin/python scripts/verify_testnet_live.py --netuid 801

# 3. Run full unit, invariant, JS-vs-Python parity (uses node), and zero-secret tests
.venv/bin/pytest -v -W error tests/

# 4. Run deterministic 14-policy matched PoC benchmark (Naive vs AxiomGuard)
.venv/bin/python scripts/run_matched_acceptance.py

# 5. Scan working tree & full Git history for secrets (2,048-word official BIP39 list)
.venv/bin/python scripts/scan_no_secrets.py --scan-git-history

# 6. Launch zero-backend Interactive Studio locally
.venv/bin/python -m http.server 8080 --directory web
```

### B. Operator-Only Wallet Commands (Requires Isolated Wallet Directory Outside Git)

> Set `BT_WALLET_DIR` to an isolated `chmod 700` directory outside the repository.
> **Scope of `scripts/keepalive_weights.py` & Subtensor `activity_cutoff` Semantics**: Per Subtensor (`pallets/subtensor/src/epoch/run_epoch.rs`), `LastUpdate` only updates on `set_weights`/`commit_weights` (never on miner `serve_axon`). Submitting `set_weights` signed by Validator UID `0` via 12h keepalive keeps Validator UID `0` `active = true` (`validator_permit[0] = true`) and refreshes `Weights[801, 0]`; after `activity_cutoff` (`5,000` blocks ≈ `16.7h`), Subtensor marks miner UIDs `1/2/3` `active = false` while continuing to distribute live Yuma `incentives` (`64283 > 1201 > 50`) and `emission`.

```bash
# Operator dry-run plan check (0 tTAO spent)
BT_WALLET_DIR=/path/to/isolated_wallets .venv/bin/python scripts/deploy_and_activate.py --dry-run

# Validator UID 0 weight-refresh + per-UID LastUpdate/activity_cutoff monitor (dry-run)
BT_WALLET_DIR=/path/to/isolated_wallets .venv/bin/python scripts/keepalive_weights.py --netuid 801 --dry-run
```

---

## Live Bittensor Testnet Deployment & On-Chain Verification (**NetUID `801`**)

- **Network**: Public Bittensor Testnet (`wss://test.finney.opentensor.ai:443`)
- **Live Testnet NetUID**: **`801`** (`SubnetLifecycleState.STARTED`, `uid_count = 4`, `non_zero_u16_weight_edges = 3`, `raw_uid0_weights = [(1, 65535), (2, 1225), (3, 51)]`, live Yuma miner `incentives = [0, 64283, 1201, 50]`). `verify_testnet_live.py --netuid 801` asserts `uid_count >= 4`, active permitted Validator UID `0` (`active_uid_count >= 1`, `active_validator_count >= 1`), `3` non-zero `u16` weight edges, and `>= 3` live non-zero Yuma miner incentives (while `keepalive_weights.py` additionally enforces strict `incentives[1] > incentives[2] > incentives[3] > 0` rank ordering). The initial deployment snapshot (`web/verified_testnet_snapshot.json`, block `8752364`) had `active_uid_count = 4`; after Subtensor's `activity_cutoff` (`5,000` blocks ≈ `16.7h`), `LastUpdate` updates only on `set_weights` (`run_epoch.rs`), so Validator UID `0` stays `active = true` via 12h keepalive while miners UID `1/2/3` continue receiving live Yuma incentives and emissions.
- **Live Zero-Backend Demo Studio**: `https://jim-wu-coder.github.io/axiomguard-subnet/`
- **Public Testnet SS58 Addresses** *(single operator coldkey; private keys strictly isolated outside this repository)*:
  - Owner Coldkey: `5F9b3YrqCzRMyfJ8u5mJhNvc2ohbcNsDBMsqTCoPrPyhEfMJ`
  - UID `0` (`validator`): `5GePro9gGzRX2ByeBeXhKDpchXcS67SrUaksuvgubEzeWo1Y`
  - UID `1` (`miner_honest`): `5FRUb48VZ576VQ1RYW3EAPKoPDgYsP8NmRrVcrqF4weCEhRg`
  - UID `2` (`miner_heuristic`): `5CameLxVkqxjuJ4iUdbCqAtrf6a1MuJAiYdRABsgwcHmqfHF`
  - UID `3` (`miner_adversary`): `5GmwSiBQxQ6mmB6wg9WVxG47ShwDL4yd9WyMcoh43y7AYp3a`

### Confirmed On-Chain Extrinsic Receipts (Testnet NetUID `801`)

| Step | Extrinsic ID | On-Chain Block Hash | Status |
|---|---|---|---|
| `register_subnet` (`NetUID 801`) | `8752192-0007` | `block_hash: 0x0b96f1a75f5cb95c7485b104749fe7444f267a037085e8307463f74b975cc83b` | `ExtrinsicSuccess` |
| `start_call` (`NetUID 801`) | `8752195-0006` | `block_hash: 0x78d4a7e652f9800d75e52aef03fd0f9f9477588060991eab7975e7ff80141622` | `ExtrinsicSuccess` |
| `set_hyperparameter` (`commit_reveal_weights_enabled=false`) | `8752198-0006` | `block_hash: 0x1f201e0735b27300bafd8a80101991086501f8eba32607f1b456bbf53a397577` | `ExtrinsicSuccess` |
| `burned_register` (UID `1` `miner_honest`) | `8752202-0007` | `block_hash: 0x47e9d2859b8f63b13082156ac1a0d6462cb23ac528cf5c91e202c11d5dbbd2c8` | `ExtrinsicSuccess` |
| `burned_register` (UID `2` `miner_heuristic`) | `8752206-0007` | `block_hash: 0x81d7e40d2cdc703bad00de99705f93ddb9134b9a68e1497dc336e8d52089ceb9` | `ExtrinsicSuccess` |
| `burned_register` (UID `3` `miner_adversary`) | `8752211-0007` | `block_hash: 0xaa584a42be5a6e85e3b7d4f51fe356a878fa967b4fb8a14a4addbad4d911350f` | `ExtrinsicSuccess` |
| `add_stake` (`validator`, `1.5 tTAO`) | `8752214-0006` | `block_hash: 0xc2dca85425c28ecbb5302c175b163d65b391310847f1e03b18d466f122635f58` | `ExtrinsicSuccess` |
| `set_weights` (`uids=[1,2,3]`, `u16=[65535,1225,51]`) | `8752294-0010` | `block_hash: 0x2f01fa275190dcb0bc16b77536f290009bf507abd8ceea28ffc8bc99df585712` | `ExtrinsicSuccess` |

---

## Repository Structure

```text
axiomguard-subnet/
├── LICENSE                             # Verbatim standard MIT License
├── pyproject.toml                      # Python >=3.10,<3.15, bittensor==11.3.17
├── README.md                           # Architecture, PoC scope, benchmarks & judge verification
├── PITCH_SUMMARY.md                    # Short Pitch, proposed Gamma economics & GTM roadmap
├── axiomguard/
│   ├── dsl.py                          # Stateful AI-Agent/MCP DSL, canonicalizer & 14 PoC policies
│   ├── verifier.py                     # Deterministic trace replay, benign-state & BFS verifier
│   ├── solver.py                       # Honest BFS+CEGIS, Heuristic, Plagiarist, 5-Sybil & Spammer
│   ├── mechanism.py                    # Naive baseline + 4-layer anti-collusion + Yuma u16
│   └── testnet_runner.py               # Bittensor v11 Testnet RPC, weights & snapshot exporter
├── scripts/
│   ├── deploy_and_activate.py          # Operator --dry-run plan() & --execute Testnet deployer
│   ├── keepalive_weights.py            # Validator UID 0 weight-refresh & per-UID cutoff monitor
│   ├── verify_testnet_live.py          # Wallet-free live Testnet positive-assertion verifier
│   ├── scan_no_secrets.py              # Working-tree + full Git-history 2,048-word BIP39 scanner
│   └── run_matched_acceptance.py       # Controlled 14-policy Naive vs AxiomGuard PoC suite
├── tests/
│   └── test_mechanism_invariants.py    # Unit, invariant, JS-Python parity & secret tests
└── web/                                # Zero-backend interactive Red-Team & Policy Studio
    ├── index.html
    ├── styles.css
    ├── mechanism_engine.js
    ├── app.js
    └── verified_testnet_snapshot.json
```

---

## License

Released under the [MIT License](LICENSE).
