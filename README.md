# AxiomGuard — Verifiable AI-Agent Authorization Counterexample & Minimal-Patch Subnet

> **2026 Bittensor Global Hackathon · Track 1: Build a Subnet**  
> MIT-Licensed · Pure-CPU `<2 ms` Deterministic Verification · Bittensor v11 (`bittensor==11.3.17`)

**AxiomGuard** turns enterprise AI-Agent & MCP tool-authorization auditing into a verifiable Bittensor digital commodity. Miners compete in an NP-hard bounded combinatorial search space to find:

1. The **shortest multi-step counterexample trace** that breaks a stateful authorization policy invariant, and
2. The **minimal-edit sound AST patch** (`EditDist(P₀, P′)`) that blocks all violations while passing **100% of benign enterprise workflows** — or accurately certify **UNSAT** on provably-safe canary policies.

Validators replay every candidate trace and patch deterministically on pure CPU in **< 0.1 ms median (< 2 ms hard SLA)** with **zero GPU, zero closed API calls, and zero subjective judge bias**.

---

## Architecture

```mermaid
flowchart LR
    ENT["Enterprise AI-Agent / MCP Policy (P0)\n+ Benign Workflows + Safety Invariants"] --> VAL["AxiomGuard Validator\n(Pure CPU <2ms Replay + Seeded UNSAT Canaries)"]
    VAL -->|"Round Nonce + Policy Batch"| M1["Honest Symbolic Miner\n(BFS + CEGIS)"]
    VAL -->|"Round Nonce + Policy Batch"| M2["Heuristic / Adversarial Miners\n(Greedy / Plagiarist / 5-Sybil / Spammer)"]
    M1 -->|"1. Commit: SHA256(hotkey || nonce || canon)"| CR["Layer 1: Hotkey-Salted\nCommit-Reveal Gate"]
    M2 -->|"1. Commit + 2. Reveal"| CR
    CR -->|"Exact 0.0 on Replay"| DEDUP["Layer 2: Canonical AST/Trace\n1 / m^1.5 Sybil Splitting + Pareto"]
    DEDUP --> CANARY["Layer 3: Hidden UNSAT Canaries\nexp(-1.8 * FP) Slashing"]
    CANARY --> YUMA["Layer 4: Bittensor v11 u16 Weights\nYuma Consensus + Weight-Copy Auditor"]
    YUMA --> CHAIN["Bittensor Testnet\nwss://test.finney.opentensor.ai:443"]
```

---

## Four-Layer Anti-Collusion Incentive Mechanism

| Layer | Threat Neutralized | Mathematical Mechanism | Verified Property |
|---|---|---|---|
| **1. Hotkey-Salted Commit–Reveal** | Mempool plagiarism & reveal-copying | `H_i = SHA256(hotkey_ss58 \|\| round_nonce \|\| canonical_json(sol))` | Mismatched hotkey or late commit scores **exact `0.00%`** |
| **2. Canonical Equivalence-Class `1/m^1.5` Decay + Pareto** | `m`-Hotkey Sybil cloning (even with actor renaming, `noop` padding, and condition reordering) | Variable/padding-invariant `CanonicalHash(τ, ΔP)`; per-hotkey multiplier `1 / m^1.5` (`γ = 1.5`) × `(L_min/L)^2 · (E_min/E)^2.5` | `m=5` Sybils earn total `5 × 5^-1.5 = 0.4472× < 1.0×` (strictly negative EV) |
| **3. Hidden UNSAT Canary Traps** | Blind guessing / false-positive spamming | Hidden provably-safe `UNSAT` policies mixed into every round; trust `T_i = exp(-1.8 · FP_i)` | Even **1 single FP** slashes **83.47%** (`>80%`); 4 FPs slash **99.93%** |
| **4. Yuma `u16` Quantization & Weight-Copy Auditor** | Lazy validators copying prior-round peer weights `W_{-v}^(t-1)` | Exact `0..65535` `u16` emit scaling + `κ`-clipped Yuma consensus + `cos(W_v^(t), W_{-v}^(t-1))` vs private canary agreement | Flags lazy weight copiers (`cos = 1.0`, canary `25%`) while preserving `>92%` honest emissions |

---

## Matched Acceptance Results (Day-0 Naive Baseline vs AxiomGuard 4-Layer)

Executed deterministically across **14 enterprise AI-Agent / MCP security policies** (10 multi-step vulnerable policies + 4 provably-safe `UNSAT` canaries) via `scripts/run_matched_acceptance.py`:

| Metric / Participant | Day-0 Naive Baseline | AxiomGuard 4-Layer | Gate Verdict |
|---|---:|---:|---|
| **Honest Symbolic Miner** | `11.11%` | **`89.84%`** (`u16 = 65535`) | PASS (`> 85%`) |
| **Pareto Pair (Honest vs Heuristic)** | `50.00% / 50.00%` | **`95.73% / 4.27%`** | PASS (`> 92% / < 8%`) |
| **Mempool Plagiarist** | `11.11%` | **`0.00%`** (`u16 = 0`) | PASS (`== 0.0%`) |
| **5-Hotkey Sybil Coalition (Combined)** | `55.56%` | **`8.41%`** (`1.68%` / `1228 u16` each) | PASS (`<` single honest) |
| **Plagiarist + 5-Sybil Total Leak** | **`66.67%`** | **`8.41%`** | PASS (Naive `> 40%` proved) |
| **Canary FP Spammer** | `11.11%` (`0%` slash) | **`0.07%`** (**`99.93%` slashed**) | PASS (`> 80%` slash) |
| **Median CPU Verification Latency** | `< 0.2 ms` | **`0.184 ms`** (max `0.89 ms`) | PASS (`< 2.0 ms`) |
| **Silent Fallbacks** | `0` | **`0`** | PASS (`0` silent fallbacks) |

---

## One-Command Reproducible Setup (Python 3.12 + Bittensor v11)

> **Important**: `bittensor==11.3.17` requires `Python >=3.10,<3.15` (do not use Python 3.15).

```bash
# 1. Create isolated Python 3.12 virtualenv & install bittensor v11 + pytest
uv venv --python /opt/homebrew/bin/python3.12 .venv
uv pip install --python .venv/bin/python bittensor==11.3.17 pytest

# 2. Run full invariant, mechanism, JS-vs-Python parity, and zero-secret tests
.venv/bin/pytest -v -W error tests/

# 3. Run deterministic matched acceptance suite (Naive Baseline vs AxiomGuard)
.venv/bin/python scripts/run_matched_acceptance.py

# 4. Run zero-secret audit across working tree & full git history
.venv/bin/python scripts/scan_no_secrets.py --scan-git-history

# 5. Inspect live Bittensor Testnet RPC & dry-run deployment plan (0 tTAO spent)
.venv/bin/python scripts/deploy_and_activate.py --dry-run

# 6. Launch zero-backend Interactive Red-Team & Policy Studio locally
.venv/bin/python -m http.server 8080 --directory web
```

---

## Live Bittensor Testnet Deployment & On-Chain Verification (**NetUID `801`**)

- **Network**: Public Bittensor Testnet (`wss://test.finney.opentensor.ai:443`)
- **Live Testnet NetUID**: **`801`** (`SubnetLifecycleState.STARTED`, `4` registered active UIDs)
- **Live Zero-Backend Demo Studio**: `https://jim-wu-coder.github.io/axiomguard-subnet/`
- **Public Testnet SS58 Addresses** *(keys strictly isolated outside this repository)*:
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

### Judge One-Command Live Verification

```bash
.venv/bin/python scripts/verify_testnet_live.py --netuid 801
```

---

## Repository Structure

```text
axiomguard-subnet/
├── LICENSE                             # Standard MIT License
├── pyproject.toml                      # Python >=3.10,<3.15, bittensor==11.3.17
├── README.md                           # Architecture, math, benchmarks & setup
├── PITCH_SUMMARY.md                    # Short Pitch, Gamma economics & GTM roadmap
├── axiomguard/
│   ├── dsl.py                          # Stateful AI-Agent/MCP DSL, canonicalizer & 14 policies
│   ├── verifier.py                     # <2ms deterministic trace & minimal-patch verifier
│   ├── solver.py                       # Honest BFS+CEGIS, Heuristic, Plagiarist, 5-Sybil & Spammer
│   ├── mechanism.py                    # Naive baseline + 4-layer anti-collusion + Yuma u16
│   └── testnet_runner.py               # Bittensor v11 Testnet RPC, weights & snapshot exporter
├── scripts/
│   ├── deploy_and_activate.py          # Safe --dry-run plan() & Phase 3 --execute deployer
│   ├── verify_testnet_live.py          # Positive-assertion live Testnet verifier
│   ├── scan_no_secrets.py              # Working-tree + full git-history secret scanner
│   └── run_matched_acceptance.py       # Matched Naive vs AxiomGuard benchmark suite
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
