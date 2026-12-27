# AxiomGuard — Official Short Pitch & Go-To-Market Summary

**Track**: 2026 Bittensor Global Hackathon — Track 1 (`Build a Subnet`)  
**Live Bittensor Testnet NetUID**: **`801`** (`wss://test.finney.opentensor.ai:443`, `started`, `4` active UIDs, `3` non-zero `u16` weight edges; wallet-free verification via `.venv/bin/python scripts/verify_testnet_live.py --netuid 801`)  
**Live Demo Studio**: `https://jim-wu-coder.github.io/axiomguard-subnet/`  
**One-Line Pitch**: *AxiomGuard is a Proof-of-Concept Bittensor subnet that turns formal verification of stateful AI-Agent & MCP tool-authorization policies into a deterministic, CPU-verifiable digital commodity.*

---

## 1. Market Relevance: The AI-Agent Authorization Gap

Enterprises deploying tool-calling AI agents (MCP servers, treasury/payments agents, CRM/database copilots, cloud IAM automators) increasingly rely on declarative authorization guardrails. Single-call permission checks routinely fail against **multi-step stateful exploits**:

- **Confused-Deputy Secret Exfiltration**: `read_secret()` taints session state, followed by `export_external()` missing a taint check.
- **Split-Transfer Treasury Evasion**: Two `400`-unit transfers individually pass a `<= 500` check while breaching a `500` cumulative unapproved spend cap.
- **Session-Reset Approval Persistence & Sandbox Escape**: State transitions drop ticket binding or sandbox containment while retaining elevated roles or approvals.

Manual security audits are slow and costly relative to daily CI/CD policy edits. **AxiomGuard** demonstrates how decentralized solvers can continuously generate counterexample traces and sound minimal patches checked deterministically on commodity CPU.

---

## 2. Why Bittensor? (Bounded Combinatorial Search vs. Deterministic CPU Verification)

AxiomGuard exhibits a clear search-vs-verification asymmetry suited to decentralized Bittensor miners and validators:

- **Miner Work (Bounded Combinatorial Search & Patch Synthesis)**: Discovering shortest multi-step counterexample traces and synthesizing sound minimal-edit AST patches (`EditDist(P₀, P′)`) that preserve 100% of benign business workflows and state accounting invites continuous solver competition (SAT/SMT, CEGIS, symbolic execution, and learned search).
- **Validator Verification (Deterministic Pure-CPU Replay + Bounded Traversal)**: Replaying candidate traces, verifying benign state transitions, and checking bounded safety runs on commodity CPU with zero GPU and zero closed LLM APIs. In our controlled 14-policy PoC benchmark (`2026-12-27`, `n = 112` scored candidate verifications), median verification latency is **`0.190 ms`** (`0.968 ms` max), and a standalone full inspector check on `split_transfer_budget_evasion` measures **`2.270 ms`**.

---

## 3. Four-Layer Anti-Collusion Mechanism (Controlled PoC Results)

> **PoC Scope Disclosure**: Results below are from our controlled deterministic 14-policy PoC regression suite (10 vulnerable `SAT` policies + 4 public labeled `UNSAT` canaries, 9 simulated roles) — distinct from blind hidden production miner evaluation or live mainnet Yuma emissions. On Testnet `NetUID 801`, all 4 registered hotkeys share one operator coldkey, on-chain `commit_reveal_weights_enabled` is set to `false` for immediate judge inspection of `Weights[801, 0] = [(1, 65535), (2, 1225), (3, 51)]`, and observations are pre-first-epoch (`last_step = 0`, `validator_permit = [false, false, false, false]`).

1. **App-Layer Hotkey-Salted Commit–Reveal**: `SHA256(hotkey_ss58 || round_nonce || canonical_json)` drives mismatched mempool plagiarism payouts to **exact `0.00%`** (`u16 = 0`).
2. **Semantic Truth-Table Canonical Hash + `1 / m^1.5` Sybil Decay**: Collapses actor renaming, `noop` padding, equivalent `Condition` encodings, and threshold shifts into one equivalence class; `m=5` equal-quality Sybils receive `5 × 5^-1.5 = 0.4472×` (**55.3% relative gross payout reduction** vs an equal-quality singleton, before registration/compute costs).
3. **UNSAT Canary Traps & Exponential Slashing**: `exp(-1.8 · FP)` slashes **`83.47%`** on a single false positive and **`99.93%`** across 4 false positives (intended as validator-private rotating canaries in production).
4. **Simulated Yuma `u16` Parity & Weight-Copy Auditor**: Exact `0..65535` quantization plus delayed peer cosine similarity vs. private canary agreement yields **`87.94%`** simulated Yuma (`κ = 0.5`) honest share with `20%` simulated copier stake.

**Controlled PoC Comparison (`2026-12-27`, `n = 112`)**: Day-0 Naive Baseline leaks **`66.67%`** to plagiarist + 5-Sybil roles (Honest `11.11%`). AxiomGuard restores Honest Symbolic Miner to **`89.84%`** (and **`95.73% vs 4.27%`** in the separate 2-miner honest-vs-heuristic Pareto check).

---

## 4. Live Testnet NetUID `801` Traceability (All 8 Confirmed Extrinsics)

Full public SS58 addresses and reproducible judge verification commands are documented in [README.md](README.md#live-bittensor-testnet-deployment--on-chain-verification-netuid-801):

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

## 5. Proposed Post-Hackathon Economics & Go-To-Market Roadmap

> **Roadmap & Assumptions Disclosure**: The CI/CD GitHub Action and hosted Bittensor v11 Gamma billing gateway below are **proposed post-hackathon product roadmap items**, not yet live or realized revenue.

- **Proposed Demand Loop**: Enterprise CI/CD pipelines and MCP Gateways would burn AxiomGuard Alpha to mint USD-denominated **Gamma** audit credits for pull-request policy verification.
- **Illustrative Proposed Gross-Billing Scenario (Assumptions Only)**:
  - Assuming `$0.08` per policy check × `50` mid-market engineering teams × `2,000` PR checks/team/month = **`$8,000/month` in gross billings** (exact net validator margin, infrastructure/support overhead, and break-even depend on future hosting and Alpha liquidity economics, which are not modeled from CPU timing alone).
- **Phased GTM Roadmap**:
  1. **Phase 1 — Open-Source GitHub Action Wedge (Proposed Months 1–2)**: Release a free `axiomguard-action` for public MCP servers, agent tool guardrails, and Cedar-like policies.
  2. **Phase 2 — Hosted Validator Gateway & Gamma Billing (Proposed Months 3–4)**: Introduce usage-based Gamma audit credits for private enterprise repositories with zero-data-retention policy hashing.
  3. **Phase 3 — Ecosystem & Auditor Partnerships (Proposed Months 5–6)**: Integrate with enterprise AI governance gateways and autonomous Web3/Safe session-key policy auditors.
