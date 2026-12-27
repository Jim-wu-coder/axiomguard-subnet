# AxiomGuard — Official Short Pitch & Go-To-Market Summary

**Track**: 2026 Bittensor Global Hackathon — Track 1 (`Build a Subnet`)  
**Live Bittensor Testnet NetUID**: **`801`** (`wss://test.finney.opentensor.ai:443`, `started`, `4` active UIDs, verified via `scripts/verify_testnet_live.py --netuid 801`)  
**Live Demo Studio**: `https://jim-wu-coder.github.io/axiomguard-subnet/`  
**One-Line Pitch**: *AxiomGuard is a Bittensor subnet that turns formal verification of AI-Agent & MCP tool-authorization policies into a sub-2ms verifiable, anti-collusion digital commodity.*

---

## 1. Market Relevance: The AI-Agent Authorization Gap

Enterprises deploying tool-calling AI agents (MCP servers, treasury/payments agents, CRM/database copilots, cloud IAM automators) increasingly rely on declarative authorization guardrails (Cedar-style / stateful MCP policies). Yet single-call permission checks routinely fail against **multi-step stateful exploits**:

- **Confused-Deputy Secret Exfiltration**: `read_secret()` taints session state, followed by `export_external()` missing a taint check.
- **Split-Transfer Treasury Evasion**: Two `400`-unit transfers individually pass a `<= 500` check while breaching the `500` cumulative unapproved cap.
- **Session-Reset Approval Persistence & Sandbox Escape**: State transitions drop ticket binding or sandbox containment while silently preserving elevated roles/approvals.

Manual security audits cost **$15,000–$50,000 per engagement** and cannot keep pace with daily CI/CD policy edits. **AxiomGuard** automates continuous formal policy auditing and minimal-patch synthesis at pennies per pull request.

---

## 2. Why Bittensor? (NP-Hard Search vs. `< 2 ms` Verification Asymmetry)

AxiomGuard exhibits the ideal Bittensor subnet computational asymmetry:

- **Miner Work (NP-Hard / PSPACE Bounded Combinatorial Search)**: Discovering the shortest multi-step counterexample trace and synthesizing a sound minimal-edit AST patch (`EditDist(P₀, P′)`) that preserves 100% of benign business workflows is hard and continuously improvable via specialized SAT/SMT, CEGIS, symbolic execution, and learned search heuristics.
- **Validator Verification (`O(|τ|)` Pure-CPU `< 2 ms`, Objective & Deterministic)**: Replaying a candidate trace, validating strict benign state preservation, and hashing the patched policy's reachable transition truth table takes **`0.18 ms` median** on commodity CPU (`0 GPU`, `0 closed LLM APIs`, `100%` mathematically objective).

---

## 3. Anti-Collusion Incentive Design (Hardened Against Real Subnet Attacks)

Naive verification subnets fail in production because miners copy revealed answers, clone hotkeys, or spam false alarms. AxiomGuard enforces a **4-layer defense** validated on a matched 14-policy benchmark:

1. **Hotkey-Salted Commit–Reveal**: `SHA256(hotkey_ss58 || round_nonce || canonical_json)` drives mempool plagiarism payouts to **exact `0.00%`**.
2. **Canonical Equivalence-Class `1 / m^1.5` Sybil Splitting**: Actor-renaming, `noop`-padding, and condition-reordering collapse to one canonical class; splitting across `m=5` hotkeys yields `5 × 5^-1.5 = 0.4472× < 1.0×` (strictly negative EV).
3. **Seeded Hidden UNSAT Canaries**: Provably-safe policies catch false-positive spammers with `exp(-1.8 · FP)` slashing (**83.47% slashed on a single FP**, **99.93%** across 4 FPs).
4. **Yuma `u16` Parity & Weight-Copy Auditor**: Exact `0..65535` emission quantization paired with delayed peer cosine vs. private canary agreement exposes lazy weight-copying validators.

Result: Honest Pareto-optimal miners climb from **`11.11%`** (Naive baseline, where plagiarist + 5-Sybil siphon `66.67%`) to **`89.84%`** under AxiomGuard (and **`95.73%` vs `4.27%`** in head-to-head Pareto quality scoring).

---

## 4. Post-Emission Sustainability: Bittensor v11 Gamma / Subnet Services

AxiomGuard is architected to survive zero-inflation regimes via **Bittensor v11 Gamma / Subnet Services**:

- **Demand Loop**: Enterprise CI/CD pipelines (GitHub Actions / MCP Gateway plugins) burn AxiomGuard Alpha to mint USD-denominated **Gamma** audit credits per PR policy check.
- **Unit Economics**:
  - Target B2B price: **`$0.08` per formal policy audit** (`$199/mo` Pro tier for 2,500 PR audits; `$1,500/mo` Enterprise tier for unlimited MCP/IAM continuous verification).
  - Validator verification marginal cost: **`< $0.0001`** (`< 2 ms` CPU replay) → **`> 98%` gross margin** available for miner rewards and Alpha buyback-and-burn.
  - Break-even post-emission scale: **50 mid-market AI-engineering teams** generate **`$8,000–$25,000/mo`** in real non-inflationary Alpha burn.

---

## 5. Go-To-Market (GTM) Acquisition Roadmap

1. **Phase 1 — Open-Source GitHub Action Wedge (Months 1–2)**: Ship `axiomguard-action` free for public repos targeting teams building MCP servers, LangGraph/CrewAI tool policies, and AWS Cedar guardrails (instant PR diff showing counterexample traces + 1-line minimal patch).
2. **Phase 2 — Hosted Validator Gateway & Gamma Billing (Months 3–4)**: Convert private-repo security teams to usage-based Gamma credits (`$0.08/audit`) with SOC2-friendly zero-data-retention policy hashing.
3. **Phase 3 — Ecosystem & Auditor Partnerships (Months 5–6)**: Integrate with enterprise AI governance gateways and smart-contract/Web3 agent frameworks (Safe/EVM session-key policy verification) to expand addressable spend across both Web2 AI and Web3 autonomous treasury agents.
