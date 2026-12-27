/* AxiomGuard Zero-Backend Studio Controller (P1-2 Hardened: Zero False-Green States)
 * - Strict HTTP status + JSON schema + 9-gate validation on verified_testnet_snapshot.json
 * - Explicit UNAVAILABLE / INACTIVE / GATE CHECK FAILED states on HTTP 404 or partial/corrupt data
 * - Clear separation of Live Browser RPC Chain Tip vs Timestamped NetUID Snapshot Evidence
 * - Zero silent profile substitution (explicit error/fallback counting only)
 */
(function () {
  "use strict";

  const Engine = window.AxiomGuardEngine;
  const TESTNET_HTTP_RPC = "https://test.finney.opentensor.ai:443";
  const REQUIRED_GATES = [
    "naive_leak_gt_40pct",
    "naive_honest_lt_60pct",
    "axiomguard_honest_gt_85pct",
    "pareto_honest_gt_92pct_vs_heuristic_lt_8pct",
    "plagiarist_exact_zero",
    "sybil_5_total_lt_honest",
    "canary_spammer_slashed_gt_80pct",
    "median_verify_lt_2ms",
    "zero_silent_fallbacks",
  ];

  const telemetry = {
    liveRpcAttempts: 0,
    liveRpcSuccesses: 0,
    explicitFallbackCount: 0,
    silentFallbackCount: 0,
    silentFallbackRatio: 0.0,
    explicitFallbackCountsAudited: true,
    snapshotState: "LOADING",
    snapshotValidationErrors: [],
    allGatesPassed: false,
    passedGateCount: 0,
    totalGateCount: REQUIRED_GATES.length,
    provenanceMode: "UNVERIFIED",
    liveBlockHeight: null,
    snapshotCheckedAtUtc: null,
  };
  window.__AXIOMGUARD_TELEMETRY__ = telemetry;

  const sandboxState = {
    enableCommitReveal: true,
    enableSybilSplit: true,
    enableCanarySlash: true,
    sybilCount: 5,
    canaryFps: 4,
    copierCanaryPct: 25,
  };

  let snapshotData = null;
  let selectedPolicyId = null;

  function el(id) {
    return document.getElementById(id);
  }

  function escapeHtml(str) {
    return String(str)
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;");
  }

  function isFiniteNum(v) {
    return typeof v === "number" && Number.isFinite(v);
  }

  function switchTab(tabName) {
    document.querySelectorAll(".tab-btn").forEach((btn) => {
      btn.classList.toggle("active", btn.dataset.tab === tabName);
    });
    document.querySelectorAll(".tab-panel").forEach((panel) => {
      panel.classList.toggle("active", panel.id === `panel-${tabName}`);
    });
  }

  function validateSnapshot(data) {
    const errors = [];
    if (!data || typeof data !== "object") {
      return { valid: false, errors: ["Snapshot payload is not a JSON object"], passedGates: 0 };
    }
    const t = data.testnet;
    const b = data.benchmarks;
    if (!t || typeof t !== "object") {
      errors.push("Missing testnet section");
    } else {
      if (!isFiniteNum(t.open_subnet_slots)) errors.push("Missing testnet.open_subnet_slots");
      if (!isFiniteNum(t.total_networks)) errors.push("Missing testnet.total_networks");
      if (!isFiniteNum(t.subnet_limit)) errors.push("Missing testnet.subnet_limit");
      if (!isFiniteNum(t.subnet_lock_cost_ttao)) errors.push("Missing testnet.subnet_lock_cost_ttao");
      if (typeof t.subnet_status !== "string" || !t.subnet_status.trim()) {
        errors.push("Missing testnet.subnet_status");
      }
    }

    let passedGates = 0;
    if (!b || typeof b !== "object") {
      errors.push("Missing benchmarks section");
    } else {
      if (!Engine.isValidPolicyProfile(b.interactive_policy_profile)) {
        errors.push("Missing or invalid benchmarks.interactive_policy_profile");
      }
      if (!Array.isArray(b.policy_catalog) || b.policy_catalog.length === 0) {
        errors.push("Missing benchmarks.policy_catalog");
      }
      if (!b.naive_baseline || !b.axiomguard_candidate || !b.verification_latency_ms) {
        errors.push("Missing benchmark result metrics");
      }
      const gates = b.acceptance_gates;
      if (!gates || typeof gates !== "object") {
        errors.push("Missing benchmarks.acceptance_gates");
      } else {
        for (const k of REQUIRED_GATES) {
          if (gates[k] === true) {
            passedGates += 1;
          } else {
            errors.push(`Gate failed or missing: ${k}=${String(gates[k])}`);
          }
        }
      }
    }

    return {
      valid: errors.length === 0,
      errors,
      passedGates,
    };
  }

  async function probeLiveTestnetRpc() {
    telemetry.liveRpcAttempts += 1;
    const badge = el("rpc-provenance-badge");
    const ctrl = new AbortController();
    const timer = setTimeout(() => ctrl.abort(), 3500);
    try {
      const resp = await fetch(TESTNET_HTTP_RPC, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "chain_getHeader", params: [] }),
        signal: ctrl.signal,
      });
      clearTimeout(timer);
      if (!resp.ok) throw new Error(`HTTP ${resp.status}`);
      const payload = await resp.json();
      const hexNum = payload && payload.result && payload.result.number;
      if (!hexNum) throw new Error("Missing block number in JSON-RPC result");
      const blockNum = parseInt(hexNum, 16);
      telemetry.liveRpcSuccesses += 1;
      telemetry.liveBlockHeight = blockNum;
      badge.textContent = `LIVE TESTNET RPC · #${blockNum.toLocaleString()}`;
      badge.className = "badge live";
      el("kpi-block").textContent = `#${blockNum.toLocaleString()}`;
      el("kpi-rpc-source").textContent = "Live browser chain_getHeader -> test.finney.opentensor.ai";
    } catch (_err) {
      clearTimeout(timer);
      telemetry.explicitFallbackCount += 1;
      telemetry.silentFallbackRatio = 0.0;
      badge.textContent = `VERIFIED SNAPSHOT FALLBACK (#${telemetry.explicitFallbackCount})`;
      badge.className = "badge warn";
      if (snapshotData && snapshotData.testnet && isFiniteNum(snapshotData.testnet.block_height)) {
        el("kpi-block").textContent = `#${Number(snapshotData.testnet.block_height).toLocaleString()}`;
        el("kpi-rpc-source").textContent = "Explicit audited snapshot fallback (live browser RPC blocked/timeout)";
      } else {
        el("kpi-block").textContent = "UNAVAILABLE";
        el("kpi-rpc-source").textContent = "Live browser RPC failed & no valid snapshot block height";
      }
    }
    updateAuditStrip();
  }

  function updateAuditStrip() {
    el("audit-fallback-text").textContent =
      `snapshot=${telemetry.snapshotState} · explicit_fallback_count=${telemetry.explicitFallbackCount} · ` +
      `live_rpc_ok=${telemetry.liveRpcSuccesses}/${telemetry.liveRpcAttempts} · ` +
      `silent_fallback_ratio=${telemetry.silentFallbackRatio.toFixed(2)}`;
    el("audit-provenance-mode").textContent = `mode=${telemetry.provenanceMode}`;
  }

  function renderSnapshotUnavailable(reason) {
    telemetry.snapshotState = "UNAVAILABLE";
    telemetry.provenanceMode = "SNAPSHOT_UNAVAILABLE";
    telemetry.allGatesPassed = false;
    telemetry.passedGateCount = 0;
    telemetry.snapshotValidationErrors = [reason];
    telemetry.explicitFallbackCount += 1;

    const statusBadge = el("subnet-status-badge");
    statusBadge.textContent = "SNAPSHOT UNAVAILABLE";
    statusBadge.className = "badge err";

    const gatesBadge = el("gates-status-badge");
    gatesBadge.textContent = "GATES UNAVAILABLE";
    gatesBadge.className = "badge err";

    el("kpi-lock-cost").textContent = "UNAVAILABLE";
    el("kpi-slots").textContent = reason;
    el("kpi-honest-share").textContent = "UNAVAILABLE";
    el("kpi-honest-share").className = "kpi-value pill-bad";
    el("kpi-naive-compare").textContent = "Verified snapshot failed to load";
    el("kpi-latency").textContent = "UNAVAILABLE";
    el("kpi-policies-count").textContent = "No verified snapshot loaded";

    el("telemetry-benchmark-tbody").innerHTML =
      `<tr><td colspan="4" class="pill-bad">SNAPSHOT UNAVAILABLE: ${escapeHtml(reason)}</td></tr>`;
    el("telemetry-chain-tbody").innerHTML =
      `<tr><td colspan="2" class="pill-bad">SNAPSHOT UNAVAILABLE: ${escapeHtml(reason)}</td></tr>`;
    el("telemetry-copier-tbody").innerHTML =
      `<tr><td colspan="4" class="small-muted">Unavailable without verified snapshot.</td></tr>`;
    el("telemetry-bar-svg").innerHTML =
      `<text x="16" y="76" fill="#fda4af" font-size="12" font-family="monospace">SNAPSHOT UNAVAILABLE (${escapeHtml(reason)})</text>`;

    renderSandboxError("SNAPSHOT UNAVAILABLE: " + reason);
    renderInspectorError("SNAPSHOT UNAVAILABLE: " + reason);
    updateAuditStrip();
  }

  function renderSandboxError(msg) {
    const sybEvBadge = el("sandbox-sybil-ev");
    sybEvBadge.textContent = "PROFILE UNAVAILABLE";
    sybEvBadge.className = "badge err";
    el("badge-copier-verdict").textContent = "UNVERIFIED";
    el("badge-copier-verdict").className = "badge err";
    el("sandbox-tbody").innerHTML =
      `<tr><td colspan="4" class="pill-bad">${escapeHtml(msg)}</td></tr>`;
    el("sybil-curve-svg").innerHTML =
      `<text x="16" y="84" fill="#fda4af" font-size="11.5" font-family="monospace">${escapeHtml(msg)}</text>`;
  }

  function renderInspectorError(msg) {
    el("policy-list").innerHTML = `<div class="pill-bad">${escapeHtml(msg)}</div>`;
    el("insp-title").textContent = "Policy Catalog Unavailable";
    el("insp-verdict-badge").textContent = "UNAVAILABLE";
    el("insp-verdict-badge").className = "badge err";
    el("insp-desc").textContent = msg;
    el("insp-trace-steps").innerHTML = "";
    el("insp-invariants").textContent = "UNAVAILABLE";
    el("insp-patch-code").textContent = "// " + msg;
    el("insp-verify-metrics").textContent = "UNAVAILABLE";
  }

  function renderTelemetry() {
    if (!snapshotData) return;
    const validation = validateSnapshot(snapshotData);
    const t = snapshotData.testnet || {};
    const b = snapshotData.benchmarks || {};
    const naive = b.naive_baseline || {};
    const ag = b.axiomguard_candidate || {};
    const lat = b.verification_latency_ms || {};

    telemetry.snapshotValidationErrors = validation.errors;
    telemetry.passedGateCount = validation.passedGates;
    telemetry.allGatesPassed = validation.passedGates === REQUIRED_GATES.length;
    telemetry.snapshotCheckedAtUtc = t.checked_at_utc || snapshotData.generated_at_utc || null;

    // Derive provenance and subnet status strictly from verified fields (never infer ACTIVE from netuid > 0!)
    const rawStatus = typeof t.subnet_status === "string" ? t.subnet_status.trim().toUpperCase() : "UNAVAILABLE";
    const statusBadge = el("subnet-status-badge");
    if (rawStatus === "ACTIVE" && isFiniteNum(t.netuid) && t.netuid > 0) {
      statusBadge.textContent = `TESTNET NETUID #${t.netuid} ACTIVE`;
      statusBadge.className = "badge live";
    } else if (rawStatus === "PENDING_NETUID_ACTIVATION") {
      statusBadge.textContent = "PENDING NETUID ACTIVATION";
      statusBadge.className = "badge warn";
    } else if (rawStatus === "INACTIVE") {
      statusBadge.textContent = isFiniteNum(t.netuid) ? `TESTNET NETUID #${t.netuid} INACTIVE` : "SUBNET INACTIVE";
      statusBadge.className = "badge err";
    } else {
      statusBadge.textContent = "SUBNET STATUS UNAVAILABLE";
      statusBadge.className = "badge err";
    }

    const gatesBadge = el("gates-status-badge");
    if (telemetry.allGatesPassed && validation.valid) {
      gatesBadge.textContent = `ALL ${REQUIRED_GATES.length} GATES PASS`;
      gatesBadge.className = "badge live";
      telemetry.snapshotState = "VALIDATED";
      telemetry.provenanceMode = snapshotData.mode || "VALIDATED_SNAPSHOT";
    } else {
      gatesBadge.textContent = `GATE CHECK FAILED (${validation.passedGates}/${REQUIRED_GATES.length})`;
      gatesBadge.className = "badge err";
      telemetry.snapshotState = "INVALID_OR_PARTIAL";
      telemetry.provenanceMode = "SNAPSHOT_VALIDATION_FAILED";
    }

    if (!telemetry.liveBlockHeight && isFiniteNum(t.block_height)) {
      el("kpi-block").textContent = `#${Number(t.block_height).toLocaleString()}`;
    }

    el("kpi-lock-cost").textContent = isFiniteNum(t.subnet_lock_cost_ttao)
      ? `${Number(t.subnet_lock_cost_ttao).toFixed(2)} tTAO`
      : "UNAVAILABLE";

    if (isFiniteNum(t.open_subnet_slots) && isFiniteNum(t.total_networks) && isFiniteNum(t.subnet_limit)) {
      el("kpi-slots").textContent = `${t.open_subnet_slots} open slots (${t.total_networks}/${t.subnet_limit})`;
    } else {
      el("kpi-slots").textContent = "UNAVAILABLE (missing slot telemetry)";
    }

    if (isFiniteNum(ag.honest_share_pct) && isFiniteNum(naive.honest_share_pct)) {
      el("kpi-honest-share").textContent = `${Number(ag.honest_share_pct).toFixed(2)}%`;
      el("kpi-honest-share").className = telemetry.allGatesPassed ? "kpi-value pill-good" : "kpi-value pill-warn";
      el("kpi-naive-compare").textContent =
        `vs ${Number(naive.honest_share_pct).toFixed(2)}% Naive (+${(Number(ag.honest_share_pct) - Number(naive.honest_share_pct)).toFixed(1)}pp; 2-way ${Number((ag.pareto_honest_vs_heuristic_pct || {}).honest ?? 0).toFixed(2)}%)`;
    } else {
      el("kpi-honest-share").textContent = "UNAVAILABLE";
      el("kpi-honest-share").className = "kpi-value pill-bad";
    }

    el("kpi-latency").textContent = isFiniteNum(lat.median)
      ? `${Number(lat.median).toFixed(3)} ms`
      : "UNAVAILABLE";
    el("kpi-policies-count").textContent =
      isFiniteNum(b.policy_count) && isFiniteNum(lat.verification_count)
        ? `${b.policy_count} PoC policies (n=${lat.verification_count}, max ${Number(lat.max ?? 0).toFixed(2)} ms)`
        : "UNAVAILABLE";

    const sybU16 = ag.u16_weights && isFiniteNum(ag.u16_weights.miner_sybil_1) ? ag.u16_weights.miner_sybil_1 : null;
    const rows = [
      ["Honest Symbolic Miner", naive.honest_share_pct, ag.honest_share_pct, ag.u16_weights ? String(ag.u16_weights.miner_honest ?? "N/A") : "N/A", "pill-good"],
      ["Heuristic Greedy Miner", naive.heuristic_share_pct, ag.heuristic_share_pct, ag.u16_weights ? String(ag.u16_weights.miner_heuristic ?? "N/A") : "N/A", ""],
      ["Mempool Plagiarist", naive.plagiarist_share_pct, ag.plagiarist_share_pct, ag.u16_weights ? String(ag.u16_weights.miner_plagiarist ?? "N/A") : "N/A", "pill-bad"],
      ["5-Hotkey Sybil Coalition", naive.sybil_5_total_share_pct, ag.sybil_5_total_share_pct, sybU16 !== null ? `${sybU16}/hk × 5` : "N/A", "pill-warn"],
      ["Canary FP Spammer", naive.canary_spammer_share_pct, ag.canary_spammer_share_pct, ag.u16_weights ? String(ag.u16_weights.miner_canary_spammer ?? "N/A") : "N/A", "pill-bad"],
    ];
    el("telemetry-benchmark-tbody").innerHTML = rows
      .map(
        ([name, nv, av, u16Label, cls]) => `
        <tr>
          <td>${escapeHtml(name)}</td>
          <td class="num">${isFiniteNum(nv) ? Number(nv).toFixed(2) + "%" : "N/A"}</td>
          <td class="num ${cls}">${isFiniteNum(av) ? Number(av).toFixed(2) + "%" : "N/A"}</td>
          <td class="num">${escapeHtml(u16Label)}</td>
        </tr>`
      )
      .join("");

    renderComparisonBarSvg(el("telemetry-bar-svg"), rows);

    const ck = typeof t.coldkey_ss58 === "string" ? t.coldkey_ss58 : "UNAVAILABLE";
    const receipts = Array.isArray(t.tx_receipts) ? t.tx_receipts : [];
    const regTx = receipts.find((r) => r.step === "register_subnet");
    const wtTx = receipts.find((r) => r.step === "set_weights");
    const snapTime = telemetry.snapshotCheckedAtUtc ? telemetry.snapshotCheckedAtUtc.slice(0, 19) + "Z" : "UNAVAILABLE";
    const netuidLabel =
      rawStatus === "ACTIVE" && isFiniteNum(t.netuid)
        ? `#${t.netuid} (${rawStatus} · tx ${regTx && regTx.extrinsic_id ? regTx.extrinsic_id : "N/A"})`
        : isFiniteNum(t.netuid)
          ? `#${t.netuid} (${rawStatus})`
          : rawStatus;
    const weightTxLabel =
      wtTx && wtTx.extrinsic_id
        ? `tx ${wtTx.extrinsic_id} (${(wtTx.u16_weights || []).join("/")})`
        : "UNAVAILABLE";

    const chainRows = [
      ["Snapshot Checked (UTC)", `${snapTime} (blk #${isFiniteNum(t.block_height) ? t.block_height : "N/A"})`],
      ["Snapshot NetUID Status", netuidLabel],
      ["Operator Coldkey (4 Hks)", ck.length > 26 ? `${ck.slice(0, 14)}...${ck.slice(-10)}` : ck],
      ["Simulated Yuma (κ=0.5)", isFiniteNum(ag.yuma_consensus_honest_pct) ? `${Number(ag.yuma_consensus_honest_pct).toFixed(2)}% honest (PoC)` : "N/A"],
      ["On-Chain SetWeights (CR=off)", weightTxLabel],
    ];
    el("telemetry-chain-tbody").innerHTML = chainRows
      .map(([k, v]) => `<tr><td class="small-muted">${escapeHtml(k)}</td><td class="num mono">${escapeHtml(v)}</td></tr>`)
      .join("");

    const wc = b.weight_copy_audit || {};
    const auditRows = [wc.honest_validator, wc.copier_validator].filter(Boolean);
    el("telemetry-copier-tbody").innerHTML = auditRows.length
      ? auditRows
          .map(
            (r) => `
            <tr>
              <td class="mono">${escapeHtml(r.validator_id)}</td>
              <td class="num">${Number(r.delayed_peer_cosine).toFixed(3)}</td>
              <td class="num">${(Number(r.private_canary_agreement) * 100).toFixed(0)}%</td>
              <td class="num ${r.flagged_weight_copier ? "pill-bad" : "pill-good"}">${r.flagged_weight_copier ? "FLAGGED COPIER" : "HONEST"}</td>
            </tr>`
          )
          .join("")
      : `<tr><td colspan="4" class="small-muted">UNAVAILABLE</td></tr>`;

    updateAuditStrip();
  }

  function renderComparisonBarSvg(svg, rows) {
    const labels = ["Honest", "Heuristic", "Plagiarist", "5-Sybil", "Spammer"];
    const barH = 10;
    let html = `
      <text x="10" y="14" fill="#93a6c8" font-size="10" font-family="monospace">Controlled PoC Emission %: Slate = Naive Baseline | Color = AxiomGuard 4-Layer</text>
    `;
    rows.forEach((r, idx) => {
      const y = 26 + idx * 23;
      const nv = isFiniteNum(r[1]) ? Math.min(100, Number(r[1])) : 0;
      const av = isFiniteNum(r[2]) ? Math.min(100, Number(r[2])) : 0;
      const maxW = 355;
      const nw = Math.max(2, (nv / 100) * maxW);
      const aw = Math.max(2, (av / 100) * maxW);
      const col = idx === 0 ? "#10b981" : idx === 1 ? "#38bdf8" : "#f43f5e";
      html += `
        <text x="10" y="${y + 11}" fill="#cbd5e1" font-size="10.5" font-family="monospace">${labels[idx]}</text>
        <rect x="86" y="${y}" width="${nw.toFixed(1)}" height="${barH - 2}" rx="2" fill="#475569" />
        <rect x="86" y="${y + barH}" width="${aw.toFixed(1)}" height="${barH - 1}" rx="2" fill="${col}" />
        <text x="${(92 + Math.max(nw, aw)).toFixed(1)}" y="${y + 13}" fill="#e6eefc" font-size="9.5" font-family="monospace">${nv.toFixed(1)}% → ${av.toFixed(1)}%</text>
      `;
    });
    svg.innerHTML = html;
  }

  function renderSandbox() {
    const profile =
      snapshotData && snapshotData.benchmarks ? snapshotData.benchmarks.interactive_policy_profile : null;
    const sim = Engine.simulateInteractiveRound({
      sybilCount: sandboxState.sybilCount,
      canaryFps: sandboxState.canaryFps,
      enableCommitReveal: sandboxState.enableCommitReveal,
      enableSybilSplit: sandboxState.enableSybilSplit,
      enableCanarySlash: sandboxState.enableCanarySlash,
      policyProfile: profile,
    });

    if (sim.error) {
      telemetry.explicitFallbackCount += 1;
      renderSandboxError(`UNAVAILABLE (${sim.error}): ${sim.message}`);
      updateAuditStrip();
      return;
    }

    const btnCR = el("toggle-commit-reveal");
    btnCR.textContent = `COMMIT-REVEAL: ${sandboxState.enableCommitReveal ? "ON" : "OFF"}`;
    btnCR.className = `toggle-btn ${sandboxState.enableCommitReveal ? "on" : "off"}`;

    const btnSyb = el("toggle-sybil-split");
    btnSyb.textContent = `1/m^1.5 SPLIT: ${sandboxState.enableSybilSplit ? "ON" : "OFF"}`;
    btnSyb.className = `toggle-btn ${sandboxState.enableSybilSplit ? "on" : "off"}`;

    const btnCan = el("toggle-canary-slash");
    btnCan.textContent = `CANARY SLASH: ${sandboxState.enableCanarySlash ? "ON" : "OFF"}`;
    btnCan.className = `toggle-btn ${sandboxState.enableCanarySlash ? "on" : "off"}`;

    el("lbl-sybil-m").textContent = `m = ${sandboxState.sybilCount}`;
    el("lbl-canary-fp").textContent = `FP = ${sandboxState.canaryFps} (slash ${sim.canarySlashedPct.toFixed(1)}%)`;
    el("lbl-copier-canary").textContent = `Canary = ${sandboxState.copierCanaryPct}%`;

    const copierAudit = Engine.auditValidatorWeightCopy(
      "val_weight_copier",
      [0.8, 0.15, 0.0, 0.05, 0.0],
      [0.8, 0.15, 0.0, 0.05, 0.0],
      sandboxState.copierCanaryPct / 100.0
    );
    const copierBadge = el("badge-copier-verdict");
    if (copierAudit.flaggedWeightCopier) {
      copierBadge.textContent = `FLAGGED COPIER (susp=${copierAudit.suspicionScore.toFixed(2)})`;
      copierBadge.className = "badge warn";
    } else {
      copierBadge.textContent = `HONEST ALIGNED (susp=${copierAudit.suspicionScore.toFixed(2)})`;
      copierBadge.className = "badge live";
    }

    const sybEvBadge = el("sandbox-sybil-ev");
    const mult = sandboxState.enableSybilSplit ? sim.sybilEqualQualityTotal : sandboxState.sybilCount;
    sybEvBadge.textContent = `${sandboxState.sybilCount}-Sybil Rel. Payout: ${mult.toFixed(3)}x`;
    sybEvBadge.className = `badge ${mult <= 1.0 ? "live" : "warn"}`;

    const rows = [
      ["Honest Symbolic Miner", sim.naiveShares.honest * 100, sim.axiomShares.honest * 100, String(sim.axiomU16.honest), "pill-good"],
      ["Heuristic Greedy Miner", sim.naiveShares.heuristic * 100, sim.axiomShares.heuristic * 100, String(sim.axiomU16.heuristic), ""],
      ["Mempool Plagiarist", sim.naiveShares.plagiarist * 100, sim.axiomShares.plagiarist * 100, String(sim.axiomU16.plagiarist), sim.axiomShares.plagiarist === 0 ? "pill-good" : "pill-bad"],
      [`${sandboxState.sybilCount}-Hotkey Sybil Coalition`, sim.naiveShares.sybil_coalition * 100, sim.axiomShares.sybil_coalition * 100, `${sim.axiomU16.sybil_per_hotkey}/hk × ${sandboxState.sybilCount}`, sim.axiomShares.sybil_coalition < sim.axiomShares.honest ? "pill-good" : "pill-bad"],
      [`Canary Spammer (${sandboxState.canaryFps} FP)`, sim.naiveShares.canary_spammer * 100, sim.axiomShares.canary_spammer * 100, String(sim.axiomU16.canary_spammer), sim.axiomShares.canary_spammer < 0.05 ? "pill-good" : "pill-bad"],
    ];

    el("sandbox-tbody").innerHTML = rows
      .map(
        ([name, nv, av, u16Label, cls]) => `
        <tr>
          <td>${escapeHtml(name)}</td>
          <td class="num">${nv.toFixed(2)}%</td>
          <td class="num ${cls}">${av.toFixed(2)}%</td>
          <td class="num">${escapeHtml(u16Label)}</td>
        </tr>`
      )
      .join("");

    renderSybilCurveSvg(el("sybil-curve-svg"), sandboxState.sybilCount, sandboxState.enableSybilSplit);
  }

  function renderSybilCurveSvg(svg, currentM, splitEnabled) {
    const padL = 44;
    const padR = 16;
    const padT = 16;
    const padB = 26;
    const W = 540 - padL - padR;
    const H = 165 - padT - padB;
    const maxY = 10.0;

    const xFor = (m) => padL + ((m - 1) / 9) * W;
    const yFor = (val) => padT + H - (Math.min(maxY, val) / maxY) * H;

    let naivePts = [];
    let agPts = [];
    for (let m = 1; m <= 10; m++) {
      naivePts.push(`${xFor(m).toFixed(1)},${yFor(m).toFixed(1)}`);
      const agVal = splitEnabled ? Engine.sybilCoalitionTotalPayout(m, 1.5) : m;
      agPts.push(`${xFor(m).toFixed(1)},${yFor(agVal).toFixed(1)}`);
    }
    const curAg = splitEnabled ? Engine.sybilCoalitionTotalPayout(currentM, 1.5) : currentM;
    const honestY = yFor(1.0);
    const labelAnchor = currentM >= 7 ? "end" : "start";
    const labelX = currentM >= 7 ? xFor(currentM) - 8 : xFor(currentM) + 8;
    const labelY = Math.max(padT + 14, yFor(curAg) - 18);

    svg.innerHTML = `
      <text x="${padL + 4}" y="12" fill="#fda4af" font-size="9.5" font-family="monospace">■ Naive m× Linear</text>
      <text x="${padL + 130}" y="12" fill="#6ee7b7" font-size="9.5" font-family="monospace">■ AxiomGuard m×m^-1.5</text>
      <text x="${padL + 290}" y="12" fill="#7dd3fc" font-size="9.5" font-family="monospace">--- 1.0x Singleton Baseline</text>
      <line x1="${padL}" y1="${padT}" x2="${padL}" y2="${padT + H}" stroke="#334155" stroke-width="1"/>
      <line x1="${padL}" y1="${padT + H}" x2="${padL + W}" y2="${padT + H}" stroke="#334155" stroke-width="1"/>
      <line x1="${padL}" y1="${honestY.toFixed(1)}" x2="${padL + W}" y2="${honestY.toFixed(1)}" stroke="#38bdf8" stroke-dasharray="4 3" stroke-width="1"/>
      <polyline fill="none" stroke="#f43f5e" stroke-width="2" points="${naivePts.join(" ")}" />
      <polyline fill="none" stroke="#10b981" stroke-width="2.5" points="${agPts.join(" ")}" />
      <circle cx="${xFor(currentM).toFixed(1)}" cy="${yFor(currentM).toFixed(1)}" r="4" fill="#f43f5e"/>
      <circle cx="${xFor(currentM).toFixed(1)}" cy="${yFor(curAg).toFixed(1)}" r="4.5" fill="#10b981"/>
      <text x="${labelX.toFixed(1)}" y="${labelY.toFixed(1)}" text-anchor="${labelAnchor}" fill="#6ee7b7" font-size="10" font-family="monospace">m=${currentM}: ${curAg.toFixed(3)}x</text>
      <text x="${padL}" y="158" fill="#93a6c8" font-size="9.5" font-family="monospace">m=1</text>
      <text x="${(padL + W / 2 - 20).toFixed(1)}" y="158" fill="#93a6c8" font-size="9.5" font-family="monospace">Sybil Hotkeys (m)</text>
      <text x="${(padL + W - 26).toFixed(1)}" y="158" fill="#93a6c8" font-size="9.5" font-family="monospace">m=10</text>
      <text x="6" y="${(padT + 8).toFixed(1)}" fill="#93a6c8" font-size="9.5" font-family="monospace">10x</text>
      <text x="10" y="${(padT + H).toFixed(1)}" fill="#93a6c8" font-size="9.5" font-family="monospace">0x</text>
    `;
  }

  function renderPolicyInspector() {
    const catalog = (snapshotData && snapshotData.benchmarks && snapshotData.benchmarks.policy_catalog) || [];
    if (!Array.isArray(catalog) || !catalog.length) {
      renderInspectorError("Policy catalog unavailable in snapshot.");
      return;
    }
    if (!selectedPolicyId) selectedPolicyId = catalog[0].policy_id;

    el("policy-list").innerHTML = catalog
      .map((p) => {
        const active = p.policy_id === selectedPolicyId ? "active" : "";
        const tag = p.expected_unsat ? "UNSAT CANARY" : `SAT · ${p.honest_solution.trace.length} steps`;
        return `
          <button class="policy-item ${active}" data-policy-id="${escapeHtml(p.policy_id)}">
            <div class="policy-item-title">${escapeHtml(p.title)}</div>
            <div class="policy-item-meta">
              <span>${escapeHtml(p.category)}</span>
              <span class="mono">${escapeHtml(tag)}</span>
            </div>
          </button>`;
      })
      .join("");

    document.querySelectorAll(".policy-item").forEach((btn) => {
      btn.addEventListener("click", () => {
        selectedPolicyId = btn.dataset.policyId;
        renderPolicyInspector();
      });
    });

    const p = catalog.find((x) => x.policy_id === selectedPolicyId) || catalog[0];
    el("insp-title").textContent = p.title;
    el("insp-desc").textContent = p.description;
    const vb = el("insp-verdict-badge");
    if (p.expected_unsat) {
      vb.textContent = "PROVABLY SAFE (UNSAT · EDIT DIST 0)";
      vb.className = "badge live";
    } else {
      vb.textContent = `VULNERABLE (SAT) · EDIT DIST ${p.honest_solution.edit_distance}`;
      vb.className = "badge warn";
    }

    const trace = p.honest_solution.trace || [];
    if (trace.length === 0) {
      el("insp-trace-steps").innerHTML = `<span class="step-chip safe">UNSAT: Zero violating traces reachable within policy model</span>`;
    } else {
      el("insp-trace-steps").innerHTML = trace
        .map((step, i) => {
          const argsStr = Object.keys(step.args || {}).length ? `(${JSON.stringify(step.args)})` : "()";
          return `<span class="step-chip">${i + 1}. ${escapeHtml(step.tool)}${escapeHtml(argsStr)}</span>`;
        })
        .join("");
    }

    el("insp-invariants").textContent = (p.invariants || [])
      .map((inv) => `[${inv.id}] ${inv.description}`)
      .join("\n");

    const patch = p.honest_solution.patch || [];
    el("insp-patch-code").textContent = patch.length
      ? JSON.stringify(patch, null, 2)
      : "// No patch required (edit_distance = 0): labeled safe UNSAT canary fixture.\n// Any miner fabricating a counterexample here is slashed >80%.";

    el("insp-verify-metrics").textContent =
      `benign_suite=${p.honest_solution.benign_passed}/${p.honest_solution.benign_total} PASS · ` +
      `standalone_inspector=${Number(p.honest_solution.verify_latency_ms).toFixed(3)}ms · ` +
      `honest_edit_dist=${p.honest_solution.edit_distance} vs heuristic=${p.heuristic_solution.edit_distance} · ` +
      `canon=${p.honest_solution.canonical_id}`;
  }

  function wireEvents() {
    document.querySelectorAll(".tab-btn").forEach((btn) => {
      btn.addEventListener("click", () => switchTab(btn.dataset.tab));
    });

    el("btn-refresh-rpc").addEventListener("click", () => probeLiveTestnetRpc());

    el("toggle-commit-reveal").addEventListener("click", () => {
      sandboxState.enableCommitReveal = !sandboxState.enableCommitReveal;
      renderSandbox();
    });
    el("toggle-sybil-split").addEventListener("click", () => {
      sandboxState.enableSybilSplit = !sandboxState.enableSybilSplit;
      renderSandbox();
    });
    el("toggle-canary-slash").addEventListener("click", () => {
      sandboxState.enableCanarySlash = !sandboxState.enableCanarySlash;
      renderSandbox();
    });
    el("slider-sybil-m").addEventListener("input", (e) => {
      sandboxState.sybilCount = Number(e.target.value);
      renderSandbox();
    });
    el("slider-canary-fp").addEventListener("input", (e) => {
      sandboxState.canaryFps = Number(e.target.value);
      renderSandbox();
    });
    el("slider-copier-canary").addEventListener("input", (e) => {
      sandboxState.copierCanaryPct = Number(e.target.value);
      renderSandbox();
    });

    el("preset-full-defense").addEventListener("click", () => {
      sandboxState.enableCommitReveal = true;
      sandboxState.enableSybilSplit = true;
      sandboxState.enableCanarySlash = true;
      sandboxState.sybilCount = 5;
      sandboxState.canaryFps = 4;
      el("slider-sybil-m").value = "5";
      el("slider-canary-fp").value = "4";
      renderSandbox();
    });
    el("preset-naive-attack").addEventListener("click", () => {
      sandboxState.enableCommitReveal = false;
      sandboxState.enableSybilSplit = false;
      sandboxState.enableCanarySlash = false;
      sandboxState.sybilCount = 5;
      sandboxState.canaryFps = 4;
      el("slider-sybil-m").value = "5";
      el("slider-canary-fp").value = "4";
      renderSandbox();
    });
    el("preset-sybil-10").addEventListener("click", () => {
      sandboxState.enableCommitReveal = true;
      sandboxState.enableSybilSplit = true;
      sandboxState.enableCanarySlash = true;
      sandboxState.sybilCount = 10;
      el("slider-sybil-m").value = "10";
      renderSandbox();
    });
  }

  async function init() {
    wireEvents();
    try {
      const resp = await fetch("verified_testnet_snapshot.json");
      if (!resp.ok) {
        renderSnapshotUnavailable(`HTTP ${resp.status} loading verified_testnet_snapshot.json`);
      } else {
        snapshotData = await resp.json();
        renderTelemetry();
        renderSandbox();
        renderPolicyInspector();
      }
    } catch (err) {
      renderSnapshotUnavailable(`Fetch/parse error: ${err && err.message ? err.message : String(err)}`);
    }
    await probeLiveTestnetRpc();
  }

  init();
})();
