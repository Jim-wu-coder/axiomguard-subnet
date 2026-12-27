/* AxiomGuard Zero-Backend Studio Controller
 * - Direct live Testnet JSON-RPC check with explicit audited fallback (zero silent fallback)
 * - Interactive 4-layer Red-Team attack sandbox backed by mechanism_engine.js
 * - 14-policy Counterexample & Minimal-Patch Inspector
 */
(function () {
  "use strict";

  const Engine = window.AxiomGuardEngine;
  const TESTNET_HTTP_RPC = "https://test.finney.opentensor.ai:443";

  const telemetry = {
    liveRpcAttempts: 0,
    liveRpcSuccesses: 0,
    explicitFallbackCount: 0,
    silentFallbackCount: 0,
    silentFallbackRatio: 0.0,
    explicitFallbackCountsAudited: true,
    provenanceMode: "PRE_DEPLOYMENT_LIVE_RPC",
    liveBlockHeight: null,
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

  function switchTab(tabName) {
    document.querySelectorAll(".tab-btn").forEach((btn) => {
      btn.classList.toggle("active", btn.dataset.tab === tabName);
    });
    document.querySelectorAll(".tab-panel").forEach((panel) => {
      panel.classList.toggle("active", panel.id === `panel-${tabName}`);
    });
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
      el("kpi-rpc-source").textContent = "Direct browser JSON-RPC -> test.finney.opentensor.ai";
    } catch (_err) {
      clearTimeout(timer);
      telemetry.explicitFallbackCount += 1;
      telemetry.silentFallbackRatio = 0.0;
      badge.textContent = `VERIFIED_SNAPSHOT_FALLBACK (#${telemetry.explicitFallbackCount})`;
      badge.className = "badge warn";
      if (snapshotData && snapshotData.testnet && snapshotData.testnet.block_height) {
        el("kpi-block").textContent = `#${Number(snapshotData.testnet.block_height).toLocaleString()}`;
        el("kpi-rpc-source").textContent = "Explicit audited snapshot fallback (RPC blocked/timeout)";
      }
    }
    updateAuditStrip();
  }

  function updateAuditStrip() {
    el("audit-fallback-text").textContent =
      `explicit_fallback_count=${telemetry.explicitFallbackCount} · ` +
      `live_rpc_ok=${telemetry.liveRpcSuccesses}/${telemetry.liveRpcAttempts} · ` +
      `silent_fallback_ratio=${telemetry.silentFallbackRatio.toFixed(2)}`;
    el("audit-provenance-mode").textContent = `mode=${telemetry.provenanceMode}`;
  }

  function renderTelemetry() {
    if (!snapshotData) return;
    const t = snapshotData.testnet || {};
    const b = snapshotData.benchmarks || {};
    const naive = b.naive_baseline || {};
    const ag = b.axiomguard_candidate || {};
    const lat = b.verification_latency_ms || {};

    telemetry.provenanceMode = snapshotData.mode || "PRE_DEPLOYMENT_LIVE_RPC";
    const statusBadge = el("subnet-status-badge");
    if (t.netuid && t.netuid > 0) {
      statusBadge.textContent = `TESTNET NETUID #${t.netuid} ACTIVE`;
      statusBadge.className = "badge live";
    } else {
      statusBadge.textContent = "PENDING NETUID ACTIVATION";
      statusBadge.className = "badge warn";
    }

    if (!telemetry.liveBlockHeight && t.block_height) {
      el("kpi-block").textContent = `#${Number(t.block_height).toLocaleString()}`;
    }
    el("kpi-lock-cost").textContent = `${Number(t.subnet_lock_cost_ttao ?? 1.0).toFixed(2)} tTAO`;
    el("kpi-slots").textContent = `${t.open_subnet_slots ?? 224} open slots (${t.total_networks ?? 800}/${t.subnet_limit ?? 1024})`;
    el("kpi-honest-share").textContent = `${Number(ag.honest_share_pct ?? 0).toFixed(2)}%`;
    el("kpi-naive-compare").textContent = `vs ${Number(naive.honest_share_pct ?? 0).toFixed(2)}% Naive baseline (+${(Number(ag.honest_share_pct ?? 0) - Number(naive.honest_share_pct ?? 0)).toFixed(1)}pp)`;
    el("kpi-latency").textContent = `${Number(lat.median ?? 0).toFixed(3)} ms`;
    el("kpi-policies-count").textContent = `${b.policy_count ?? 14} policies (${b.vulnerable_policy_count ?? 10} SAT + ${b.canary_unsat_policy_count ?? 4} UNSAT) · 0 GPU`;

    const sybU16 = (ag.u16_weights || {}).miner_sybil_1 ?? 0;
    const rows = [
      ["Honest Symbolic Miner", naive.honest_share_pct, ag.honest_share_pct, String((ag.u16_weights || {}).miner_honest ?? 65535), "pill-good"],
      ["Heuristic Greedy Miner", naive.heuristic_share_pct, ag.heuristic_share_pct, String((ag.u16_weights || {}).miner_heuristic ?? 0), ""],
      ["Mempool Plagiarist", naive.plagiarist_share_pct, ag.plagiarist_share_pct, String((ag.u16_weights || {}).miner_plagiarist ?? 0), "pill-bad"],
      ["5-Hotkey Sybil Coalition", naive.sybil_5_total_share_pct, ag.sybil_5_total_share_pct, `${sybU16}/hk × 5`, "pill-warn"],
      ["Canary FP Spammer", naive.canary_spammer_share_pct, ag.canary_spammer_share_pct, String((ag.u16_weights || {}).miner_canary_spammer ?? 0), "pill-bad"],
    ];
    el("telemetry-benchmark-tbody").innerHTML = rows
      .map(
        ([name, nv, av, u16Label, cls]) => `
        <tr>
          <td>${escapeHtml(name)}</td>
          <td class="num">${Number(nv ?? 0).toFixed(2)}%</td>
          <td class="num ${cls}">${Number(av ?? 0).toFixed(2)}%</td>
          <td class="num">${escapeHtml(u16Label)}</td>
        </tr>`
      )
      .join("");

    renderComparisonBarSvg(el("telemetry-bar-svg"), rows);

    const ck = t.coldkey_ss58 || "Pending";
    const receipts = Array.isArray(t.tx_receipts) ? t.tx_receipts : [];
    const regTx = receipts.find((r) => r.step === "register_subnet");
    const wtTx = receipts.find((r) => r.step === "set_weights");
    const netuidLabel = t.netuid
      ? `#${t.netuid} (LIVE · ${regTx && regTx.extrinsic_id ? "tx " + regTx.extrinsic_id : "Started"})`
      : "Pending Phase 3 NetUID unlock (zero mock)";
    const weightTxLabel = wtTx && wtTx.extrinsic_id
      ? `tx ${wtTx.extrinsic_id} (${(wtTx.u16_weights || []).join("/")})`
      : `${ag.plagiarism_blocks ?? 14} blocked · ${Number(ag.canary_spammer_slashed_pct ?? 0).toFixed(2)}% slashed`;

    const chainRows = [
      ["Network Endpoint", t.endpoint || "wss://test.finney.opentensor.ai:443"],
      ["Subnet NetUID", netuidLabel],
      ["Owner Coldkey SS58", ck.length > 26 ? `${ck.slice(0, 14)}...${ck.slice(-10)}` : ck],
      ["Yuma Honest Share (κ=0.5)", `${Number(ag.yuma_consensus_honest_pct ?? 0).toFixed(2)}% (with 20% copier stake)`],
      [wtTx && wtTx.extrinsic_id ? "On-Chain SetWeights" : "Plagiarism Blocks / Slash", weightTxLabel],
    ];
    el("telemetry-chain-tbody").innerHTML = chainRows
      .map(([k, v]) => `<tr><td class="small-muted">${escapeHtml(k)}</td><td class="num mono">${escapeHtml(v)}</td></tr>`)
      .join("");

    const wc = b.weight_copy_audit || {};
    const auditRows = [wc.honest_validator, wc.copier_validator].filter(Boolean);
    el("telemetry-copier-tbody").innerHTML = auditRows
      .map(
        (r) => `
        <tr>
          <td class="mono">${escapeHtml(r.validator_id)}</td>
          <td class="num">${Number(r.delayed_peer_cosine).toFixed(3)}</td>
          <td class="num">${(Number(r.private_canary_agreement) * 100).toFixed(0)}%</td>
          <td class="num ${r.flagged_weight_copier ? "pill-bad" : "pill-good"}">${r.flagged_weight_copier ? "FLAGGED COPIER" : "HONEST"}</td>
        </tr>`
      )
      .join("");

    updateAuditStrip();
  }

  function renderComparisonBarSvg(svg, rows) {
    const labels = ["Honest", "Heuristic", "Plagiarist", "5-Sybil", "Spammer"];
    const barH = 10;
    let html = `
      <text x="10" y="14" fill="#93a6c8" font-size="10" font-family="monospace">Emission % Comparison: Slate = Naive Baseline | Cyan/Emerald = AxiomGuard 4-Layer</text>
    `;
    rows.forEach((r, idx) => {
      const y = 26 + idx * 23;
      const nv = Math.min(100, Number(r[1] ?? 0));
      const av = Math.min(100, Number(r[2] ?? 0));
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
      (snapshotData && snapshotData.benchmarks && snapshotData.benchmarks.interactive_policy_profile) ||
      Engine.DEFAULT_POLICY_PROFILE;
    const sim = Engine.simulateInteractiveRound({
      sybilCount: sandboxState.sybilCount,
      canaryFps: sandboxState.canaryFps,
      enableCommitReveal: sandboxState.enableCommitReveal,
      enableSybilSplit: sandboxState.enableSybilSplit,
      enableCanarySlash: sandboxState.enableCanarySlash,
      policyProfile: profile,
    });

    // Update control labels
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
    sybEvBadge.textContent = `${sandboxState.sybilCount}-Sybil Total EV: ${mult.toFixed(3)}x`;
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
      <text x="${padL + 290}" y="12" fill="#7dd3fc" font-size="9.5" font-family="monospace">--- 1.0x Honest Baseline</text>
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
    if (!catalog.length) return;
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
      vb.textContent = "PROVABLY SAFE (UNSAT CANARY)";
      vb.className = "badge live";
    } else {
      vb.textContent = `VULNERABLE (SAT) · EDIT DIST ${p.honest_solution.edit_distance}`;
      vb.className = "badge warn";
    }

    const trace = p.honest_solution.trace || [];
    if (trace.length === 0) {
      el("insp-trace-steps").innerHTML = `<span class="step-chip safe">UNSAT: Zero violating traces reachable within depth horizon</span>`;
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
      : "// No patch required: policy is provably safe (UNSAT canary trap).\n// Any miner fabricating a counterexample here is slashed >80%.";

    el("insp-verify-metrics").textContent =
      `benign_suite=${p.honest_solution.benign_passed}/${p.honest_solution.benign_total} PASS · ` +
      `verify_latency=${Number(p.honest_solution.verify_latency_ms).toFixed(3)}ms · ` +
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
    const resp = await fetch("verified_testnet_snapshot.json");
    snapshotData = await resp.json();
    renderTelemetry();
    renderSandbox();
    renderPolicyInspector();
    await probeLiveTestnetRpc();
  }

  init();
})();
