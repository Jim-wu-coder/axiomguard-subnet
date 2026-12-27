/* AxiomGuard Zero-Backend Studio Controller (P1-2 Hardened: Complete Snapshot Consistency)
 * - Strict HTTP status + complete JSON schema + 9-gate + cross-field consistency validation
 * - Zero fabricated 0.00 numeric defaults; missing/inconsistent metrics render UNAVAILABLE
 * - Exact SAT catalog <-> interactive_policy_profile completeness & unique ID parity
 * - Reconciles benchmarks.silent_fallback_count with Gate 9 and displayed silent ratio
 * - Cross-checks subnet_status, netuid, lifecycle_state, and subnet_evidence consistency
 * - Derives Policy Inspector benign PASS/FAIL and SAT patch validity strictly from data
 * - Separates rpcFallbackCount from snapshotValidationErrorCount; NEVER labels unverified data
 *   as "VERIFIED SNAPSHOT FALLBACK"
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
    rpcFallbackCount: 0,
    explicitFallbackCount: 0,
    snapshotValidationErrorCount: 0,
    sandboxUnavailableCount: 0,
    silentFallbackCount: null,
    silentFallbackRatio: null,
    explicitFallbackCountsAudited: true,
    snapshotState: "LOADING",
    snapshotValid: false,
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
  let lastValidation = null;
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

  function isLifecycleActiveStr(v) {
    if (typeof v !== "string") return false;
    const s = v.trim().toLowerCase();
    return s === "started" || s === "active" || s === "subnetlifecyclestate.started";
  }

  function switchTab(tabName) {
    document.querySelectorAll(".tab-btn").forEach((btn) => {
      btn.classList.toggle("active", btn.dataset.tab === tabName);
    });
    document.querySelectorAll(".tab-panel").forEach((panel) => {
      panel.classList.toggle("active", panel.id === `panel-${tabName}`);
    });
  }

  function getSatPolicyIds(catalog) {
    if (!Array.isArray(catalog)) return [];
    return catalog
      .filter((p) => p && typeof p === "object" && p.expected_unsat === false && typeof p.policy_id === "string" && p.policy_id.trim())
      .map((p) => p.policy_id);
  }

  function validatePolicyItem(p) {
    const errs = [];
    if (!p || typeof p !== "object") {
      return ["Catalog entry is not an object"];
    }
    const pid = typeof p.policy_id === "string" ? p.policy_id : "<unknown>";
    const hs = p.honest_solution;
    if (!hs || typeof hs !== "object") {
      errs.push(`Policy ${pid}: missing honest_solution`);
      return errs;
    }
    const bp = hs.benign_passed;
    const bt = hs.benign_total;
    if (!isFiniteNum(bp) || !isFiniteNum(bt) || bt <= 0 || bp < 0 || bp > bt) {
      errs.push(`Policy ${pid}: invalid benign suite counts (${bp}/${bt})`);
    } else if (bp !== bt) {
      errs.push(`Policy ${pid}: benign suite failed (${bp}/${bt})`);
    }
    if (!isFiniteNum(hs.edit_distance) || hs.edit_distance < 0) {
      errs.push(`Policy ${pid}: invalid edit_distance`);
    }
    if (!isFiniteNum(hs.verify_latency_ms) || hs.verify_latency_ms < 0) {
      errs.push(`Policy ${pid}: invalid verify_latency_ms`);
    }
    const patch = hs.patch;
    const trace = hs.trace;
    if (p.expected_unsat === false) {
      if (!Array.isArray(patch) || patch.length === 0) {
        errs.push(`Policy ${pid}: SAT policy missing non-empty patch array`);
      }
      if (!Array.isArray(trace) || trace.length === 0) {
        errs.push(`Policy ${pid}: SAT policy missing counterexample trace`);
      }
      if (isFiniteNum(hs.edit_distance) && hs.edit_distance <= 0) {
        errs.push(`Policy ${pid}: SAT policy has non-positive edit_distance`);
      }
    } else if (p.expected_unsat === true) {
      if (hs.edit_distance !== 0 || (Array.isArray(patch) && patch.length > 0) || (Array.isArray(trace) && trace.length > 0)) {
        errs.push(`Policy ${pid}: UNSAT canary inconsistent with edit_distance=0 / empty trace & patch`);
      }
    } else {
      errs.push(`Policy ${pid}: missing boolean expected_unsat`);
    }
    return errs;
  }

  function validateSnapshot(data) {
    const errors = [];
    const gateResults = {};
    for (const k of REQUIRED_GATES) gateResults[k] = false;

    if (!data || typeof data !== "object") {
      return {
        valid: false,
        errors: ["Snapshot payload is not a JSON object"],
        passedGates: 0,
        gateResults,
        subnetConsistentActive: false,
        subnetInconsistent: true,
        satPolicyIds: [],
        profileValid: false,
        silentFallbackCount: null,
        silentFallbackRatio: null,
      };
    }

    const t = data.testnet;
    const b = data.benchmarks;
    let subnetConsistentActive = false;
    let subnetInconsistent = false;

    if (!t || typeof t !== "object") {
      errors.push("Missing testnet section");
      subnetInconsistent = true;
    } else {
      if (!isFiniteNum(t.block_height) || t.block_height <= 0) errors.push("Missing or invalid testnet.block_height");
      if (!isFiniteNum(t.open_subnet_slots)) errors.push("Missing testnet.open_subnet_slots");
      if (!isFiniteNum(t.total_networks)) errors.push("Missing testnet.total_networks");
      if (!isFiniteNum(t.subnet_limit)) errors.push("Missing testnet.subnet_limit");
      if (!isFiniteNum(t.subnet_lock_cost_ttao)) errors.push("Missing testnet.subnet_lock_cost_ttao");
      if (typeof t.subnet_status !== "string" || !t.subnet_status.trim()) {
        errors.push("Missing testnet.subnet_status");
      }

      const rawStatus = typeof t.subnet_status === "string" ? t.subnet_status.trim().toUpperCase() : "";
      const ev = t.subnet_evidence;
      if (rawStatus === "ACTIVE") {
        const netuidOk = isFiniteNum(t.netuid) && t.netuid > 0;
        const evObjOk = Boolean(ev && typeof ev === "object");
        const evNetuidOk = evObjOk && isFiniteNum(ev.netuid) && ev.netuid === t.netuid;
        const topLifeOk = isLifecycleActiveStr(t.lifecycle_state);
        const evLifeOk = evObjOk && isLifecycleActiveStr(ev.lifecycle_state);
        const evActiveOk = evObjOk && ev.subnet_is_active === true;

        if (netuidOk && evObjOk && evNetuidOk && topLifeOk && evLifeOk && evActiveOk) {
          subnetConsistentActive = true;
        } else {
          subnetInconsistent = true;
          errors.push(
            `Inconsistent ACTIVE subnet evidence (netuid=${t.netuid}, lifecycle_state=${t.lifecycle_state}, ` +
              `evidence.netuid=${ev && ev.netuid}, evidence.lifecycle_state=${ev && ev.lifecycle_state}, ` +
              `evidence.subnet_is_active=${ev && ev.subnet_is_active})`
          );
        }
      } else if (rawStatus === "INACTIVE") {
        subnetInconsistent = false;
        errors.push(`Subnet status is INACTIVE (lifecycle_state=${t.lifecycle_state})`);
      } else if (rawStatus !== "PENDING_NETUID_ACTIVATION") {
        subnetInconsistent = true;
        errors.push(`Unrecognized testnet.subnet_status=${String(t.subnet_status)}`);
      }
    }

    let satPolicyIds = [];
    let profileValid = false;
    let silentCount = null;
    let silentRatio = null;

    if (!b || typeof b !== "object") {
      errors.push("Missing benchmarks section");
    } else {
      if (!isFiniteNum(b.policy_count) || b.policy_count <= 0) {
        errors.push("Missing or invalid benchmarks.policy_count");
      }

      // Catalog validation
      if (!Array.isArray(b.policy_catalog) || b.policy_catalog.length === 0) {
        errors.push("Missing benchmarks.policy_catalog");
      } else {
        if (isFiniteNum(b.policy_count) && b.policy_catalog.length !== b.policy_count) {
          errors.push(`policy_catalog length (${b.policy_catalog.length}) != policy_count (${b.policy_count})`);
        }
        satPolicyIds = getSatPolicyIds(b.policy_catalog);
        if (satPolicyIds.length === 0) {
          errors.push("policy_catalog contains zero SAT policies");
        }
        for (const p of b.policy_catalog) {
          const pErrs = validatePolicyItem(p);
          for (const e of pErrs) errors.push(e);
        }
      }

      // Strict interactive_policy_profile completeness & unique SAT ID parity
      profileValid = Engine.isValidPolicyProfile(b.interactive_policy_profile, satPolicyIds);
      if (!profileValid) {
        errors.push(
          `interactive_policy_profile missing, truncated, or mismatched against ${satPolicyIds.length} SAT catalog entries`
        );
      }

      // Required displayed numeric metrics (ZERO fabricated 0.00 defaults)
      const naive = b.naive_baseline;
      const ag = b.axiomguard_candidate;
      const lat = b.verification_latency_ms;

      const reqNaive = [
        "honest_share_pct",
        "heuristic_share_pct",
        "plagiarist_share_pct",
        "sybil_5_total_share_pct",
        "canary_spammer_share_pct",
        "plagiarist_plus_sybil_leak_pct",
      ];
      if (!naive || typeof naive !== "object") {
        errors.push("Missing benchmarks.naive_baseline");
      } else {
        for (const f of reqNaive) {
          if (!isFiniteNum(naive[f])) errors.push(`Missing finite naive_baseline.${f}`);
        }
      }

      const reqAg = [
        "honest_share_pct",
        "heuristic_share_pct",
        "plagiarist_share_pct",
        "sybil_5_total_share_pct",
        "canary_spammer_share_pct",
        "canary_spammer_slashed_pct",
        "yuma_consensus_honest_pct",
      ];
      if (!ag || typeof ag !== "object") {
        errors.push("Missing benchmarks.axiomguard_candidate");
      } else {
        for (const f of reqAg) {
          if (!isFiniteNum(ag[f])) errors.push(`Missing finite axiomguard_candidate.${f}`);
        }
        const pareto = ag.pareto_honest_vs_heuristic_pct;
        if (!pareto || typeof pareto !== "object" || !isFiniteNum(pareto.honest) || !isFiniteNum(pareto.heuristic)) {
          errors.push("Missing finite axiomguard_candidate.pareto_honest_vs_heuristic_pct");
        }
        const u16 = ag.u16_weights;
        const reqU16 = ["miner_honest", "miner_heuristic", "miner_plagiarist", "miner_sybil_1", "miner_canary_spammer"];
        if (!u16 || typeof u16 !== "object") {
          errors.push("Missing axiomguard_candidate.u16_weights");
        } else {
          for (const f of reqU16) {
            if (!isFiniteNum(u16[f])) errors.push(`Missing finite u16_weights.${f}`);
          }
        }
      }

      if (!lat || typeof lat !== "object") {
        errors.push("Missing benchmarks.verification_latency_ms");
      } else {
        if (!isFiniteNum(lat.median)) errors.push("Missing finite verification_latency_ms.median");
        if (!isFiniteNum(lat.max)) errors.push("Missing finite verification_latency_ms.max");
        if (!isFiniteNum(lat.verification_count) || lat.verification_count <= 0) {
          errors.push("Missing finite verification_latency_ms.verification_count");
        }
      }

      // Reconcile silent_fallback_count strictly
      if (!isFiniteNum(b.silent_fallback_count) || b.silent_fallback_count < 0) {
        errors.push("Missing or invalid benchmarks.silent_fallback_count");
      } else {
        silentCount = b.silent_fallback_count;
        const denom = isFiniteNum(b.total_submissions_per_arm) && b.total_submissions_per_arm > 0
          ? b.total_submissions_per_arm
          : isFiniteNum(lat && lat.verification_count) && lat.verification_count > 0
            ? lat.verification_count
            : 1;
        silentRatio = silentCount / denom;
        if (silentCount > 0) {
          errors.push(`Observed non-zero silent_fallback_count=${silentCount} (ratio=${silentRatio.toFixed(4)})`);
        }
      }

      // Reconcile all 9 acceptance gates against BOTH reported booleans AND actual displayed metrics
      const gates = b.acceptance_gates;
      if (!gates || typeof gates !== "object") {
        errors.push("Missing benchmarks.acceptance_gates");
      } else {
        const pareto = ag && ag.pareto_honest_vs_heuristic_pct;
        const computedReconcile = {
          naive_leak_gt_40pct: Boolean(naive && isFiniteNum(naive.plagiarist_plus_sybil_leak_pct) && naive.plagiarist_plus_sybil_leak_pct > 40.0),
          naive_honest_lt_60pct: Boolean(naive && isFiniteNum(naive.honest_share_pct) && naive.honest_share_pct < 60.0),
          axiomguard_honest_gt_85pct: Boolean(ag && isFiniteNum(ag.honest_share_pct) && ag.honest_share_pct > 85.0),
          pareto_honest_gt_92pct_vs_heuristic_lt_8pct: Boolean(
            pareto && isFiniteNum(pareto.honest) && isFiniteNum(pareto.heuristic) && pareto.honest > 92.0 && pareto.heuristic < 8.0
          ),
          plagiarist_exact_zero: Boolean(ag && isFiniteNum(ag.plagiarist_share_pct) && ag.plagiarist_share_pct === 0.0),
          sybil_5_total_lt_honest: Boolean(
            ag && isFiniteNum(ag.sybil_5_total_share_pct) && isFiniteNum(ag.honest_share_pct) && ag.sybil_5_total_share_pct < ag.honest_share_pct
          ),
          canary_spammer_slashed_gt_80pct: Boolean(ag && isFiniteNum(ag.canary_spammer_slashed_pct) && ag.canary_spammer_slashed_pct > 80.0),
          median_verify_lt_2ms: Boolean(lat && isFiniteNum(lat.median) && lat.median < 2.0),
          zero_silent_fallbacks: Boolean(silentCount === 0),
        };
        for (const k of REQUIRED_GATES) {
          const ok = gates[k] === true && computedReconcile[k] === true;
          gateResults[k] = ok;
          if (!ok) {
            errors.push(`Gate failed or contradicted: ${k} (flag=${String(gates[k])}, metric_ok=${String(computedReconcile[k])})`);
          }
        }
      }
    }

    const passedGates = REQUIRED_GATES.filter((k) => gateResults[k] === true).length;
    return {
      valid: errors.length === 0 && passedGates === REQUIRED_GATES.length,
      errors,
      passedGates,
      gateResults,
      subnetConsistentActive,
      subnetInconsistent,
      satPolicyIds,
      profileValid,
      silentFallbackCount: silentCount,
      silentFallbackRatio: silentRatio,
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
      telemetry.rpcFallbackCount += 1;
      telemetry.explicitFallbackCount = telemetry.rpcFallbackCount;
      if (telemetry.snapshotValid && snapshotData && snapshotData.testnet && isFiniteNum(snapshotData.testnet.block_height)) {
        badge.textContent = `VERIFIED SNAPSHOT FALLBACK (#${telemetry.rpcFallbackCount})`;
        badge.className = "badge warn";
        el("kpi-block").textContent = `#${Number(snapshotData.testnet.block_height).toLocaleString()}`;
        el("kpi-rpc-source").textContent = "Explicit audited snapshot fallback (live browser RPC blocked/timeout)";
      } else {
        badge.textContent = `RPC UNAVAILABLE (NO VERIFIED SNAPSHOT · #${telemetry.rpcFallbackCount})`;
        badge.className = "badge err";
        el("kpi-block").textContent = "UNAVAILABLE";
        el("kpi-rpc-source").textContent = "Live browser RPC failed & snapshot unavailable or failed validation";
      }
    }
    updateAuditStrip();
  }

  function updateAuditStrip() {
    const ratioLabel = isFiniteNum(telemetry.silentFallbackRatio)
      ? telemetry.silentFallbackRatio.toFixed(telemetry.silentFallbackRatio > 0 ? 4 : 2)
      : "UNAVAILABLE";
    el("audit-fallback-text").textContent =
      `snapshot=${telemetry.snapshotState} · snapshot_errors=${telemetry.snapshotValidationErrorCount} · ` +
      `rpc_fallback=${telemetry.rpcFallbackCount} · live_rpc_ok=${telemetry.liveRpcSuccesses}/${telemetry.liveRpcAttempts} · ` +
      `silent_fallback_ratio=${ratioLabel}`;
    el("audit-provenance-mode").textContent = `mode=${telemetry.provenanceMode}`;
  }

  function renderSnapshotUnavailable(reason) {
    telemetry.snapshotState = "UNAVAILABLE";
    telemetry.snapshotValid = false;
    telemetry.provenanceMode = "SNAPSHOT_UNAVAILABLE";
    telemetry.allGatesPassed = false;
    telemetry.passedGateCount = 0;
    telemetry.snapshotValidationErrors = [reason];
    telemetry.snapshotValidationErrorCount = 1;
    telemetry.silentFallbackCount = null;
    telemetry.silentFallbackRatio = null;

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
    lastValidation = validation;
    const t = snapshotData.testnet || {};
    const b = snapshotData.benchmarks || {};
    const naive = b.naive_baseline || {};
    const ag = b.axiomguard_candidate || {};
    const lat = b.verification_latency_ms || {};

    telemetry.snapshotValidationErrors = validation.errors;
    telemetry.snapshotValidationErrorCount = validation.errors.length;
    telemetry.passedGateCount = validation.passedGates;
    telemetry.allGatesPassed = validation.passedGates === REQUIRED_GATES.length;
    telemetry.snapshotValid = validation.valid;
    telemetry.silentFallbackCount = validation.silentFallbackCount;
    telemetry.silentFallbackRatio = validation.silentFallbackRatio;
    telemetry.snapshotCheckedAtUtc = t.checked_at_utc || snapshotData.generated_at_utc || null;

    // Derive subnet status strictly from cross-checked lifecycle + subnet_evidence
    // Only issue green "live" badge when the ENTIRE snapshot passed complete consistency validation!
    const rawStatus = typeof t.subnet_status === "string" ? t.subnet_status.trim().toUpperCase() : "UNAVAILABLE";
    const statusBadge = el("subnet-status-badge");
    if (validation.subnetConsistentActive && validation.valid) {
      statusBadge.textContent = `TESTNET NETUID #${t.netuid} ACTIVE`;
      statusBadge.className = "badge live";
    } else if (validation.subnetConsistentActive && !validation.valid) {
      statusBadge.textContent = `TESTNET NETUID #${t.netuid} (SNAPSHOT INVALID)`;
      statusBadge.className = "badge warn";
    } else if (rawStatus === "ACTIVE" && validation.subnetInconsistent) {
      statusBadge.textContent = isFiniteNum(t.netuid)
        ? `TESTNET NETUID #${t.netuid} INACTIVE / INCONSISTENT`
        : "SUBNET INACTIVE / INCONSISTENT";
      statusBadge.className = "badge err";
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
    if (validation.valid) {
      gatesBadge.textContent = `ALL ${REQUIRED_GATES.length} GATES PASS`;
      gatesBadge.className = "badge live";
      telemetry.snapshotState = "VALIDATED";
      telemetry.provenanceMode = snapshotData.mode || "VALIDATED_SNAPSHOT";
    } else {
      gatesBadge.textContent =
        validation.passedGates < REQUIRED_GATES.length
          ? `GATE CHECK FAILED (${validation.passedGates}/${REQUIRED_GATES.length})`
          : `SNAPSHOT VALIDATION FAILED (${validation.errors.length} err)`;
      gatesBadge.className = "badge err";
      telemetry.snapshotState = "INVALID_OR_PARTIAL";
      telemetry.provenanceMode = "SNAPSHOT_VALIDATION_FAILED";
    }

    if (!telemetry.liveBlockHeight) {
      el("kpi-block").textContent = isFiniteNum(t.block_height)
        ? `#${Number(t.block_height).toLocaleString()}`
        : "UNAVAILABLE";
    }

    el("kpi-lock-cost").textContent = isFiniteNum(t.subnet_lock_cost_ttao)
      ? `${Number(t.subnet_lock_cost_ttao).toFixed(2)} tTAO`
      : "UNAVAILABLE";

    if (isFiniteNum(t.open_subnet_slots) && isFiniteNum(t.total_networks) && isFiniteNum(t.subnet_limit)) {
      el("kpi-slots").textContent = `${t.open_subnet_slots} open slots (${t.total_networks}/${t.subnet_limit})`;
    } else {
      el("kpi-slots").textContent = "UNAVAILABLE (missing slot telemetry)";
    }

    const paretoHonest = ag.pareto_honest_vs_heuristic_pct && ag.pareto_honest_vs_heuristic_pct.honest;
    if (isFiniteNum(ag.honest_share_pct) && isFiniteNum(naive.honest_share_pct)) {
      el("kpi-honest-share").textContent = `${Number(ag.honest_share_pct).toFixed(2)}%`;
      el("kpi-honest-share").className = validation.valid ? "kpi-value pill-good" : "kpi-value pill-warn";
      const paretoText = isFiniteNum(paretoHonest) ? `2-way ${Number(paretoHonest).toFixed(2)}%` : "2-way UNAVAILABLE";
      el("kpi-naive-compare").textContent =
        `vs ${Number(naive.honest_share_pct).toFixed(2)}% Naive (+${(Number(ag.honest_share_pct) - Number(naive.honest_share_pct)).toFixed(1)}pp; ${paretoText})`;
    } else {
      el("kpi-honest-share").textContent = "UNAVAILABLE";
      el("kpi-honest-share").className = "kpi-value pill-bad";
      el("kpi-naive-compare").textContent = "UNAVAILABLE";
    }

    el("kpi-latency").textContent = isFiniteNum(lat.median)
      ? `${Number(lat.median).toFixed(3)} ms`
      : "UNAVAILABLE";
    if (isFiniteNum(b.policy_count) && isFiniteNum(lat.verification_count) && isFiniteNum(lat.max)) {
      el("kpi-policies-count").textContent =
        `${b.policy_count} PoC policies (n=${lat.verification_count}, max ${Number(lat.max).toFixed(2)} ms)`;
    } else {
      el("kpi-policies-count").textContent = "UNAVAILABLE (missing latency telemetry)";
    }

    const sybU16 = ag.u16_weights && isFiniteNum(ag.u16_weights.miner_sybil_1) ? ag.u16_weights.miner_sybil_1 : null;
    const rows = [
      ["Honest Symbolic Miner", naive.honest_share_pct, ag.honest_share_pct, ag.u16_weights && isFiniteNum(ag.u16_weights.miner_honest) ? String(ag.u16_weights.miner_honest) : "UNAVAILABLE", "pill-good"],
      ["Heuristic Greedy Miner", naive.heuristic_share_pct, ag.heuristic_share_pct, ag.u16_weights && isFiniteNum(ag.u16_weights.miner_heuristic) ? String(ag.u16_weights.miner_heuristic) : "UNAVAILABLE", ""],
      ["Mempool Plagiarist", naive.plagiarist_share_pct, ag.plagiarist_share_pct, ag.u16_weights && isFiniteNum(ag.u16_weights.miner_plagiarist) ? String(ag.u16_weights.miner_plagiarist) : "UNAVAILABLE", "pill-bad"],
      ["5-Hotkey Sybil Coalition", naive.sybil_5_total_share_pct, ag.sybil_5_total_share_pct, sybU16 !== null ? `${sybU16}/hk × 5` : "UNAVAILABLE", "pill-warn"],
      ["Canary FP Spammer", naive.canary_spammer_share_pct, ag.canary_spammer_share_pct, ag.u16_weights && isFiniteNum(ag.u16_weights.miner_canary_spammer) ? String(ag.u16_weights.miner_canary_spammer) : "UNAVAILABLE", "pill-bad"],
    ];
    el("telemetry-benchmark-tbody").innerHTML = rows
      .map(
        ([name, nv, av, u16Label, cls]) => `
        <tr>
          <td>${escapeHtml(name)}</td>
          <td class="num">${isFiniteNum(nv) ? Number(nv).toFixed(2) + "%" : "UNAVAILABLE"}</td>
          <td class="num ${cls}">${isFiniteNum(av) ? Number(av).toFixed(2) + "%" : "UNAVAILABLE"}</td>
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
      validation.subnetConsistentActive
        ? `#${t.netuid} (ACTIVE · tx ${regTx && regTx.extrinsic_id ? regTx.extrinsic_id : "UNAVAILABLE"})`
        : rawStatus === "ACTIVE" && validation.subnetInconsistent
          ? `#${isFiniteNum(t.netuid) ? t.netuid : "?"} (INACTIVE / INCONSISTENT)`
          : isFiniteNum(t.netuid)
            ? `#${t.netuid} (${rawStatus})`
            : rawStatus;
    const weightTxLabel =
      wtTx && wtTx.extrinsic_id && Array.isArray(wtTx.u16_weights)
        ? `tx ${wtTx.extrinsic_id} (${wtTx.u16_weights.join("/")})`
        : "UNAVAILABLE";

    const chainRows = [
      ["Snapshot Checked (UTC)", `${snapTime} (blk #${isFiniteNum(t.block_height) ? t.block_height : "UNAVAILABLE"})`],
      ["Snapshot NetUID Status", netuidLabel],
      ["Operator Coldkey (4 Hks)", ck.length > 26 ? `${ck.slice(0, 14)}...${ck.slice(-10)}` : ck],
      ["Simulated Yuma (κ=0.5)", isFiniteNum(ag.yuma_consensus_honest_pct) ? `${Number(ag.yuma_consensus_honest_pct).toFixed(2)}% honest (PoC)` : "UNAVAILABLE"],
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
              <td class="num">${isFiniteNum(r.delayed_peer_cosine) ? Number(r.delayed_peer_cosine).toFixed(3) : "UNAVAILABLE"}</td>
              <td class="num">${isFiniteNum(r.private_canary_agreement) ? (Number(r.private_canary_agreement) * 100).toFixed(0) + "%" : "UNAVAILABLE"}</td>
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
      const hasNv = isFiniteNum(r[1]);
      const hasAv = isFiniteNum(r[2]);
      const nv = hasNv ? Math.min(100, Number(r[1])) : 0;
      const av = hasAv ? Math.min(100, Number(r[2])) : 0;
      const maxW = 355;
      const nw = Math.max(2, (nv / 100) * maxW);
      const aw = Math.max(2, (av / 100) * maxW);
      const col = idx === 0 ? "#10b981" : idx === 1 ? "#38bdf8" : "#f43f5e";
      const valText = hasNv && hasAv ? `${nv.toFixed(1)}% → ${av.toFixed(1)}%` : "UNAVAILABLE";
      html += `
        <text x="10" y="${y + 11}" fill="#cbd5e1" font-size="10.5" font-family="monospace">${labels[idx]}</text>
        <rect x="86" y="${y}" width="${nw.toFixed(1)}" height="${barH - 2}" rx="2" fill="#475569" />
        <rect x="86" y="${y + barH}" width="${aw.toFixed(1)}" height="${barH - 1}" rx="2" fill="${col}" />
        <text x="${(92 + Math.max(nw, aw)).toFixed(1)}" y="${y + 13}" fill="#e6eefc" font-size="9.5" font-family="monospace">${valText}</text>
      `;
    });
    svg.innerHTML = html;
  }

  function renderSandbox() {
    const profile =
      snapshotData && snapshotData.benchmarks ? snapshotData.benchmarks.interactive_policy_profile : null;
    const expectedSatIds = lastValidation ? lastValidation.satPolicyIds : [];
    const sim = Engine.simulateInteractiveRound({
      sybilCount: sandboxState.sybilCount,
      canaryFps: sandboxState.canaryFps,
      enableCommitReveal: sandboxState.enableCommitReveal,
      enableSybilSplit: sandboxState.enableSybilSplit,
      enableCanarySlash: sandboxState.enableCanarySlash,
      policyProfile: profile,
      expectedSatPolicyIds: expectedSatIds,
    });

    if (sim.error) {
      telemetry.sandboxUnavailableCount += 1;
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
        const traceLen = p.honest_solution && Array.isArray(p.honest_solution.trace) ? p.honest_solution.trace.length : 0;
        const tag = p.expected_unsat ? "UNSAT CANARY" : `SAT · ${traceLen} steps`;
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
    const hs = p.honest_solution || {};
    const hss = p.heuristic_solution || {};
    el("insp-title").textContent = p.title || "UNAVAILABLE";
    el("insp-desc").textContent = p.description || "";

    const bp = hs.benign_passed;
    const bt = hs.benign_total;
    const benignAllPassed = isFiniteNum(bp) && isFiniteNum(bt) && bt > 0 && bp === bt;
    const benignLabel = isFiniteNum(bp) && isFiniteNum(bt)
      ? `${bp}/${bt} ${benignAllPassed ? "PASS" : "FAIL"}`
      : "UNAVAILABLE";

    const trace = Array.isArray(hs.trace) ? hs.trace : [];
    const patch = Array.isArray(hs.patch) ? hs.patch : null;
    const vb = el("insp-verdict-badge");

    if (p.expected_unsat === true) {
      if (hs.edit_distance === 0 && trace.length === 0 && (!patch || patch.length === 0) && benignAllPassed) {
        vb.textContent = "PROVABLY SAFE (UNSAT · EDIT DIST 0)";
        vb.className = "badge live";
      } else {
        vb.textContent = "UNSAT DATA INVALID / INCONSISTENT";
        vb.className = "badge err";
      }
    } else if (!patch || patch.length === 0) {
      vb.textContent = "PATCH DATA INVALID / UNAVAILABLE";
      vb.className = "badge err";
    } else if (!benignAllPassed) {
      vb.textContent = `BENIGN SUITE FAIL (${bp}/${bt})`;
      vb.className = "badge err";
    } else {
      vb.textContent = `VULNERABLE (SAT) · EDIT DIST ${hs.edit_distance}`;
      vb.className = "badge warn";
    }

    if (p.expected_unsat === true && trace.length === 0) {
      el("insp-trace-steps").innerHTML = `<span class="step-chip safe">UNSAT: Zero violating traces reachable within policy model</span>`;
    } else if (trace.length > 0) {
      el("insp-trace-steps").innerHTML = trace
        .map((step, i) => {
          const argsStr = Object.keys(step.args || {}).length ? `(${JSON.stringify(step.args)})` : "()";
          return `<span class="step-chip">${i + 1}. ${escapeHtml(step.tool)}${escapeHtml(argsStr)}</span>`;
        })
        .join("");
    } else {
      el("insp-trace-steps").innerHTML = `<span class="step-chip">TRACE DATA UNAVAILABLE / INVALID</span>`;
    }

    el("insp-invariants").textContent = (p.invariants || [])
      .map((inv) => `[${inv.id}] ${inv.description}`)
      .join("\n");

    if (p.expected_unsat === true) {
      el("insp-patch-code").textContent =
        "// No patch required (edit_distance = 0): labeled safe UNSAT canary fixture.\n" +
        "// Any miner fabricating a counterexample here is slashed >80%.";
    } else if (patch && patch.length > 0) {
      el("insp-patch-code").textContent = JSON.stringify(patch, null, 2);
    } else {
      el("insp-patch-code").textContent =
        "// PATCH DATA INVALID / UNAVAILABLE: SAT policy requires a non-empty verified patch array.";
    }

    const latText = isFiniteNum(hs.verify_latency_ms) ? `${Number(hs.verify_latency_ms).toFixed(3)}ms` : "UNAVAILABLE";
    const hEd = isFiniteNum(hs.edit_distance) ? hs.edit_distance : "UNAVAILABLE";
    const heuEd = isFiniteNum(hss.edit_distance) ? hss.edit_distance : "UNAVAILABLE";
    el("insp-verify-metrics").textContent =
      `benign_suite=${benignLabel} · standalone_inspector=${latText} · ` +
      `honest_edit_dist=${hEd} vs heuristic=${heuEd} · canon=${hs.canonical_id || "UNAVAILABLE"}`;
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
