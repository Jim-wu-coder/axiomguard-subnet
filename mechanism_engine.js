/* AxiomGuard Deterministic Mechanism Engine (Browser + Node CommonJS).
 * Exact numerical port of axiomguard/mechanism.py for zero-backend interactive
 * Red-Team simulation & cross-language pytest parity verification (<1e-9).
 *
 * P1-2 hardening: ZERO silent profile substitution. simulateInteractiveRound
 * requires an explicit valid policyProfile array; if missing or malformed,
 * it returns { error: "MISSING_POLICY_PROFILE", explicit_fallback_used: true }.
 */
(function (root, factory) {
  if (typeof module === "object" && module.exports) {
    module.exports = factory();
  } else {
    root.AxiomGuardEngine = factory();
  }
})(typeof globalThis !== "undefined" ? globalThis : this, function () {
  "use strict";

  const U16_MAX = 65535;

  function sybilPerHotkeyMultiplier(clusterSize, gamma = 1.5) {
    if (clusterSize <= 0) return 0.0;
    return 1.0 / Math.pow(clusterSize, gamma);
  }

  function sybilCoalitionTotalPayout(clusterSize, gamma = 1.5) {
    if (clusterSize <= 0) return 0.0;
    return clusterSize * sybilPerHotkeyMultiplier(clusterSize, gamma);
  }

  function canaryTrustMultiplier(falsePositives, slashLambda = 1.8) {
    if (falsePositives <= 0) return 1.0;
    return Math.exp(-slashLambda * falsePositives);
  }

  function paretoQualityScore(
    traceLen,
    minTraceLen,
    editDist,
    minEditDist,
    alphaTrace = 2.0,
    alphaEdit = 2.5
  ) {
    if (traceLen <= 0 || minTraceLen <= 0) return 0.0;
    const tRatio = Math.min(1.0, minTraceLen / traceLen);
    const eRatio = Math.min(1.0, Math.max(1, minEditDist) / Math.max(1, editDist));
    return Math.pow(tRatio, alphaTrace) * Math.pow(eRatio, alphaEdit);
  }

  function normalizeShares(scores) {
    const keys = Object.keys(scores);
    let total = 0.0;
    for (const k of keys) {
      total += Math.max(0.0, Number(scores[k]) || 0.0);
    }
    const out = {};
    for (const k of keys) {
      out[k] = total > 0.0 ? Math.max(0.0, Number(scores[k]) || 0.0) / total : 0.0;
    }
    return out;
  }

  function quantizeWeightsU16(scores) {
    const keys = Object.keys(scores);
    let maxVal = 0.0;
    const cleaned = {};
    for (const k of keys) {
      const v = Math.max(0.0, Number(scores[k]) || 0.0);
      cleaned[k] = v;
      if (v > maxVal) maxVal = v;
    }
    const out = {};
    for (const k of keys) {
      out[k] =
        maxVal > 0.0
          ? Math.min(U16_MAX, Math.max(0, Math.round((cleaned[k] / maxVal) * U16_MAX)))
          : 0;
    }
    return out;
  }

  function cosineSimilarity(vecA, vecB) {
    if (!vecA || !vecB || vecA.length !== vecB.length || vecA.length === 0) return 0.0;
    let dot = 0.0;
    let na = 0.0;
    let nb = 0.0;
    for (let i = 0; i < vecA.length; i++) {
      dot += vecA[i] * vecB[i];
      na += vecA[i] * vecA[i];
      nb += vecB[i] * vecB[i];
    }
    const denom = Math.sqrt(na) * Math.sqrt(nb);
    return denom > 1e-12 ? dot / denom : 0.0;
  }

  function auditValidatorWeightCopy(
    validatorId,
    currentWeights,
    priorPeerMeanWeights,
    privateCanaryAgreement,
    cosineThreshold = 0.92,
    canaryMinAgreement = 0.7
  ) {
    const delayedPeerCosine = cosineSimilarity(currentWeights, priorPeerMeanWeights);
    const clampedCanary = Math.max(0.0, Math.min(1.0, privateCanaryAgreement));
    const suspicionScore = delayedPeerCosine * (1.0 - clampedCanary);
    const flaggedWeightCopier =
      delayedPeerCosine >= cosineThreshold && clampedCanary < canaryMinAgreement;
    return {
      validatorId,
      delayedPeerCosine,
      privateCanaryAgreement: clampedCanary,
      suspicionScore,
      flaggedWeightCopier,
    };
  }

  function isValidPolicyProfile(profile, expectedSatPolicyIds) {
    if (!Array.isArray(profile) || profile.length === 0) return false;
    const seenIds = new Set();
    for (const p of profile) {
      if (!p || typeof p !== "object") return false;
      if (typeof p.policy_id !== "string" || !p.policy_id.trim()) return false;
      if (seenIds.has(p.policy_id)) return false;
      seenIds.add(p.policy_id);
      if (!Number.isFinite(Number(p.honest_trace_len)) || Number(p.honest_trace_len) <= 0) return false;
      if (!Number.isFinite(Number(p.heur_trace_len)) || Number(p.heur_trace_len) <= 0) return false;
      if (!Number.isFinite(Number(p.honest_edit_dist)) || Number(p.honest_edit_dist) <= 0) return false;
      if (!Number.isFinite(Number(p.heur_edit_dist)) || Number(p.heur_edit_dist) <= 0) return false;
      if (typeof p.heur_shares_class_with_honest !== "boolean") return false;
    }
    if (expectedSatPolicyIds !== undefined && expectedSatPolicyIds !== null) {
      const expectedList = Array.isArray(expectedSatPolicyIds)
        ? expectedSatPolicyIds
        : Array.from(expectedSatPolicyIds);
      if (expectedList.length === 0) return false;
      const expectedSet = new Set(expectedList);
      if (expectedSet.size !== expectedList.length) return false;
      if (seenIds.size !== expectedSet.size) return false;
      for (const id of expectedSet) {
        if (!seenIds.has(id)) return false;
      }
    }
    return true;
  }

  /**
   * Simulate side-by-side Naive Baseline vs AxiomGuard 4-Layer Mechanism
   * over an explicit validated policyProfile (matches Python to <1e-9).
   * Never silently substitutes a default profile when missing, truncated, or mismatched.
   */
  function simulateInteractiveRound(opts) {
    const profile = opts && opts.policyProfile;
    const expectedSatPolicyIds = opts ? opts.expectedSatPolicyIds : undefined;
    if (!isValidPolicyProfile(profile, expectedSatPolicyIds)) {
      return {
        error: "MISSING_POLICY_PROFILE",
        explicit_fallback_used: true,
        message: "interactive_policy_profile is missing, truncated, or mismatched against SAT catalog.",
      };
    }

    const sybilCount = Math.max(1, Math.min(10, Number(opts.sybilCount ?? 5)));
    const canaryFps = Math.max(0, Math.min(6, Number(opts.canaryFps ?? 4)));
    const enableCommitReveal = opts.enableCommitReveal !== false;
    const enableSybilSplit = opts.enableSybilSplit !== false;
    const enableCanarySlash = opts.enableCanarySlash !== false;
    const gamma = Number(opts.gamma ?? 1.5);
    const slashLambda = Number(opts.slashLambda ?? 1.8);
    const nTasks = profile.length;

    const naiveRaw = {
      honest: nTasks * 1.0,
      heuristic: nTasks * 1.0,
      plagiarist: nTasks * 1.0,
      sybil_coalition: sybilCount * nTasks * 1.0,
      canary_spammer: nTasks * 1.0,
    };
    const naiveShares = normalizeShares(naiveRaw);

    let honestBase = 0.0;
    let heurBase = 0.0;
    let plagBase = 0.0;
    let sybilPerHkBase = 0.0;
    let spamBase = 0.0;

    for (const p of profile) {
      const minTrace = Math.min(p.honest_trace_len, p.heur_trace_len);
      const minEdit = Math.min(p.honest_edit_dist, p.heur_edit_dist);
      const qHonest = paretoQualityScore(p.honest_trace_len, minTrace, p.honest_edit_dist, minEdit, 2.0, 2.5);
      const qHeur = paretoQualityScore(p.heur_trace_len, minTrace, p.heur_edit_dist, minEdit, 2.0, 2.5);

      const plagInClass = enableCommitReveal ? 0 : 1;
      let mHonest;
      let mHeur;
      if (p.heur_shares_class_with_honest) {
        const shared = 3 + sybilCount + plagInClass;
        mHonest = shared;
        mHeur = shared;
      } else {
        mHonest = 2 + plagInClass;
        mHeur = 1 + sybilCount;
      }

      const multHonest = enableSybilSplit ? sybilPerHotkeyMultiplier(mHonest, gamma) : 1.0;
      const multHeur = enableSybilSplit ? sybilPerHotkeyMultiplier(mHeur, gamma) : 1.0;

      honestBase += qHonest * multHonest;
      spamBase += qHonest * multHonest;
      if (!enableCommitReveal) {
        plagBase += qHonest * multHonest;
      }
      heurBase += qHeur * multHeur;
      sybilPerHkBase += qHeur * multHeur;
    }

    const spamTrust = enableCanarySlash ? canaryTrustMultiplier(canaryFps, slashLambda) : 1.0;

    const axiomRaw = {
      honest: honestBase,
      heuristic: heurBase,
      plagiarist: plagBase,
      sybil_coalition: sybilCount * sybilPerHkBase,
      canary_spammer: spamBase * spamTrust,
    };
    const axiomShares = normalizeShares(axiomRaw);

    const perHotkeyRaw = {
      honest: honestBase,
      heuristic: heurBase,
      plagiarist: plagBase,
      sybil_per_hotkey: sybilPerHkBase,
      canary_spammer: spamBase * spamTrust,
    };
    const perHotkeyU16 = quantizeWeightsU16(perHotkeyRaw);
    const axiomU16 = {
      honest: perHotkeyU16.honest,
      heuristic: perHotkeyU16.heuristic,
      plagiarist: perHotkeyU16.plagiarist,
      sybil_per_hotkey: perHotkeyU16.sybil_per_hotkey,
      sybil_coalition: perHotkeyU16.sybil_per_hotkey,
      canary_spammer: perHotkeyU16.canary_spammer,
    };

    return {
      error: null,
      explicit_fallback_used: false,
      naiveRaw,
      naiveShares,
      axiomRaw,
      axiomShares,
      axiomU16,
      sybilEqualQualityTotal: sybilCoalitionTotalPayout(sybilCount, gamma),
      canaryTrust: spamTrust,
      canarySlashedPct: (1.0 - spamTrust) * 100.0,
    };
  }

  return {
    U16_MAX,
    isValidPolicyProfile,
    sybilPerHotkeyMultiplier,
    sybilCoalitionTotalPayout,
    canaryTrustMultiplier,
    paretoQualityScore,
    normalizeShares,
    quantizeWeightsU16,
    cosineSimilarity,
    auditValidatorWeightCopy,
    simulateInteractiveRound,
  };
});
