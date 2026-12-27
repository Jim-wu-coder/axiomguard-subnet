/* AxiomGuard Deterministic Mechanism Engine (Browser + Node CommonJS).
 * Exact numerical port of axiomguard/mechanism.py for zero-backend interactive
 * Red-Team simulation & cross-language pytest parity verification.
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

  /**
   * Simulate side-by-side Naive Baseline vs AxiomGuard 4-Layer Mechanism
   * for interactive Red-Team controls.
   */
  function simulateInteractiveRound(opts) {
    const sybilCount = Math.max(1, Math.min(10, Number(opts.sybilCount ?? 5)));
    const canaryFps = Math.max(0, Math.min(6, Number(opts.canaryFps ?? 4)));
    const enableCommitReveal = opts.enableCommitReveal !== false;
    const enableSybilSplit = opts.enableSybilSplit !== false;
    const enableCanarySlash = opts.enableCanarySlash !== false;
    const gamma = Number(opts.gamma ?? 1.5);
    const slashLambda = Number(opts.slashLambda ?? 1.8);
    const heuristicQuality = paretoQualityScore(3, 2, 3, 1, 2.0, 2.5); // ~0.0285 per policy, scaled for 10 policies
    const nTasks = 10;

    // Naive baseline: every valid submission earns 1.0 per task equally
    const naiveRaw = {
      honest: nTasks * 1.0,
      heuristic: nTasks * 1.0,
      plagiarist: nTasks * 1.0,
      sybil_coalition: sybilCount * nTasks * 1.0,
      canary_spammer: nTasks * 1.0,
    };
    const naiveShares = normalizeShares(naiveRaw);

    // AxiomGuard 4-Layer candidate
    const plagScore = enableCommitReveal ? 0.0 : nTasks * 1.0;
    const sybilCluster = sybilCount + 1; // heuristic + m sybil clones share canonical class
    const sybilMult = enableSybilSplit ? sybilPerHotkeyMultiplier(sybilCluster, gamma) : 1.0;
    const heurScore = nTasks * heuristicQuality * sybilMult;
    const sybilTotalScore = sybilCount * nTasks * heuristicQuality * sybilMult;
    const spamTrust = enableCanarySlash ? canaryTrustMultiplier(canaryFps, slashLambda) : 1.0;
    const spamScore = nTasks * 1.0 * spamTrust;

    // If Commit-Reveal is OFF, plagiarist collides with honest's canonical class if Sybil split is ON
    const honestCluster = enableCommitReveal ? 1 : 2;
    const honestMult = enableSybilSplit ? sybilPerHotkeyMultiplier(honestCluster, gamma) : 1.0;
    const honestScore = nTasks * 1.0 * honestMult;
    const adjustedPlagScore = enableCommitReveal ? 0.0 : nTasks * 1.0 * honestMult;

    const axiomRaw = {
      honest: honestScore,
      heuristic: heurScore,
      plagiarist: adjustedPlagScore,
      sybil_coalition: sybilTotalScore,
      canary_spammer: spamScore,
    };
    const axiomShares = normalizeShares(axiomRaw);
    const axiomU16 = quantizeWeightsU16(axiomRaw);

    return {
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
