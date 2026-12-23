/**
 * LinkGuard - On-Device ML Threat Classifier (Stage 4)
 * Calibrated logistic regression model over lexical, structural, and entropy features.
 * Runs 100% locally in the browser with zero external telemetry.
 */
const MLScorer = (function() {
  'use strict';

  const MODEL_WEIGHTS = {
    bias: -2.45,
    urlLengthNorm: 0.95,
    hostLengthNorm: 0.85,
    excessSubdomains: 1.35,
    digitRatio: 1.65,
    hyphenDensity: 1.25,
    hostEntropyNorm: 1.15,
    noHttps: 1.30,
    ipHost: 2.60,
    idnHomoglyph: 2.85,
    atOrDoubleSlash: 1.90,
    suspiciousTld: 1.75,
    urlShortener: 1.20,
    phishingKeywordsNorm: 2.40,
    brandSpoof: 3.10,
    unusualPort: 1.35,
    openRedirect: 1.45,
    heavyEncoding: 1.15,
    knownLegit: -3.60
  };

  function shannonEntropy(str) {
    if (!str || str.length === 0) return 0;
    const freq = {};
    for (let i = 0; i < str.length; i++) {
      const ch = str[i];
      freq[ch] = (freq[ch] || 0) + 1;
    }
    let entropy = 0;
    const len = str.length;
    for (const ch in freq) {
      const p = freq[ch] / len;
      entropy -= p * Math.log2(p);
    }
    return entropy;
  }

  function sigmoid(z) {
    return 1 / (1 + Math.exp(-Math.max(-20, Math.min(20, z))));
  }

  /**
   * Predict phishing probability [0, 1] and top feature drivers from extracted URL features.
   * @param {Object} features
   * @returns {{ probability: number, percentage: number, verdict: string, topDrivers: Array }}
   */
  function predict(features) {
    const cleanHost = (features.hostname || '').replace(/^www\./, '');
    const sld = (features.sld || cleanHost.split('.')[0] || '');
    const digits = (cleanHost.match(/\d/g) || []).length;
    const hyphens = (cleanHost.match(/-/g) || []).length;
    const entropy = shannonEntropy(sld);

    const x = {
      urlLengthNorm: Math.min(1, Math.max(0, ((features.urlLength || 0) - 45) / 140)),
      hostLengthNorm: Math.min(1, Math.max(0, (cleanHost.length - 18) / 45)),
      excessSubdomains: Math.min(1, Math.max(0, ((features.subdomainCount || 0) - 1) / 3)),
      digitRatio: cleanHost.length > 0 ? Math.min(1, (digits / cleanHost.length) * 2.5) : 0,
      hyphenDensity: Math.min(1, hyphens / 4),
      hostEntropyNorm: Math.min(1, Math.max(0, (entropy - 2.8) / 1.8)),
      noHttps: features.isHttp ? 1 : 0,
      ipHost: features.isIp ? 1 : 0,
      idnHomoglyph: features.isHomoglyph ? 1 : (features.hasPunycode ? 0.45 : 0),
      atOrDoubleSlash: (features.hasAt || features.hasDoubleSlash) ? 1 : 0,
      suspiciousTld: features.hasSuspiciousTld ? 1 : 0,
      urlShortener: features.isShortener ? 1 : 0,
      phishingKeywordsNorm: Math.min(1, (features.keywordCount || 0) / 3),
      brandSpoof: features.isBrandSpoof ? 1 : 0,
      unusualPort: features.hasUnusualPort ? 1 : 0,
      openRedirect: features.hasOpenRedirect ? 1 : 0,
      heavyEncoding: features.hasHeavyEncoding ? 1 : 0,
      knownLegit: features.isKnownLegit ? 1 : 0
    };

    const labels = {
      urlLengthNorm: 'Long URL structure',
      hostLengthNorm: 'Long hostname',
      excessSubdomains: 'Deep subdomain nesting',
      digitRatio: 'High digit ratio in domain',
      hyphenDensity: 'Multiple domain hyphens',
      hostEntropyNorm: 'High hostname randomness (entropy)',
      noHttps: 'Unencrypted HTTP protocol',
      ipHost: 'IP address instead of domain',
      idnHomoglyph: 'IDN / homograph spoofing',
      atOrDoubleSlash: 'Credential/redirect obfuscation',
      suspiciousTld: 'High-abuse TLD',
      urlShortener: 'Shortened URL masking',
      phishingKeywordsNorm: 'Phishing intent keywords',
      brandSpoof: 'Brand impersonation / lookalike',
      unusualPort: 'Non-standard network port',
      openRedirect: 'Embedded redirect URL parameter',
      heavyEncoding: 'Heavy percent-encoding',
      knownLegit: 'Known trusted domain'
    };

    let z = MODEL_WEIGHTS.bias;
    const contributions = [];

    for (const key in x) {
      const val = x[key];
      const w = MODEL_WEIGHTS[key] || 0;
      const contrib = val * w;
      z += contrib;
      if (contrib > 0.25) {
        contributions.push({ feature: key, label: labels[key] || key, contribution: Number(contrib.toFixed(2)) });
      }
    }

    contributions.sort((a, b) => b.contribution - a.contribution);

    const probability = sigmoid(z);
    const percentage = Math.round(probability * 100);
    let verdict = 'BENIGN';
    if (percentage >= 75) verdict = 'MALICIOUS';
    else if (percentage >= 45) verdict = 'SUSPICIOUS';
    else if (percentage >= 20) verdict = 'UNCERTAIN';

    return {
      probability: Number(probability.toFixed(4)),
      percentage,
      verdict,
      entropy: Number(entropy.toFixed(2)),
      topDrivers: contributions.slice(0, 3)
    };
  }

  return { predict, shannonEntropy, MODEL_WEIGHTS };
})();

if (typeof module !== 'undefined' && module.exports) {
  module.exports = MLScorer;
}
