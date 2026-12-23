/**
 * LinkGuard - Cloud Reputation & Threat Intelligence Handler (Stage 2)
 * Implements:
 * - Timeout failsafe (AbortController)
 * - In-memory TTL caching to minimize latency and respect rate limits
 * - Google Safe Browsing API v4
 * - VirusTotal API v3 (URL-safe Base64 + optional submission)
 * - Keyless RDAP Domain Age Lookup (IETF WHOIS JSON replacement)
 * - Keyless DNS-over-HTTPS (DoH) & DNS Rebinding Check
 * - Redirect / Shortener Unwrapping
 */
const APIHandler = (function() {
  'use strict';

  const DEFAULT_TIMEOUT_MS = 3500;
  const CACHE_TTL_MS = 10 * 60 * 1000; // 10 minutes
  const cache = new Map();

  function getCached(key) {
    const entry = cache.get(key);
    if (!entry) return null;
    if (Date.now() - entry.ts > CACHE_TTL_MS) {
      cache.delete(key);
      return null;
    }
    return entry.value;
  }

  function setCached(key, value) {
    if (cache.size > 300) {
      const oldestKey = cache.keys().next().value;
      cache.delete(oldestKey);
    }
    cache.set(key, { ts: Date.now(), value });
  }

  async function fetchWithTimeout(resource, options = {}, timeoutMs = DEFAULT_TIMEOUT_MS) {
    const controller = new AbortController();
    const timerId = setTimeout(() => controller.abort(), timeoutMs);
    try {
      const response = await fetch(resource, { ...options, signal: controller.signal });
      clearTimeout(timerId);
      return response;
    } catch (error) {
      clearTimeout(timerId);
      return null;
    }
  }

  function toBase64Url(str) {
    // Handle ASCII and UTF-8 safely before base64url encoding
    let binary = '';
    if (typeof TextEncoder !== 'undefined') {
      const bytes = new TextEncoder().encode(str);
      for (let i = 0; i < bytes.length; i++) binary += String.fromCharCode(bytes[i]);
    } else {
      binary = unescape(encodeURIComponent(str));
    }
    return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
  }

  async function extractApiError(response) {
    try {
      const errJson = await response.json();
      const msg = errJson?.error?.message;
      if (msg) return `API error (${response.status}): ${msg}`;
    } catch (e) {}
    return `API error (${response.status})`;
  }

  // ── Google Safe Browsing API v4 ───────────────────────────────────────────
  async function checkSafeBrowsing(url, apiKey, options = {}) {
    if (!apiKey || !url) return null;
    const cacheKey = `gsb:${url}`;
    if (!options.skipCache) {
      const cached = getCached(cacheKey);
      if (cached) return cached;
    }

    const endpoint = `https://safebrowsing.googleapis.com/v4/threatMatches:find?key=${encodeURIComponent(apiKey)}`;
    const payload = {
      client: { clientId: 'linkguard-ext', clientVersion: '2.0.0' },
      threatInfo: {
        threatTypes: ['MALWARE', 'SOCIAL_ENGINEERING', 'UNWANTED_SOFTWARE', 'POTENTIALLY_HARMFUL_APPLICATION'],
        platformTypes: ['ANY_PLATFORM'],
        threatEntryTypes: ['URL'],
        threatEntries: [{ url }]
      }
    };

    const response = await fetchWithTimeout(endpoint, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload)
    });

    if (!response) return { provider: 'Google Safe Browsing', error: 'Connection timed out' };
    if (!response.ok) return { provider: 'Google Safe Browsing', error: await extractApiError(response) };

    const data = await response.json();
    let result;
    if (data.matches && data.matches.length > 0) {
      result = {
        flagged: true,
        provider: 'Google Safe Browsing',
        threatType: data.matches[0].threatType,
        scorePenalty: 85
      };
    } else {
      result = { flagged: false, provider: 'Google Safe Browsing' };
    }
    if (!options.skipCache) setCached(cacheKey, result);
    return result;
  }

  // ── VirusTotal API v3 ─────────────────────────────────────────────────────
  async function checkVirusTotal(url, apiKey, submitIfMissing = false, options = {}) {
    if (!apiKey || !url) return null;
    const cacheKey = `vt:${url}`;
    if (!options.skipCache) {
      const cached = getCached(cacheKey);
      if (cached && !cached.pending) return cached;
    }

    const urlId = toBase64Url(url);
    const endpoint = `https://www.virustotal.com/api/v3/urls/${urlId}`;

    let response = await fetchWithTimeout(endpoint, {
      method: 'GET',
      headers: { 'x-apikey': apiKey, 'Accept': 'application/json' }
    }, 5000);

    if (!response) return { provider: 'VirusTotal', error: 'Connection timed out' };

    // If URL has never been scanned on VirusTotal yet, submit it on Deep Scan
    if (response.status === 404 && submitIfMissing) {
      const formBody = new URLSearchParams({ url });
      const submitRes = await fetchWithTimeout('https://www.virustotal.com/api/v3/urls', {
        method: 'POST',
        headers: {
          'x-apikey': apiKey,
          'Content-Type': 'application/x-www-form-urlencoded',
          'Accept': 'application/json'
        },
        body: formBody.toString()
      }, 5000);

      if (submitRes && submitRes.ok) {
        return {
          flagged: false,
          pending: true,
          provider: 'VirusTotal',
          message: 'URL submitted to VirusTotal for fresh analysis. Re-run Deep Scan in ~15s for full engine consensus.'
        };
      }
      return { provider: 'VirusTotal', error: 'URL not in VirusTotal database and submission failed' };
    }

    if (response.status === 429) {
      return { provider: 'VirusTotal', error: 'Rate limit exceeded (4 req/min on free tier)' };
    }
    if (!response.ok) {
      return { provider: 'VirusTotal', error: await extractApiError(response) };
    }

    const data = await response.json();
    const stats = data?.data?.attributes?.last_analysis_stats;
    if (!stats) return { provider: 'VirusTotal', error: 'Unexpected response format' };

    const malicious = stats.malicious || 0;
    const suspicious = stats.suspicious || 0;
    const harmless = stats.harmless || 0;
    const undetected = stats.undetected || 0;
    const threatCount = malicious + suspicious;
    const totalScans = threatCount + harmless + undetected;

    const result = threatCount > 0
      ? {
          flagged: true,
          provider: 'VirusTotal',
          threatCount,
          malicious,
          suspicious,
          totalScans,
          scorePenalty: Math.min(threatCount * 15, 90)
        }
      : {
          flagged: false,
          provider: 'VirusTotal',
          threatCount: 0,
          totalScans
        };

    if (!options.skipCache) setCached(cacheKey, result);
    return result;
  }

  /**
   * Live-verify VirusTotal and Google Safe Browsing API keys without mutating cache.
   */
  async function testApiKeys({ vtApiKey, sbApiKey } = {}) {
    const out = { virusTotal: null, safeBrowsing: null };

    if (vtApiKey) {
      const vt = await checkVirusTotal('https://www.google.com', vtApiKey, false, { skipCache: true });
      out.virusTotal = vt && !vt.error
        ? { ok: true, detail: `Working (${vt.totalScans || 0} engine stats retrieved)` }
        : { ok: false, detail: vt?.error || 'Failed to verify VirusTotal key' };
    } else {
      out.virusTotal = { ok: false, missing: true, detail: 'No VirusTotal API key entered' };
    }

    if (sbApiKey) {
      const gsb = await checkSafeBrowsing('https://testsafebrowsing.appspot.com/s/malware.html', sbApiKey, { skipCache: true });
      if (gsb && !gsb.error && gsb.flagged) {
        out.safeBrowsing = { ok: true, detail: `Working (verified live match: ${gsb.threatType})` };
      } else if (gsb && !gsb.error) {
        out.safeBrowsing = { ok: true, detail: 'Working (HTTP 200 OK)' };
      } else {
        out.safeBrowsing = { ok: false, detail: gsb?.error || 'Failed to verify Google Safe Browsing key' };
      }
    } else {
      out.safeBrowsing = { ok: false, missing: true, detail: 'No Google Safe Browsing API key entered' };
    }

    return out;
  }

  // ── RDAP Domain Age Lookup (Keyless) ──────────────────────────────────────
  function parseRDAPAge(data, domain) {
    if (!data || !Array.isArray(data.events)) return null;
    const regEvent = data.events.find(e => e.eventAction === 'registration' && e.eventDate);
    if (!regEvent) return null;

    const createdMs = Date.parse(regEvent.eventDate);
    if (Number.isNaN(createdMs)) return null;

    const ageDays = Math.max(0, Math.floor((Date.now() - createdMs) / 86400000));
    const createdDate = new Date(createdMs).toISOString().split('T')[0];

    let riskWeight = 0;
    let riskLevel = 'ESTABLISHED';
    if (ageDays < 7) {
      riskWeight = 35;
      riskLevel = 'BRAND_NEW';
    } else if (ageDays < 30) {
      riskWeight = 20;
      riskLevel = 'RECENT';
    } else if (ageDays < 90) {
      riskWeight = 10;
      riskLevel = 'YOUNG';
    }

    return {
      domain,
      ageDays,
      createdDate,
      riskWeight,
      riskLevel
    };
  }

  async function checkDomainAgeRDAP(domain) {
    if (!domain || /^(\d{1,3}\.){3}\d{1,3}$/.test(domain) || domain.includes(':')) return null;
    const cacheKey = `rdap:${domain}`;
    const cached = getCached(cacheKey);
    if (cached !== null) return cached;

    const response = await fetchWithTimeout(`https://rdap.org/domain/${encodeURIComponent(domain)}`, {
      method: 'GET',
      headers: { 'Accept': 'application/rdap+json, application/json' }
    }, 3500);

    if (!response || !response.ok) return null;
    try {
      const data = await response.json();
      const parsed = parseRDAPAge(data, domain);
      if (parsed) setCached(cacheKey, parsed);
      return parsed;
    } catch (e) {
      return null;
    }
  }

  // ── DNS-over-HTTPS (DoH) & DNS Rebinding Check (Keyless) ──────────────────
  function isPrivateIPv4(ip) {
    const parts = String(ip).split('.').map(Number);
    if (parts.length !== 4 || parts.some(n => Number.isNaN(n))) return false;
    return (
      parts[0] === 10 ||
      parts[0] === 127 ||
      parts[0] === 0 ||
      (parts[0] === 169 && parts[1] === 254) ||
      (parts[0] === 172 && parts[1] >= 16 && parts[1] <= 31) ||
      (parts[0] === 192 && parts[1] === 168)
    );
  }

  async function checkDNS(hostname) {
    if (!hostname || /^(\d{1,3}\.){3}\d{1,3}$/.test(hostname) || hostname === 'localhost') return null;
    const cacheKey = `dns:${hostname}`;
    const cached = getCached(cacheKey);
    if (cached !== null) return cached;

    const response = await fetchWithTimeout(
      `https://cloudflare-dns.com/dns-query?name=${encodeURIComponent(hostname)}&type=A`,
      { method: 'GET', headers: { 'Accept': 'application/dns-json' } },
      2500
    );
    if (!response || !response.ok) return null;

    try {
      const data = await response.json();
      const answers = Array.isArray(data.Answer) ? data.Answer : [];
      const aRecords = answers.filter(a => a.type === 1);
      const ips = aRecords.map(a => a.data);
      const minTTL = aRecords.length > 0 ? Math.min(...aRecords.map(a => a.TTL || 300)) : null;
      const hasPrivateRebind = ips.some(isPrivateIPv4);

      const result = {
        hostname,
        status: data.Status, // 0 = NOERROR, 3 = NXDOMAIN
        nxdomain: data.Status === 3,
        ips,
        minTTL,
        fastFluxSuspicion: minTTL !== null && minTTL < 60 && ips.length >= 2,
        dnsRebinding: hasPrivateRebind
      };
      setCached(cacheKey, result);
      return result;
    } catch (e) {
      return null;
    }
  }

  // ── Redirect / URL Shortener Unwrapper ────────────────────────────────────
  async function unwrapRedirects(url) {
    if (!url || !/^https?:\/\//i.test(url)) return null;
    const cacheKey = `redir:${url}`;
    const cached = getCached(cacheKey);
    if (cached !== null) return cached;

    let response = await fetchWithTimeout(url, { method: 'HEAD', redirect: 'follow' }, 3000);
    if (!response || response.status === 405 || response.status === 501) {
      response = await fetchWithTimeout(url, { method: 'GET', redirect: 'follow' }, 3000);
      try { if (response && response.body) await response.body.cancel(); } catch (e) {}
    }

    if (!response || !response.url) return null;
    const finalUrl = response.url;
    const redirected = finalUrl !== url;
    const result = { originalUrl: url, finalUrl, redirected };
    setCached(cacheKey, result);
    return result;
  }

  return {
    fetchWithTimeout,
    toBase64Url,
    checkSafeBrowsing,
    checkVirusTotal,
    testApiKeys,
    checkDomainAgeRDAP,
    parseRDAPAge,
    checkDNS,
    isPrivateIPv4,
    unwrapRedirects,
    _clearCache: () => cache.clear()
  };
})();

if (typeof module !== 'undefined' && module.exports) {
  module.exports = APIHandler;
}
