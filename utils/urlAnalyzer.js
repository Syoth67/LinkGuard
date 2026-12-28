/**
 * LinkGuard - Multi-Stage URL Analyzer Engine (Stages 1, 3, 4 & Unified Risk Aggregator)
 * Maps to: Cisco NetAcad Cybersecurity Essentials + Commercial Multi-Stage URL Pipeline
 * Stage 1: Normalization, Punycode/IDN Homograph Detection, Local Allowlist/Blocklist
 * Stage 3: Lexical Heuristics, Typosquatting, Open Redirects, DOM Signal Scoring
 * Stage 4: On-Device ML Classification (via MLScorer)
 */
const URLAnalyzer = (function() {
  'use strict';

  const SUSPICIOUS_TLDS = [
    '.tk', '.ml', '.ga', '.cf', '.gq', '.xyz', '.top', '.work', '.click', '.link',
    '.loan', '.win', '.download', '.stream', '.gdn', '.racing', '.online', '.science',
    '.party', '.review', '.buzz', '.cam', '.icu', '.vip', '.cyou', '.rest', '.fit'
  ];

  const URL_SHORTENERS = [
    'bit.ly', 'tinyurl.com', 'goo.gl', 't.co', 'ow.ly', 'buff.ly', 'is.gd',
    'bl.ink', 'tiny.cc', 'lnkd.in', 'db.tt', 'adf.ly', 'rb.gy', 'shorturl.at',
    'cutt.ly', 'rebrand.ly', 'short.io', 's.id'
  ];

  const PHISHING_KEYWORDS = [
    'verify', 'verification', 'confirm', 'update', 'secure', 'login', 'signin',
    'account', 'banking', 'payment', 'invoice', 'suspended', 'limited', 'restricted',
    'unusual', 'activity', 'password', 'credential', 'alert', 'warning', 'urgent',
    'claim', 'prize', 'winner', 'congratulation', 'reward', 'kyc', 'unlock', 'wallet'
  ];

  const BRAND_DOMAINS = {
    paypal: ['paypal.com', 'paypal.me'],
    netflix: ['netflix.com'],
    amazon: ['amazon.com', 'amazon.in', 'amazon.co.uk', 'amazon.de', 'amazon.ca', 'amazon.co.jp', 'aws.amazon.com'],
    microsoft: ['microsoft.com', 'live.com', 'outlook.com', 'office.com', 'microsoftonline.com', 'azure.com', 'bing.com', 'msn.com'],
    apple: ['apple.com', 'icloud.com'],
    google: ['google.com', 'google.co.in', 'google.co.uk', 'gmail.com', 'youtube.com', 'accounts.google.com', 'googleapis.com'],
    facebook: ['facebook.com', 'fb.com', 'messenger.com'],
    instagram: ['instagram.com'],
    twitter: ['twitter.com', 'x.com'],
    linkedin: ['linkedin.com'],
    dropbox: ['dropbox.com'],
    ebay: ['ebay.com', 'ebay.co.uk'],
    walmart: ['walmart.com'],
    target: ['target.com'],
    bestbuy: ['bestbuy.com'],
    bankofamerica: ['bankofamerica.com'],
    wellsfargo: ['wellsfargo.com'],
    chase: ['chase.com'],
    citibank: ['citibank.com', 'citi.com'],
    hsbc: ['hsbc.com', 'hsbc.co.in', 'hsbc.co.uk'],
    barclays: ['barclays.co.uk', 'barclays.com'],
    hdfcbank: ['hdfcbank.com'],
    icicibank: ['icicibank.com'],
    sbi: ['sbi.co.in', 'onlinesbi.sbi', 'onlinesbi.sbi.co.in'],
    paytm: ['paytm.com'],
    phonepe: ['phonepe.com'],
    binance: ['binance.com'],
    coinbase: ['coinbase.com'],
    whatsapp: ['whatsapp.com'],
    telegram: ['telegram.org', 't.me'],
    github: ['github.com', 'githubusercontent.com', 'github.io', 'github.blog', 'githubstatus.com'],
    dhl: ['dhl.com'],
    fedex: ['fedex.com'],
    ups: ['ups.com'],
    usps: ['usps.com'],
    irs: ['irs.gov']
  };

  // Distinctive brands safe for Levenshtein edit-distance checks without common-word false positives
  const FUZZY_BRANDS = [
    'paypal', 'netflix', 'microsoft', 'google', 'facebook', 'instagram', 'linkedin',
    'dropbox', 'bankofamerica', 'wellsfargo', 'citibank', 'barclays', 'hdfcbank',
    'icicibank', 'paytm', 'phonepe', 'binance', 'coinbase', 'whatsapp', 'telegram', 'github'
  ];

  const LEGITIMATE_DOMAINS = [
    'google.com', 'google.co.in', 'google.co.uk', 'youtube.com', 'facebook.com',
    'amazon.com', 'amazon.in', 'amazon.co.uk', 'microsoft.com', 'live.com',
    'office.com', 'apple.com', 'icloud.com', 'netflix.com', 'paypal.com',
    'twitter.com', 'x.com', 'instagram.com', 'linkedin.com', 'github.com',
    'github.blog', 'githubstatus.com',
    'stackoverflow.com', 'wikipedia.org', 'reddit.com', 'netacad.com',
    'cisco.com', 'virustotal.com', 'cloudflare.com', 'whatsapp.com',
    'hdfcbank.com', 'icicibank.com', 'sbi.co.in', 'onlinesbi.sbi', 'paytm.com',
    'phonepe.com', 'chase.com', 'bankofamerica.com', 'wellsfargo.com'
  ];

  const MULTI_PART_SUFFIXES = new Set([
    'co.uk', 'org.uk', 'ac.uk', 'gov.uk', 'co.in', 'net.in', 'org.in', 'gov.in', 'ac.in',
    'com.au', 'net.au', 'org.au', 'co.jp', 'ne.jp', 'or.jp', 'co.kr', 'com.br',
    'com.mx', 'co.za', 'com.sg', 'com.hk', 'co.nz', 'com.tr', 'com.cn', 'com.tw'
  ]);

  const REDIRECT_PARAMS = ['url', 'redirect', 'redirect_uri', 'redirect_url', 'next', 'target', 'dest', 'destination', 'continue', 'return', 'return_to', 'u', 'goto'];

  // Common Cyrillic/Greek/Latin lookalike map for homograph skeleton normalization
  const CONFUSABLE_MAP = {
    '\u0430': 'a', '\u0410': 'a', '\u03b1': 'a', '\u00e0': 'a', '\u00e1': 'a', '\u00e2': 'a', '\u00e4': 'a',
    '\u0435': 'e', '\u0415': 'e', '\u03b5': 'e', '\u00e8': 'e', '\u00e9': 'e', '\u00ea': 'e', '\u00eb': 'e',
    '\u043e': 'o', '\u041e': 'o', '\u03bf': 'o', '\u00f2': 'o', '\u00f3': 'o', '\u00f4': 'o', '\u00f6': 'o',
    '\u0440': 'p', '\u0420': 'p', '\u03c1': 'p',
    '\u0441': 'c', '\u0421': 'c', '\u03f2': 'c',
    '\u0443': 'y', '\u0423': 'y', '\u03b3': 'y',
    '\u0445': 'x', '\u0425': 'x', '\u03c7': 'x',
    '\u0456': 'i', '\u0406': 'i', '\u03b9': 'i', '\u0131': 'i', '\u00ec': 'i', '\u00ed': 'i',
    '\u0458': 'j', '\u0455': 's', '\u0501': 'd', '\u0261': 'g', '\u03bd': 'v',
    '\u043a': 'k', '\u041a': 'k', '\u03ba': 'k',
    '\u043c': 'm', '\u041c': 'm', '\u03bc': 'm',
    '\u043d': 'h', '\u041d': 'h', '\u03b7': 'n',
    '\u0442': 't', '\u0422': 't', '\u03c4': 't',
    '\u0432': 'b', '\u0412': 'b', '\u03b2': 'b'
  };

  // ── RFC 3492 Punycode Decoder ─────────────────────────────────────────────
  function decodePunycodeLabel(input) {
    if (!input || !input.toLowerCase().startsWith('xn--')) return input;
    const encoded = input.slice(4).toLowerCase();
    const base = 36, tMin = 1, tMax = 26, skew = 38, damp = 700, initialBias = 72;
    let n = 128, i = 0, bias = initialBias;
    const output = [];

    const delimIdx = encoded.lastIndexOf('-');
    let idx = 0;
    if (delimIdx > 0) {
      for (let j = 0; j < delimIdx; j++) {
        output.push(encoded.charCodeAt(j));
      }
      idx = delimIdx + 1;
    }

    function adapt(delta, numPoints, firstTime) {
      delta = firstTime ? Math.floor(delta / damp) : delta >> 1;
      delta += Math.floor(delta / numPoints);
      let k = 0;
      while (delta > ((base - tMin) * tMax) >> 1) {
        delta = Math.floor(delta / (base - tMin));
        k += base;
      }
      return k + Math.floor(((base - tMin + 1) * delta) / (delta + skew));
    }

    try {
      while (idx < encoded.length) {
        const oldi = i;
        let w = 1;
        for (let k = base; ; k += base) {
          if (idx >= encoded.length) return input;
          const cp = encoded.charCodeAt(idx++);
          const digit = cp - 48 < 10 ? cp - 22 : cp - 97 < 26 ? cp - 97 : base;
          if (digit >= base) return input;
          i += digit * w;
          const t = k <= bias ? tMin : k >= bias + tMax ? tMax : k - bias;
          if (digit < t) break;
          w *= base - t;
        }
        const outLen = output.length + 1;
        bias = adapt(i - oldi, outLen, oldi === 0);
        n += Math.floor(i / outLen);
        i %= outLen;
        output.splice(i, 0, n);
        i++;
      }
      return String.fromCodePoint(...output);
    } catch (e) {
      return input;
    }
  }

  function decodeHostnamePunycode(host) {
    return host.split('.').map(decodePunycodeLabel).join('.');
  }

  function toConfusableSkeleton(str) {
    let out = '';
    for (const ch of str.toLowerCase()) {
      out += CONFUSABLE_MAP[ch] || ch;
    }
    return out;
  }

  function normalizeLeetspeak(str) {
    return toConfusableSkeleton(str)
      .replace(/0/g, 'o')
      .replace(/1/g, 'l')
      .replace(/3/g, 'e')
      .replace(/4/g, 'a')
      .replace(/5/g, 's')
      .replace(/7/g, 't')
      .replace(/rn/g, 'm')
      .replace(/vv/g, 'w');
  }

  function levenshtein(a, b) {
    const m = a.length, n = b.length;
    if (Math.abs(m - n) > 3) return 99;
    const dp = Array.from({ length: m + 1 }, (_, i) => [i]);
    for (let j = 1; j <= n; j++) dp[0][j] = j;
    for (let i = 1; i <= m; i++) {
      for (let j = 1; j <= n; j++) {
        const cost = a[i - 1] === b[j - 1] ? 0 : 1;
        dp[i][j] = Math.min(dp[i - 1][j] + 1, dp[i][j - 1] + 1, dp[i - 1][j - 1] + cost);
      }
    }
    return dp[m][n];
  }

  function getRegistrableDomain(host) {
    const parts = host.toLowerCase().split('.').filter(Boolean);
    if (parts.length <= 2) return { domain: parts.join('.'), sld: parts[0] || '', subdomain: '' };
    const lastTwo = parts.slice(-2).join('.');
    if (MULTI_PART_SUFFIXES.has(lastTwo) && parts.length >= 3) {
      return {
        domain: parts.slice(-3).join('.'),
        sld: parts[parts.length - 3],
        subdomain: parts.slice(0, -3).join('.')
      };
    }
    return {
      domain: lastTwo,
      sld: parts[parts.length - 2],
      subdomain: parts.slice(0, -2).join('.')
    };
  }

  function hostMatchesList(host, domain, list) {
    if (!Array.isArray(list) || list.length === 0) return false;
    const cleanHost = host.toLowerCase();
    const cleanDomain = domain.toLowerCase();
    return list.some(entry => {
      const e = String(entry || '').trim().toLowerCase();
      if (!e) return false;
      return cleanHost === e || cleanDomain === e || cleanHost.endsWith('.' + e);
    });
  }

  function isBrandOfficialDomain(brand, domain) {
    const official = BRAND_DOMAINS[brand] || [];
    return official.some(d => domain === d || domain.endsWith('.' + d));
  }

  function extractRawAuthority(urlStr) {
    const m = String(urlStr || '').match(/^[a-zA-Z][a-zA-Z\d+.-]*:\/\/([^/?#]+)/);
    return m ? m[1] : '';
  }

  function getMLScorer() {
    if (typeof MLScorer !== 'undefined') return MLScorer;
    if (typeof require === 'function') {
      try { return require('./mlScorer.js'); } catch (e) { return null; }
    }
    return null;
  }

  /**
   * Analyze a URL through Stages 1, 3, and 4.
   * @param {string} url
   * @param {Object} [options] - { allowlist, blocklist, enableML, _depth }
   */
  function analyze(url, options = {}) {
    const depth = options._depth || 0;
    const enableML = options.enableML !== false;

    if (!url || typeof url !== 'string') return _buildResult(0, [], url, { stage: 'static' });
    const trimmedUrl = url.trim();
    if (
      trimmedUrl.startsWith('chrome://') ||
      trimmedUrl.startsWith('chrome-extension://') ||
      trimmedUrl.startsWith('edge://') ||
      trimmedUrl.startsWith('about:')
    ) {
      return _buildResult(0, [{
        type: 'info', code: 'INTERNAL', weight: 0,
        text: 'Internal browser page', module: 'Stage 1: Local Screening'
      }], trimmedUrl, { internal: true });
    }

    const findings = [];
    let riskScore = 0;

    try {
      const rawAuthority = extractRawAuthority(trimmedUrl);
      const p = new URL(trimmedUrl);
      const host = p.hostname.toLowerCase();
      const urlLower = trimmedUrl.toLowerCase();
      const hostParts = host.split('.').filter(Boolean);
      const { domain, sld, subdomain } = getRegistrableDomain(host);
      const decodedHost = decodeHostnamePunycode(host);
      const skeletonHost = toConfusableSkeleton(decodedHost);
      const hasNonAsciiRaw = /[^\x00-\x7F]/.test(rawAuthority);
      const hasPunycode = host.includes('xn--');

      // ── Stage 1: User Custom Blocklist / Allowlist ───────────────────────
      if (hostMatchesList(host, domain, options.blocklist)) {
        findings.push({
          type: 'danger', code: 'CUSTOM_BLOCKLIST', weight: 95,
          text: `Domain "${domain}" is in your custom blocklist`,
          module: 'Stage 1: Local Screening'
        });
        return _buildResult(95, findings, trimmedUrl, { domain, normalizedHost: decodedHost });
      }

      if (hostMatchesList(host, domain, options.allowlist)) {
        findings.push({
          type: 'safe', code: 'USER_TRUSTED', weight: 0,
          text: `Domain "${domain}" is in your trusted allowlist`,
          module: 'Stage 1: Local Screening'
        });
        return _buildResult(0, findings, trimmedUrl, { domain, normalizedHost: decodedHost, trusted: true });
      }

      // ── Check 1: HTTP no HTTPS (Module 18) ───────────────────────────────
      const isHttp = p.protocol === 'http:';
      if (isHttp) {
        riskScore += 25;
        findings.push({
          type: 'warning', code: 'NO_HTTPS', weight: 25,
          text: 'No HTTPS — data sent in plain text (no encryption)',
          module: 'Stage 3 / M18: Cryptography'
        });
      }

      // ── Check 2: IP / Hex / Obfuscated IP Host (Stage 1 / Module 4) ──────
      const rawHostOnly = rawAuthority.split('@').pop().split(':')[0].toLowerCase();
      const isDottedIp = /^(\d{1,3}\.){3}\d{1,3}$/.test(host);
      const isIpv6 = host.startsWith('[') && host.endsWith(']');
      const isEncodedIp = /^(0x[0-9a-f]+|\d{7,12}|0[0-7]+(\.[0-7]+){3})$/i.test(rawHostOnly);
      const isIp = isDottedIp || isIpv6 || isEncodedIp;
      if (isIp) {
        riskScore += 40;
        findings.push({
          type: 'danger', code: 'IP_IN_URL', weight: 40,
          text: isEncodedIp
            ? 'Obfuscated/integer IP address used instead of domain — evasion indicator'
            : 'Raw IP address used instead of domain — classic phishing indicator',
          module: 'Stage 1 / M4: Normalization'
        });
      }

      // ── Check 3: @ Symbol / Userinfo Spoofing (Stage 1 / Module 4) ───────
      const hasAt = !!(p.username || p.password || rawAuthority.includes('@'));
      if (hasAt) {
        riskScore += 35;
        findings.push({
          type: 'danger', code: 'AT_SYMBOL', weight: 35,
          text: '@ symbol in authority — tricks users about real destination host',
          module: 'Stage 1 / M4: Normalization'
        });
      }

      // ── Check 4: Punycode / IDN Homograph Detection (Stage 1) ────────────
      let isHomoglyph = false;
      const skeletonDomain = getRegistrableDomain(skeletonHost).domain;
      const skeletonSld = getRegistrableDomain(skeletonHost).sld;
      if (hasPunycode || hasNonAsciiRaw) {
        const spoofedBrand = Object.keys(BRAND_DOMAINS).find(
          b => (skeletonSld.includes(b) || skeletonDomain.includes(b)) && !isBrandOfficialDomain(b, domain)
        );
        if (spoofedBrand) {
          isHomoglyph = true;
          riskScore += 55;
          findings.push({
            type: 'danger', code: 'IDN_HOMOGRAPH', weight: 55,
            text: `IDN homograph spoofing detected ("${decodedHost}" mimics "${spoofedBrand}")`,
            module: 'Stage 1: IDN / Homograph Defense'
          });
        } else {
          riskScore += 15;
          findings.push({
            type: 'warning', code: 'PUNYCODE_IDN', weight: 15,
            text: `Internationalized domain (Punycode: "${decodedHost}") — verify lookalike characters`,
            module: 'Stage 1: IDN / Homograph Defense'
          });
        }
      }

      // ── Check 5: Suspicious TLD (Stage 3 / Module 1) ─────────────────────
      const badTLD = SUSPICIOUS_TLDS.find(t => host.endsWith(t));
      if (badTLD) {
        riskScore += 20;
        findings.push({
          type: 'warning', code: 'SUSPICIOUS_TLD', weight: 20,
          text: `Suspicious TLD "${badTLD}" — frequently abused in phishing campaigns`,
          module: 'Stage 3 / M1: Threats'
        });
      }

      // ── Check 6: URL Shortener (Stage 3 / Module 4) ──────────────────────
      const isShortener = URL_SHORTENERS.some(s => host === s || host === 'www.' + s);
      if (isShortener) {
        riskScore += 20;
        findings.push({
          type: 'warning', code: 'URL_SHORTENER', weight: 20,
          text: 'URL shortener detected — hides true destination until unwrapped',
          module: 'Stage 3 / M4: Obfuscation'
        });
      }

      // ── Check 7: Excessive Subdomains (Stage 3 / Module 4) ───────────────
      const subdomainCount = subdomain ? subdomain.split('.').filter(Boolean).length : 0;
      if (hostParts.length > 4 || subdomainCount >= 3) {
        riskScore += 20;
        findings.push({
          type: 'warning', code: 'EXCESS_SUBDOMAINS', weight: 20,
          text: `${hostParts.length} domain levels — possible subdomain spoofing`,
          module: 'Stage 3 / M4: Structure'
        });
      }

      // ── Check 8: Non-standard Port (Stage 3 / Module 19) ─────────────────
      const hasUnusualPort = !!(p.port && !['80', '443', '8080', '8443'].includes(p.port));
      if (hasUnusualPort) {
        riskScore += 15;
        findings.push({
          type: 'warning', code: 'UNUSUAL_PORT', weight: 15,
          text: `Non-standard port (${p.port}) detected`,
          module: 'Stage 3 / M19: Protocols'
        });
      }

      // ── Check 9: Phishing Keywords (Stage 3 / Module 1) ──────────────────
      const isKnownLegit = LEGITIMATE_DOMAINS.some(d => host === d || host.endsWith('.' + d));
      const foundKW = PHISHING_KEYWORDS.filter(k => urlLower.includes(k));
      if (foundKW.length > 0 && !isKnownLegit) {
        const s = Math.min(35, foundKW.length * 12);
        riskScore += s;
        findings.push({
          type: 'warning', code: 'PHISHING_KW', weight: s,
          text: `Phishing keywords: "${foundKW.slice(0, 3).join('", "')}"`,
          module: 'Stage 3 / M1: Threats'
        });
      }

      // ── Check 10: Brand Impersonation & Typosquatting (Stage 3) ──────────
      let isBrandSpoof = isHomoglyph;
      if (!isBrandSpoof && !isIp) {
        const findBrandMatch = (segment, sepRegex) => {
          if (!segment) return null;
          const clean = toConfusableSkeleton(segment);
          const leet = normalizeLeetspeak(segment);
          const tokens = clean.split(sepRegex).filter(Boolean);
          const leetTokens = leet.split(sepRegex).filter(Boolean);
          for (const b of Object.keys(BRAND_DOMAINS)) {
            if (isBrandOfficialDomain(b, domain)) continue;
            if (tokens.includes(b) || (b.length >= 6 && clean.includes(b))) {
              return { brand: b, kind: 'exact' };
            }
            if (leetTokens.includes(b) || (b.length >= 6 && leet.includes(b))) {
              return { brand: b, kind: 'leet' };
            }
          }
          return null;
        };

        const brandInSub = findBrandMatch(subdomain, /[-_.]+/);
        if (brandInSub) {
          isBrandSpoof = true;
          riskScore += 45;
          findings.push({
            type: 'danger', code: 'BRAND_IMPERSONATION', weight: 45,
            text: `Brand impersonation: "${brandInSub.brand}" in subdomain of "${domain}"`,
            module: 'Stage 3 / M4: Brand Spoofing'
          });
        } else {
          const brandInSld = findBrandMatch(sld, /[-_]+/);
          if (brandInSld && brandInSld.kind === 'exact') {
            isBrandSpoof = true;
            riskScore += 45;
            findings.push({
              type: 'danger', code: 'BRAND_IN_DOMAIN', weight: 45,
              text: `Lookalike domain "${domain}" impersonates brand "${brandInSld.brand}"`,
              module: 'Stage 3 / M4: Brand Spoofing'
            });
          } else {
            // Check leetspeak & edit-distance typosquatting (e.g. paypa1.com, paypa1-login.tk, googgle.com)
            const cleanSld = toConfusableSkeleton(sld);
            const leetSld = normalizeLeetspeak(sld);
            let typoBrand = brandInSld ? brandInSld.brand : null;

            if (!typoBrand) {
              for (const brand of Object.keys(BRAND_DOMAINS)) {
                if (isBrandOfficialDomain(brand, domain)) continue;
                if (FUZZY_BRANDS.includes(brand) && cleanSld !== brand) {
                  const maxDist = brand.length >= 8 ? 2 : 1;
                  if (levenshtein(cleanSld, brand) <= maxDist || levenshtein(leetSld, brand) <= maxDist) {
                    typoBrand = brand;
                    break;
                  }
                }
              }
            }

            if (typoBrand) {
              isBrandSpoof = true;
              riskScore += 45;
              findings.push({
                type: 'danger', code: 'TYPOSQUATTING', weight: 45,
                text: `Typosquatting detected: "${domain}" closely mimics "${typoBrand}"`,
                module: 'Stage 3 / M4: Typosquatting'
              });
            }
          }
        }
      }

      // ── Check 11: Long URL (Stage 3 / Module 4) ──────────────────────────
      if (trimmedUrl.length > 100) {
        const s = Math.min(15, Math.floor((trimmedUrl.length - 100) / 20) * 5);
        if (s > 0) {
          riskScore += s;
          findings.push({
            type: 'info', code: 'LONG_URL', weight: s,
            text: `URL is ${trimmedUrl.length} chars — possible obfuscation`,
            module: 'Stage 3 / M4: Obfuscation'
          });
        }
      }

      // ── Check 12: Double Slash in Path (Stage 3 / Module 19) ─────────────
      const hasDoubleSlash = (p.pathname.match(/\/\//g) || []).length > 0;
      if (hasDoubleSlash) {
        riskScore += 15;
        findings.push({
          type: 'warning', code: 'DOUBLE_SLASH', weight: 15,
          text: 'Double slashes in path — redirect obfuscation',
          module: 'Stage 3 / M19: Protocols'
        });
      }

      // ── Check 13: Excessive Hyphens (Stage 3 / Module 4) ─────────────────
      const hyphens = (host.match(/-/g) || []).length;
      if (hyphens >= 4) {
        riskScore += 15;
        findings.push({
          type: 'warning', code: 'EXCESS_HYPHENS', weight: 15,
          text: `${hyphens} hyphens in domain — common phishing domain pattern`,
          module: 'Stage 3 / M4: Structure'
        });
      }

      // ── Check 14: Heavy URL Encoding (Stage 3 / Module 4) ────────────────
      const encoded = (trimmedUrl.match(/%[0-9A-Fa-f]{2}/g) || []).length;
      const hasHeavyEncoding = encoded > 5;
      if (hasHeavyEncoding) {
        riskScore += 15;
        findings.push({
          type: 'warning', code: 'URL_ENCODING', weight: 15,
          text: `Heavy URL encoding (${encoded} chars) — obfuscation technique`,
          module: 'Stage 3 / M4: Obfuscation'
        });
      }

      // ── Check 15: Embedded Open-Redirect Target Inspection (Stage 1/3) ───
      let hasOpenRedirect = false;
      if (depth === 0) {
        for (const paramName of REDIRECT_PARAMS) {
          const val = p.searchParams.get(paramName);
          if (val && /^https?:\/\//i.test(val.trim())) {
            let embeddedHost = '';
            try { embeddedHost = new URL(val.trim()).hostname.toLowerCase(); } catch (e) {}
            if (embeddedHost && embeddedHost !== host) {
              hasOpenRedirect = true;
              const nested = analyze(val.trim(), { ...options, _depth: 1 });
              if (nested.score >= 30) {
                const penalty = Math.min(35, Math.round(nested.score * 0.5));
                riskScore += penalty;
                findings.push({
                  type: 'danger', code: 'OPEN_REDIRECT_THREAT', weight: penalty,
                  text: `Embedded redirect (?${paramName}=) points to risky host "${embeddedHost}"`,
                  module: 'Stage 1: Redirect Inspection'
                });
              } else {
                riskScore += 10;
                findings.push({
                  type: 'info', code: 'OPEN_REDIRECT', weight: 10,
                  text: `URL contains external redirect parameter (?${paramName}=${embeddedHost})`,
                  module: 'Stage 1: Redirect Inspection'
                });
              }
              break;
            }
          }
        }
      }

      // ── Check 16: Known Legitimate Domain Baseline ───────────────────────
      if (isKnownLegit && riskScore === 0) {
        findings.push({
          type: 'safe', code: 'KNOWN_SAFE', weight: 0,
          text: 'Domain matches a known legitimate site',
          module: 'Stage 1: Local Allowlist'
        });
      }

      // ── Stage 4: On-Device ML Risk Classification ────────────────────────
      let mlResult = null;
      const scorer = getMLScorer();
      if (enableML && scorer) {
        mlResult = scorer.predict({
          urlLength: trimmedUrl.length,
          hostname: host,
          sld,
          subdomainCount,
          isHttp,
          isIp,
          isHomoglyph,
          hasPunycode,
          hasAt,
          hasDoubleSlash,
          hasSuspiciousTld: !!badTLD,
          isShortener,
          keywordCount: isKnownLegit ? 0 : foundKW.length,
          isBrandSpoof,
          hasUnusualPort,
          hasOpenRedirect,
          hasHeavyEncoding,
          isKnownLegit
        });

        if (mlResult.percentage >= 70 && !isKnownLegit) {
          const mlBonus = riskScore < 46 ? 15 : 8;
          riskScore += mlBonus;
          findings.push({
            type: 'danger', code: 'ML_HIGH_RISK', weight: mlBonus,
            text: `On-device ML classifier flagged ${mlResult.percentage}% phishing probability`,
            module: 'Stage 4: On-Device ML'
          });
        } else if (mlResult.percentage >= 45 && !isKnownLegit) {
          const mlBonus = 8;
          riskScore += mlBonus;
          findings.push({
            type: 'warning', code: 'ML_SUSPICIOUS', weight: mlBonus,
            text: `On-device ML classifier flagged ${mlResult.percentage}% suspicious probability`,
            module: 'Stage 4: On-Device ML'
          });
        }
      }

      riskScore = Math.min(100, riskScore);
      return _buildResult(riskScore, findings, trimmedUrl, {
        domain,
        normalizedHost: decodedHost,
        ml: mlResult
      });
    } catch (e) {
      riskScore = 50;
      findings.push({
        type: 'warning', code: 'INVALID_URL', weight: 50,
        text: 'URL could not be parsed — malformed or obfuscated',
        module: 'Stage 1: Normalization'
      });
      return _buildResult(riskScore, findings, trimmedUrl, {});
    }
  }

  /**
   * Merge additional findings from Stage 2 (Cloud/RDAP/DNS/Redirect) or Stage 3 (DOM inspection)
   * into an existing scan result, recalculating risk score, level, and summary without duplicates.
   */
  function mergeSignals(baseResult, extraFindings = [], metadataPatch = {}) {
    const existingCodes = new Set((baseResult.findings || []).map(f => f.code + '|' + f.text));
    const mergedFindings = [...(baseResult.findings || [])];
    let score = baseResult.score || 0;

    for (const f of extraFindings) {
      const key = f.code + '|' + f.text;
      if (existingCodes.has(key)) continue;
      existingCodes.add(key);
      mergedFindings.push(f);
      if (typeof f.weight === 'number' && f.weight > 0) {
        score += f.weight;
      }
    }

    score = Math.max(0, Math.min(100, score));
    const level = _getLevel(score);
    return {
      ...baseResult,
      ...metadataPatch,
      score,
      level: level.name,
      levelColor: level.color,
      levelIcon: level.icon,
      findings: mergedFindings,
      summary: _summary(score),
      stages: { ...(baseResult.stages || {}), ...(metadataPatch.stages || {}) }
    };
  }

  function _buildResult(score, findings, url, meta = {}) {
    const l = _getLevel(score);
    return {
      url,
      score,
      level: l.name,
      levelColor: l.color,
      levelIcon: l.icon,
      findings,
      timestamp: new Date().toISOString(),
      summary: _summary(score),
      domain: meta.domain || '',
      normalizedHost: meta.normalizedHost || '',
      ml: meta.ml || null,
      trusted: !!meta.trusted,
      internal: !!meta.internal,
      stages: {
        normalization: !meta.internal,
        heuristics: !meta.internal,
        ml: !!meta.ml,
        reputation: false,
        dom: false
      }
    };
  }

  function _getLevel(s) {
    if (s === 0)  return { name: 'SAFE',     color: '#00C851', icon: '✅' };
    if (s <= 20)  return { name: 'LOW',      color: '#8BC34A', icon: '🟡' };
    if (s <= 45)  return { name: 'MEDIUM',   color: '#FF8800', icon: '⚠️' };
    if (s <= 70)  return { name: 'HIGH',     color: '#CC0000', icon: '🔴' };
    return               { name: 'CRITICAL', color: '#7B0000', icon: '🚨' };
  }

  function _summary(s) {
    if (s === 0)  return 'No threats detected. This URL appears safe.';
    if (s <= 20)  return 'Minor concerns. Proceed with awareness.';
    if (s <= 45)  return 'Multiple risk factors found. Verify before proceeding.';
    if (s <= 70)  return 'High risk URL! Likely phishing or malicious.';
    return 'CRITICAL THREAT! Do not visit this site.';
  }

  return {
    analyze,
    mergeSignals,
    decodeHostnamePunycode,
    getRegistrableDomain,
    levenshtein,
    normalizeLeetspeak,
    SUSPICIOUS_TLDS,
    URL_SHORTENERS,
    PHISHING_KEYWORDS,
    LEGITIMATE_DOMAINS
  };
})();

if (typeof module !== 'undefined' && module.exports) {
  module.exports = URLAnalyzer;
}
