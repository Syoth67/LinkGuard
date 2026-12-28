/**
 * LinkGuard - Multi-Stage Pipeline Test Suite
 * Tests Stages 1-4 (Normalization/IDN, Cloud/RDAP/DoH/VT/GSB, Heuristics, On-Device ML)
 * Compatible with both Node.js and browser/Chromium test runners.
 */
(function(root) {
  'use strict';

  const _MLScorer = typeof MLScorer !== 'undefined' ? MLScorer : (root.MLScorer || (typeof require === 'function' ? require('../utils/mlScorer.js') : null));
  const _URLAnalyzer = typeof URLAnalyzer !== 'undefined' ? URLAnalyzer : (root.URLAnalyzer || (typeof require === 'function' ? require('../utils/urlAnalyzer.js') : null));
  const _APIHandler = typeof APIHandler !== 'undefined' ? APIHandler : (root.APIHandler || (typeof require === 'function' ? require('../utils/apiHandler.js') : null));

  function assert(condition, message) {
    if (!condition) {
      throw new Error('Assertion failed: ' + message);
    }
  }

  async function runAllTests() {
    let passed = 0;
    let failed = 0;
    const failures = [];

    async function test(name, fn) {
      try {
        await fn();
        passed++;
        console.log(`PASS: ${name}`);
      } catch (err) {
        failed++;
        failures.push({ name, error: err.message });
        console.error(`FAIL: ${name} -> ${err.message}`);
      }
    }

    assert(_MLScorer && _URLAnalyzer && _APIHandler, 'Core modules must be loaded');

    // ── Stage 1: Normalization, IDN Homographs, IPs, Lists ───────────────────
    await test('Safe well-known URLs score SAFE (0)', () => {
      for (const u of [
        'https://www.google.com',
        'https://github.com/Syoth67/LinkGuard',
        'https://docs.github.io/en/pages',
        'https://github.blog/news/security-update/',
        'https://www.githubstatus.com',
        'https://www.netacad.com',
        'https://google.co.in/search?q=security'
      ]) {
        const res = _URLAnalyzer.analyze(u);
        assert(res.score === 0 && res.level === 'SAFE', `Expected SAFE for ${u}, got ${res.level} (${res.score})`);
      }
    });

    await test('GitHub Pages shared hosting still catches third-party brand phishing subdomains', () => {
      const phish = _URLAnalyzer.analyze('https://paypal-login.github.io/signin');
      assert(phish.findings.some(f => f.code === 'BRAND_IMPERSONATION') && phish.score >= 71, `Expected CRITICAL for paypal-login.github.io, got ${phish.score}`);
    });

    await test('Registrable domain extraction handles multi-part ccTLDs', () => {
      const r1 = _URLAnalyzer.getRegistrableDomain('accounts.google.co.in');
      assert(r1.domain === 'google.co.in' && r1.sld === 'google' && r1.subdomain === 'accounts', `Got ${JSON.stringify(r1)}`);
      const r2 = _URLAnalyzer.getRegistrableDomain('sub.login.example.com');
      assert(r2.domain === 'example.com' && r2.sld === 'example' && r2.subdomain === 'sub.login', `Got ${JSON.stringify(r2)}`);
    });

    await test('Stage 1 detects Punycode IDN homograph mimicking PayPal', () => {
      // "pаypal.com" with Cyrillic 'а' (U+0430) -> Punycode xn--pypal-4ve.com
      const decoded = _URLAnalyzer.decodeHostnamePunycode('xn--pypal-4ve.com');
      assert(decoded.includes('\u0430'), `Expected decoded Cyrillic a, got ${decoded}`);
      const res = _URLAnalyzer.analyze('https://xn--pypal-4ve.com/signin');
      assert(res.findings.some(f => f.code === 'IDN_HOMOGRAPH'), 'Missing IDN_HOMOGRAPH finding');
      assert(res.score >= 71 && res.level === 'CRITICAL', `Expected CRITICAL (>=71), got ${res.score}`);
    });

    await test('Stage 1 detects integer/hex obfuscated IP addresses', () => {
      const resInt = _URLAnalyzer.analyze('http://2130706433/admin');
      assert(resInt.findings.some(f => f.code === 'IP_IN_URL'), 'Missing IP_IN_URL for integer IP');
      const resHex = _URLAnalyzer.analyze('http://0x7f000001/login');
      assert(resHex.findings.some(f => f.code === 'IP_IN_URL'), 'Missing IP_IN_URL for hex IP');
    });

    await test('Stage 1 detects @ credential spoofing and embedded open redirect threat', () => {
      const resAt = _URLAnalyzer.analyze('https://google.com@evil-phish.xyz/login');
      assert(resAt.findings.some(f => f.code === 'AT_SYMBOL'), 'Missing AT_SYMBOL');

      const resRedir = _URLAnalyzer.analyze('https://example.com/out?redirect=http://paypal-verify.tk/login');
      assert(resRedir.findings.some(f => f.code === 'OPEN_REDIRECT_THREAT'), 'Missing OPEN_REDIRECT_THREAT');
      assert(resRedir.score >= 30, `Expected elevated score for open redirect, got ${resRedir.score}`);
    });

    await test('Stage 1 custom allowlist and blocklist override correctly', () => {
      const blocked = _URLAnalyzer.analyze('https://normal-looking.org', { blocklist: ['normal-looking.org'] });
      assert(blocked.score === 95 && blocked.level === 'CRITICAL', `Expected 95 CRITICAL, got ${blocked.score}`);

      const trusted = _URLAnalyzer.analyze('http://192.168.1.50/admin', { allowlist: ['192.168.1.50'] });
      assert(trusted.score === 0 && trusted.trusted === true, `Expected trusted SAFE, got ${trusted.score}`);
    });

    // ── Stage 3: Typosquatting & Lexical Heuristics ──────────────────────────
    await test('Stage 3 detects leetspeak and edit-distance typosquatting without common-word false positives', () => {
      const leet = _URLAnalyzer.analyze('https://paypa1.com/login');
      assert(leet.findings.some(f => f.code === 'TYPOSQUATTING'), `Expected TYPOSQUATTING for paypa1.com, got ${JSON.stringify(leet.findings)}`);

      const typo = _URLAnalyzer.analyze('https://googgle.com/auth');
      assert(typo.findings.some(f => f.code === 'TYPOSQUATTING'), 'Expected TYPOSQUATTING for googgle.com');

      const benignWord = _URLAnalyzer.analyze('https://apply.com/jobs');
      assert(!benignWord.findings.some(f => f.code === 'TYPOSQUATTING'), 'apply.com should NOT false-positive as Apple typosquatting');

      for (const safeWordUrl of ['https://first-class.com', 'https://purchase.com', 'https://groups.io']) {
        const res = _URLAnalyzer.analyze(safeWordUrl);
        assert(res.score === 0 && res.level === 'SAFE', `False positive on ${safeWordUrl}: ${JSON.stringify(res.findings)}`);
      }

      const leetCompound = _URLAnalyzer.analyze('https://paypa1-login.tk/auth');
      assert(leetCompound.findings.some(f => f.code === 'TYPOSQUATTING') && leetCompound.score >= 71, `Expected CRITICAL typosquatting for paypa1-login.tk, got ${leetCompound.score}`);

      const tokenBrand = _URLAnalyzer.analyze('https://irs-tax-refund.xyz/claim');
      assert(tokenBrand.findings.some(f => f.code === 'BRAND_IN_DOMAIN'), 'Expected BRAND_IN_DOMAIN for irs-tax-refund.xyz');
    });

    await test('Stage 3 classifies multi-indicator phishing URLs as CRITICAL', () => {
      const p1 = _URLAnalyzer.analyze('http://paypal-verify.tk/login');
      const p2 = _URLAnalyzer.analyze('http://phish-secure-login-update.tk/auth');
      assert(p1.level === 'CRITICAL' && p1.score >= 71, `Expected CRITICAL for p1, got ${p1.level} (${p1.score})`);
      assert(p2.level === 'CRITICAL' && p2.score >= 71, `Expected CRITICAL for p2, got ${p2.level} (${p2.score})`);
    });

    // ── Stage 4: On-Device ML Classifier ─────────────────────────────────────
    await test('Stage 4 ML classifier cleanly separates benign vs phishing URLs', () => {
      const safe = _URLAnalyzer.analyze('https://www.google.com/search?q=cybersecurity');
      const phish = _URLAnalyzer.analyze('http://secure-login-verify-paypal-account.tk/auth/update?session=12345');
      assert(safe.ml && safe.ml.percentage < 20, `Expected <20% ML risk on google.com, got ${safe.ml?.percentage}%`);
      assert(phish.ml && phish.ml.percentage >= 75, `Expected >=75% ML risk on phishing URL, got ${phish.ml?.percentage}%`);
    });

    // ── Signal Merging ───────────────────────────────────────────────────────
    await test('mergeSignals deduplicates findings and caps score at 100', () => {
      const base = _URLAnalyzer.analyze('https://example.org');
      const extra = [
        { type: 'danger', code: 'NEW_DOMAIN_CRITICAL', weight: 35, text: 'Registered 2 days ago', module: 'Stage 2' },
        { type: 'danger', code: 'CROSS_ORIGIN_FORM', weight: 45, text: 'Posts password externally', module: 'Stage 3' }
      ];
      const m1 = _URLAnalyzer.mergeSignals(base, extra, { stages: { ...base.stages, reputation: true, dom: true } });
      assert(m1.score === 80 && m1.level === 'CRITICAL', `Expected 80 CRITICAL, got ${m1.score}`);
      const m2 = _URLAnalyzer.mergeSignals(m1, extra);
      assert(m2.score === 80 && m2.findings.length === m1.findings.length, 'Duplicate signals should not double-count');
    });

    // ── Stage 2: APIHandler (Mocked Fetch) ───────────────────────────────────
    await test('APIHandler toBase64Url produces valid unpadded URL-safe Base64', () => {
      // Check URL whose base64 contains '+' or '/'
      const encoded = _APIHandler.toBase64Url('https://example.com/a?b=c&d=?>');
      assert(!encoded.includes('=') && !encoded.includes('+') && !encoded.includes('/'), `Invalid base64url: ${encoded}`);
    });

    await test('APIHandler parseRDAPAge correctly classifies brand-new vs established domains', () => {
      const twoDaysAgo = new Date(Date.now() - 2 * 86400000).toISOString();
      const fiveYearsAgo = new Date(Date.now() - 1900 * 86400000).toISOString();

      const fresh = _APIHandler.parseRDAPAge({ events: [{ eventAction: 'registration', eventDate: twoDaysAgo }] }, 'new-phish.tk');
      assert(fresh && fresh.riskLevel === 'BRAND_NEW' && fresh.riskWeight === 35, `Unexpected fresh RDAP: ${JSON.stringify(fresh)}`);

      const old = _APIHandler.parseRDAPAge({ events: [{ eventAction: 'registration', eventDate: fiveYearsAgo }] }, 'google.com');
      assert(old && old.riskLevel === 'ESTABLISHED' && old.riskWeight === 0, `Unexpected old RDAP: ${JSON.stringify(old)}`);
    });

    await test('APIHandler checkDNS detects DNS rebinding and fast-flux (mocked fetch)', async () => {
      const origFetch = root.fetch;
      _APIHandler._clearCache();
      root.fetch = async (url) => ({
        ok: true,
        status: 200,
        json: async () => {
          if (url.includes('rebind.test')) {
            return { Status: 0, Answer: [{ type: 1, TTL: 300, data: '127.0.0.1' }] };
          }
          return {
            Status: 0,
            Answer: [
              { type: 1, TTL: 20, data: '1.2.3.4' },
              { type: 1, TTL: 20, data: '5.6.7.8' }
            ]
          };
        }
      });

      try {
        const rebind = await _APIHandler.checkDNS('rebind.test');
        assert(rebind.dnsRebinding === true, 'Expected dnsRebinding=true');
        const flux = await _APIHandler.checkDNS('flux.test');
        assert(flux.fastFluxSuspicion === true, 'Expected fastFluxSuspicion=true');
      } finally {
        root.fetch = origFetch;
        _APIHandler._clearCache();
      }
    });

    await test('APIHandler checkVirusTotal and checkSafeBrowsing handle flagged responses & 404 submit', async () => {
      const origFetch = root.fetch;
      _APIHandler._clearCache();
      let postSubmitted = false;
      root.fetch = async (url, opts) => {
        if (url.includes('safebrowsing.googleapis.com')) {
          return {
            ok: true,
            status: 200,
            json: async () => ({ matches: [{ threatType: 'SOCIAL_ENGINEERING' }] })
          };
        }
        if (url.includes('virustotal.com/api/v3/urls/') && opts.method === 'GET') {
          if (url.endsWith(_APIHandler.toBase64Url('https://unscanned.example'))) {
            return { ok: false, status: 404, json: async () => ({}) };
          }
          return {
            ok: true,
            status: 200,
            json: async () => ({
              data: { attributes: { last_analysis_stats: { malicious: 5, suspicious: 1, harmless: 70, undetected: 14 } } }
            })
          };
        }
        if (url === 'https://www.virustotal.com/api/v3/urls' && opts.method === 'POST') {
          postSubmitted = true;
          return { ok: true, status: 200, json: async () => ({ data: { id: 'job-1' } }) };
        }
        return { ok: false, status: 500 };
      };

      try {
        const gsb = await _APIHandler.checkSafeBrowsing('http://evil.test', 'fake-sb-key');
        assert(gsb.flagged === true && gsb.threatType === 'SOCIAL_ENGINEERING', `Unexpected GSB: ${JSON.stringify(gsb)}`);

        const vt = await _APIHandler.checkVirusTotal('http://evil.test', 'fake-vt-key');
        assert(vt.flagged === true && vt.threatCount === 6 && vt.totalScans === 90, `Unexpected VT: ${JSON.stringify(vt)}`);

        const vtNew = await _APIHandler.checkVirusTotal('https://unscanned.example', 'fake-vt-key', true);
        assert(postSubmitted && vtNew.pending === true, `Expected pending submission, got ${JSON.stringify(vtNew)}`);
      } finally {
        root.fetch = origFetch;
        _APIHandler._clearCache();
      }
    });

    await test('APIHandler fetchWithTimeout aborts stalled requests cleanly', async () => {
      const origFetch = root.fetch;
      root.fetch = (url, opts) => new Promise((resolve, reject) => {
        if (opts && opts.signal) {
          opts.signal.addEventListener('abort', () => reject(new Error('Aborted')));
        }
      });

      try {
        const res = await _APIHandler.fetchWithTimeout('https://slow.test', {}, 50);
        assert(res === null, 'Expected null on timed-out fetch');
      } finally {
        root.fetch = origFetch;
      }
    });

    await test('APIHandler testApiKeys reports live key success and detailed server errors', async () => {
      const origFetch = root.fetch;
      _APIHandler._clearCache();
      root.fetch = async (url) => {
        if (url.includes('safebrowsing.googleapis.com')) {
          if (url.includes('bad-sb')) {
            return { ok: false, status: 400, json: async () => ({ error: { message: 'API key not valid.' } }) };
          }
          return { ok: true, status: 200, json: async () => ({ matches: [{ threatType: 'MALWARE' }] }) };
        }
        if (url.includes('virustotal.com')) {
          return {
            ok: true,
            status: 200,
            json: async () => ({ data: { attributes: { last_analysis_stats: { malicious: 0, suspicious: 0, harmless: 80, undetected: 10 } } } })
          };
        }
        return { ok: false, status: 500 };
      };

      try {
        const good = await _APIHandler.testApiKeys({ vtApiKey: 'valid-vt', sbApiKey: 'valid-sb' });
        assert(good.virusTotal.ok && good.safeBrowsing.ok, `Expected both keys ok: ${JSON.stringify(good)}`);
        const bad = await _APIHandler.testApiKeys({ vtApiKey: '', sbApiKey: 'bad-sb' });
        assert(bad.virusTotal.missing === true && bad.safeBrowsing.ok === false && bad.safeBrowsing.detail.includes('API key not valid'), `Unexpected bad result: ${JSON.stringify(bad)}`);
      } finally {
        root.fetch = origFetch;
        _APIHandler._clearCache();
      }
    });

    await test('APIHandler unwrapRedirects resolves final destination and handles HEAD 405 fallback', async () => {
      const origFetch = root.fetch;
      _APIHandler._clearCache();
      let methods = [];
      root.fetch = async (url, opts) => {
        methods.push(opts.method);
        if (opts.method === 'HEAD') return { ok: false, status: 405, url };
        return { ok: true, status: 200, url: 'https://phish-destination.tk/login', body: null };
      };

      try {
        const res = await _APIHandler.unwrapRedirects('https://bit.ly/abc123');
        assert(methods[0] === 'HEAD' && methods[1] === 'GET', `Expected HEAD->GET fallback, got ${methods}`);
        assert(res.redirected === true && res.finalUrl === 'https://phish-destination.tk/login', `Unexpected redirect result: ${JSON.stringify(res)}`);
      } finally {
        root.fetch = origFetch;
        _APIHandler._clearCache();
      }
    });

    console.log(`\nSummary: ${passed} passed, ${failed} failed.`);
    return { passed, failed, failures };
  }

  if (typeof module !== 'undefined' && module.exports && require.main === module) {
    runAllTests().then((summary) => {
      if (summary.failed > 0) process.exit(1);
    });
  }

  root.LinkGuardTests = { runAllTests };
})(typeof globalThis !== 'undefined' ? globalThis : window);
