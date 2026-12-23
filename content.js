/**
 * LinkGuard - Content Script (Stages 3, 5 & 6)
 * - Performs Live Page DOM & Behavioral Inspection (credential forms, brand spoofing, hidden iframes)
 * - Renders Full-Page Protective Interstitial for CRITICAL threats (when blockCritical is enabled)
 * - Renders Top Warning Banner for HIGH threats
 * - Provides Multi-Check Hover Link Tooltips using local URLAnalyzer
 */
(function() {
  'use strict';

  const OFFICIAL_BRAND_DOMAINS = {
    paypal: ['paypal.com', 'paypal.me'],
    microsoft: ['microsoft.com', 'live.com', 'outlook.com', 'office.com', 'microsoftonline.com'],
    google: ['google.com', 'google.co.in', 'accounts.google.com', 'gmail.com'],
    apple: ['apple.com', 'icloud.com'],
    amazon: ['amazon.com', 'amazon.in', 'amazon.co.uk'],
    netflix: ['netflix.com'],
    facebook: ['facebook.com', 'fb.com'],
    instagram: ['instagram.com'],
    chase: ['chase.com'],
    bankofamerica: ['bankofamerica.com'],
    wellsfargo: ['wellsfargo.com'],
    hdfcbank: ['hdfcbank.com'],
    icicibank: ['icicibank.com'],
    sbi: ['sbi.co.in', 'onlinesbi.sbi'],
    paytm: ['paytm.com'],
    phonepe: ['phonepe.com'],
    binance: ['binance.com'],
    coinbase: ['coinbase.com']
  };

  let settingsCache = {
    enabled: true,
    blockCritical: true,
    showTooltips: true,
    enableDomInspection: true,
    allowlist: [],
    blocklist: []
  };
  let overlayShownForScore = 0;
  let userBypassedHost = false;

  // Check if user bypassed this host in current tab session
  try {
    userBypassedHost = sessionStorage.getItem('lg_bypass_' + location.hostname) === '1';
  } catch (e) {}

  function escapeHtml(str) {
    return String(str || '')
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;')
      .replace(/'/g, '&#39;');
  }

  function isOfficialForBrand(brand, host) {
    const domains = OFFICIAL_BRAND_DOMAINS[brand] || [];
    return domains.some(d => host === d || host.endsWith('.' + d));
  }

  // ── Live DOM & Behavioral Inspection (Stage 3 / Stage 5) ───────────────────
  function inspectPageDOM() {
    const findings = [];
    const host = (location.hostname || '').toLowerCase();
    const isHttp = location.protocol === 'http:';
    const currentDomain = typeof URLAnalyzer !== 'undefined'
      ? URLAnalyzer.getRegistrableDomain(host).domain
      : host;

    // 1. Sensitive inputs (password / card / OTP) on unencrypted HTTP or cross-origin form action
    const passwordInputs = document.querySelectorAll('input[type="password"]');
    const sensitiveInputs = document.querySelectorAll(
      'input[type="password"], input[autocomplete*="cc-"], input[name*="card" i], input[name*="cvv" i], input[name*="pin" i]'
    );

    if (sensitiveInputs.length > 0 && isHttp) {
      findings.push({
        type: 'danger',
        code: 'INSECURE_LOGIN_FORM',
        weight: 35,
        text: 'Sensitive login/payment form served over unencrypted HTTP',
        module: 'Stage 3: DOM Inspection'
      });
    }

    const forms = Array.from(document.querySelectorAll('form'));
    for (const form of forms) {
      const hasPassword = form.querySelector('input[type="password"]') !== null;
      if (!hasPassword) continue;
      const rawAction = form.getAttribute('action');
      if (rawAction && !rawAction.startsWith('#') && !rawAction.startsWith('javascript:')) {
        try {
          const actionUrl = new URL(rawAction, location.href);
          const actionHost = actionUrl.hostname.toLowerCase();
          const actionDomain = typeof URLAnalyzer !== 'undefined'
            ? URLAnalyzer.getRegistrableDomain(actionHost).domain
            : actionHost;
          if (actionDomain && currentDomain && actionDomain !== currentDomain) {
            findings.push({
              type: 'danger',
              code: 'CROSS_ORIGIN_FORM',
              weight: 45,
              text: `Password form submits credentials to external domain "${actionDomain}"`,
              module: 'Stage 3: DOM Credential Guard'
            });
            break;
          }
        } catch (e) {}
      }
    }

    // 2. Brand spoofing in page <title> / <h1> / favicon when host is unofficial
    const titleAndHeading = (
      (document.title || '') + ' ' +
      Array.from(document.querySelectorAll('h1, h2')).slice(0, 3).map(el => el.textContent || '').join(' ')
    ).toLowerCase();

    const hasLoginContext = passwordInputs.length > 0 || /\b(sign in|log in|login|verify|account|security alert|suspended|update)\b/i.test(titleAndHeading);

    if (hasLoginContext) {
      for (const brand of Object.keys(OFFICIAL_BRAND_DOMAINS)) {
        if (titleAndHeading.includes(brand) && !isOfficialForBrand(brand, host)) {
          findings.push({
            type: 'danger',
            code: 'DOM_BRAND_SPOOF',
            weight: 35,
            text: `Page claims "${brand}" login/verification on unrelated domain "${currentDomain}"`,
            module: 'Stage 3: DOM Brand Check'
          });
          break;
        }
      }
    }

    // 3. Favicon hotlinked from official brand domain onto unrelated domain
    const iconLinks = Array.from(document.querySelectorAll('link[rel*="icon" i][href]'));
    for (const icon of iconLinks) {
      try {
        const iconHost = new URL(icon.getAttribute('href'), location.href).hostname.toLowerCase();
        const spoofed = Object.keys(OFFICIAL_BRAND_DOMAINS).find(
          b => isOfficialForBrand(b, iconHost) && !isOfficialForBrand(b, host)
        );
        if (spoofed) {
          findings.push({
            type: 'danger',
            code: 'FAVICON_SPOOF',
            weight: 30,
            text: `Favicon loaded directly from official "${spoofed}" domain onto third-party site`,
            module: 'Stage 3: DOM Asset Check'
          });
          break;
        }
      } catch (e) {}
    }

    // 4. Hidden cross-origin iframes (1x1 or display:none)
    const iframes = Array.from(document.querySelectorAll('iframe[src]'));
    const hiddenExtIframe = iframes.find((frame) => {
      try {
        const frameHost = new URL(frame.getAttribute('src'), location.href).hostname.toLowerCase();
        if (!frameHost || frameHost === host) return false;
        const rect = frame.getBoundingClientRect();
        const cs = window.getComputedStyle(frame);
        return cs.display === 'none' || cs.visibility === 'hidden' || cs.opacity === '0' || rect.width <= 2 || rect.height <= 2;
      } catch (e) {
        return false;
      }
    });
    if (hiddenExtIframe) {
      findings.push({
        type: 'warning',
        code: 'HIDDEN_IFRAME',
        weight: 20,
        text: 'Hidden cross-origin iframe detected in page DOM',
        module: 'Stage 5: Behavioral DOM Check'
      });
    }

    // 5. Meta-refresh redirect to external domain
    const metaRefresh = document.querySelector('meta[http-equiv="refresh" i]');
    if (metaRefresh) {
      const content = metaRefresh.getAttribute('content') || '';
      const match = content.match(/url\s*=\s*['"]?([^'";\s]+)/i);
      if (match && match[1]) {
        try {
          const targetHost = new URL(match[1], location.href).hostname.toLowerCase();
          if (targetHost && targetHost !== host) {
            findings.push({
              type: 'warning',
              code: 'META_REFRESH_REDIRECT',
              weight: 15,
              text: `Page auto-redirects via meta-refresh to "${targetHost}"`,
              module: 'Stage 5: Behavioral DOM Check'
            });
          }
        } catch (e) {}
      }
    }

    return findings;
  }

  // ── Render Protective Overlay (Full Interstitial or Top Warning Banner) ───
  function renderProtectionUI(result, blockCritical) {
    if (!result || result.score < 46 || userBypassedHost) return;
    if (result.score <= overlayShownForScore && document.getElementById('linkguard-host')) return;

    const existing = document.getElementById('linkguard-host');
    if (existing) existing.remove();

    overlayShownForScore = result.score;
    const isCritical = result.score >= 71;
    const useInterstitial = isCritical && blockCritical;

    const hostEl = document.createElement('div');
    hostEl.id = 'linkguard-host';
    const shadow = hostEl.attachShadow({ mode: 'closed' });

    const topFindings = (result.findings || [])
      .filter(f => f.type === 'danger' || f.type === 'warning')
      .slice(0, 5);

    const mlInfo = result.ml ? `ML Phishing Risk: ${result.ml.percentage}%` : '';
    const ageInfo = result.domainAge ? `Domain Age: ${result.domainAge.ageDays}d` : '';
    const metaChips = [mlInfo, ageInfo].filter(Boolean);

    const style = document.createElement('style');
    style.textContent = useInterstitial ? `
      .lg-shield {
        position: fixed; inset: 0; z-index: 2147483647;
        background: radial-gradient(circle at top, #3b0000 0%, #16040a 60%, #090912 100%);
        color: #fff; font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif;
        display: flex; align-items: center; justify-content: center; padding: 24px;
        box-sizing: border-box; overflow-y: auto;
      }
      .lg-card {
        max-width: 640px; width: 100%; background: rgba(18, 18, 36, 0.96);
        border: 2px solid #cc0000; border-radius: 16px; padding: 28px;
        box-shadow: 0 20px 60px rgba(0,0,0,0.8);
      }
      .lg-head { display: flex; align-items: center; gap: 16px; margin-bottom: 16px; }
      .lg-icon { font-size: 44px; }
      .lg-badge {
        display: inline-block; background: #cc0000; color: #fff; font-size: 11px;
        font-weight: 700; padding: 4px 10px; border-radius: 999px; letter-spacing: 0.8px; margin-bottom: 6px;
      }
      .lg-title { font-size: 20px; font-weight: 700; margin: 0; color: #fff; }
      .lg-url {
        background: #0a0a16; border: 1px solid #2a1a28; border-radius: 8px;
        padding: 10px 12px; font-size: 12px; color: #ffb3b3; word-break: break-all; margin: 12px 0;
      }
      .lg-meta { display: flex; flex-wrap: wrap; gap: 8px; margin-bottom: 14px; }
      .lg-chip {
        background: rgba(255,255,255,0.08); border: 1px solid rgba(255,255,255,0.16);
        border-radius: 6px; padding: 4px 10px; font-size: 12px; font-weight: 600;
      }
      .lg-list { list-style: none; padding: 0; margin: 0 0 20px 0; display: flex; flex-direction: column; gap: 8px; }
      .lg-list li {
        background: rgba(204, 0, 0, 0.16); border-left: 3px solid #ff4444;
        padding: 8px 12px; border-radius: 6px; font-size: 13px; line-height: 1.4;
      }
      .lg-mod { display: block; font-size: 11px; color: #bbb; margin-top: 2px; }
      .lg-actions { display: flex; flex-wrap: wrap; gap: 10px; align-items: center; }
      .lg-btn {
        border: none; border-radius: 8px; padding: 10px 18px; font-size: 13px;
        font-weight: 600; cursor: pointer; transition: transform 0.15s, opacity 0.15s;
      }
      .lg-btn:hover { transform: translateY(-1px); }
      .lg-leave { background: #00c851; color: #fff; }
      .lg-trust { background: #1e2a45; color: #7dd3fc; border: 1px solid #38bdf860; }
      .lg-proceed { background: transparent; color: #aaa; border: 1px solid #444; margin-left: auto; }
    ` : `
      .lg-banner {
        position: fixed; top: 0; left: 0; right: 0; z-index: 2147483647;
        background: ${isCritical ? 'linear-gradient(135deg,#7B0000,#CC0000)' : 'linear-gradient(135deg,#CC0000,#FF5722)'};
        color: #fff; font-family: -apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,sans-serif;
        box-shadow: 0 4px 20px rgba(0,0,0,0.5); animation: slideDown 0.35s ease-out;
      }
      @keyframes slideDown { from { transform:translateY(-100%); opacity:0; } to { transform:translateY(0); opacity:1; } }
      .lg-inner { display:flex; align-items:center; padding:12px 20px; gap:14px; flex-wrap:wrap; }
      .lg-icon { font-size:26px; flex-shrink:0; }
      .lg-content { flex:1; min-width:200px; }
      .lg-title { font-size:14px; font-weight:700; margin:0 0 3px 0; }
      .lg-sub { font-size:12px; opacity:0.92; margin:0; }
      .lg-score { background:rgba(0,0,0,0.3); border-radius:8px; padding:4px 10px; font-size:12px; font-weight:700; }
      .lg-btns { display:flex; gap:8px; flex-wrap:wrap; }
      .lg-btn { border:none; border-radius:6px; padding:7px 14px; font-size:12px; font-weight:600; cursor:pointer; }
      .lg-leave { background:#00C851; color:#fff; }
      .lg-trust { background:rgba(0,0,0,0.35); color:#fff; border:1px solid rgba(255,255,255,0.4); }
      .lg-proceed { background:rgba(255,255,255,0.2); color:#fff; border:1px solid rgba(255,255,255,0.4); }
      .lg-findings { background:rgba(0,0,0,0.22); padding:8px 20px; font-size:11px; display:flex; flex-wrap:wrap; gap:8px; }
      .lg-finding { background:rgba(0,0,0,0.25); border-radius:4px; padding:3px 8px; }
      .lg-close { background:none; border:none; color:#fff; font-size:18px; cursor:pointer; padding:4px 8px; opacity:0.8; }
    `;
    shadow.appendChild(style);

    const container = document.createElement('div');
    if (useInterstitial) {
      container.className = 'lg-shield';
      container.innerHTML = `
        <div class="lg-card">
          <div class="lg-head">
            <div class="lg-icon">🚨</div>
            <div>
              <span class="lg-badge">LINKGUARD CRITICAL SHIELD · BLOCKED</span>
              <h1 class="lg-title">${escapeHtml(result.summary)}</h1>
            </div>
          </div>
          <div class="lg-url">${escapeHtml(result.url)}</div>
          <div class="lg-meta">
            <span class="lg-chip">Risk Score: ${result.score}/100 (${escapeHtml(result.level)})</span>
            ${metaChips.map(c => `<span class="lg-chip">${escapeHtml(c)}</span>`).join('')}
          </div>
          <ul class="lg-list">
            ${topFindings.map(f => `
              <li>
                ⚠ ${escapeHtml(f.text)}
                <span class="lg-mod">${escapeHtml(f.module || '')}</span>
              </li>
            `).join('')}
          </ul>
          <div class="lg-actions">
            <button class="lg-btn lg-leave" id="lg-leave">← Back to Safety</button>
            <button class="lg-btn lg-trust" id="lg-trust">Trust Domain</button>
            <button class="lg-btn lg-proceed" id="lg-proceed">Proceed Anyway (Unsafe)</button>
          </div>
        </div>
      `;
    } else {
      container.className = 'lg-banner';
      const shortUrl = (result.url || '').substring(0, 80) + ((result.url || '').length > 80 ? '…' : '');
      container.innerHTML = `
        <div class="lg-inner">
          <div class="lg-icon">${isCritical ? '🚨' : '🔴'}</div>
          <div class="lg-content">
            <p class="lg-title">LinkGuard: ${escapeHtml(result.level)} RISK DETECTED — ${escapeHtml(result.summary)}</p>
            <p class="lg-sub">URL: ${escapeHtml(shortUrl)}${metaChips.length ? ' · ' + escapeHtml(metaChips.join(' · ')) : ''}</p>
          </div>
          <div class="lg-score">Risk: ${result.score}/100</div>
          <div class="lg-btns">
            <button class="lg-btn lg-leave" id="lg-leave">← Leave (Safe)</button>
            <button class="lg-btn lg-trust" id="lg-trust">Trust</button>
            <button class="lg-btn lg-proceed" id="lg-proceed">Proceed</button>
          </div>
          <button class="lg-close" id="lg-close" aria-label="Close">✕</button>
        </div>
        ${topFindings.length ? `<div class="lg-findings">${topFindings.slice(0, 3).map(f => `<span class="lg-finding">⚠ ${escapeHtml(f.text.substring(0, 70))}</span>`).join('')}</div>` : ''}
      `;
    }

    shadow.appendChild(container);
    document.documentElement.prepend(hostEl);

    shadow.getElementById('lg-leave').addEventListener('click', () => {
      if (history.length > 1) history.back();
      else location.href = 'about:blank';
    });

    shadow.getElementById('lg-trust').addEventListener('click', () => {
      const domain = result.domain || location.hostname;
      chrome.runtime.sendMessage({ type: 'ADD_ALLOWLIST', domain, url: location.href }, () => {
        hostEl.remove();
      });
    });

    shadow.getElementById('lg-proceed').addEventListener('click', () => {
      userBypassedHost = true;
      try { sessionStorage.setItem('lg_bypass_' + location.hostname, '1'); } catch (e) {}
      hostEl.remove();
    });

    const closeBtn = shadow.getElementById('lg-close');
    if (closeBtn) {
      closeBtn.addEventListener('click', () => {
        userBypassedHost = true;
        hostEl.remove();
      });
    }
  }

  // ── Hover Link Tooltips (Multi-check using local URLAnalyzer) ──────────────
  let tooltip = null;

  document.addEventListener('mouseover', (e) => {
    if (!settingsCache.enabled || !settingsCache.showTooltips) return;
    const link = e.target.closest('a[href]');
    if (!link) return;
    const rawHref = link.getAttribute('href');
    if (!rawHref || rawHref.startsWith('#') || rawHref.startsWith('javascript:') || rawHref.startsWith('mailto:') || rawHref.startsWith('tel:')) return;

    let resolvedUrl;
    try {
      resolvedUrl = new URL(rawHref, location.href).href;
    } catch (err) {
      return;
    }
    if (!/^https?:\/\//i.test(resolvedUrl)) return;
    showLinkTooltip(link, resolvedUrl);
  });

  document.addEventListener('mouseout', (e) => {
    if (e.target.closest('a[href]') && tooltip) {
      tooltip.remove();
      tooltip = null;
    }
  });

  function showLinkTooltip(link, resolvedUrl) {
    if (tooltip) { tooltip.remove(); tooltip = null; }
    if (typeof URLAnalyzer === 'undefined') return;

    const analysis = URLAnalyzer.analyze(resolvedUrl, {
      allowlist: settingsCache.allowlist,
      blocklist: settingsCache.blocklist,
      enableML: false
    });

    if (analysis.score === 0) return;

    const topFinding = (analysis.findings || []).find(f => f.type === 'danger')
      || (analysis.findings || []).find(f => f.type === 'warning')
      || analysis.findings[0];
    const bg = analysis.score >= 71 ? '#7B0000' : analysis.score >= 46 ? '#CC0000' : analysis.score >= 21 ? '#E65100' : '#455A64';

    tooltip = document.createElement('div');
    tooltip.style.cssText = `position:fixed;z-index:2147483646;background:${bg};color:#fff;padding:5px 10px;border-radius:6px;font-size:11px;font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',sans-serif;pointer-events:none;max-width:300px;box-shadow:0 3px 12px rgba(0,0,0,0.35);line-height:1.35`;
    tooltip.textContent = `${analysis.levelIcon} ${analysis.level} (${analysis.score}/100): ${topFinding ? topFinding.text : analysis.summary}`;
    document.body.appendChild(tooltip);

    const rect = link.getBoundingClientRect();
    const topPos = rect.top > 42 ? rect.top - 34 : rect.bottom + 6;
    tooltip.style.left = Math.max(8, Math.min(rect.left, window.innerWidth - 310)) + 'px';
    tooltip.style.top = topPos + 'px';
  }

  // ── Background Communication & Initialization ──────────────────────────────
  chrome.runtime.onMessage.addListener((message) => {
    if (message.type === 'LINKGUARD_THREAT') {
      renderProtectionUI(message.result, message.blockCritical !== false);
    }
  });

  if (typeof chrome !== 'undefined' && chrome.runtime && chrome.runtime.sendMessage) {
    chrome.runtime.sendMessage({ type: 'GET_TAB_STATUS' }, (resp) => {
      if (chrome.runtime.lastError || !resp) return;
      settingsCache = { ...settingsCache, ...resp };
      if (!settingsCache.enabled) return;

      if (resp.scan && resp.scan.score >= 46) {
        renderProtectionUI(resp.scan, settingsCache.blockCritical);
      }

      if (settingsCache.enableDomInspection && !resp.scan?.internal && !resp.scan?.trusted) {
        const domFindings = inspectPageDOM();
        if (domFindings.length > 0) {
          chrome.runtime.sendMessage({
            type: 'REPORT_DOM_SIGNALS',
            url: location.href,
            domFindings
          }, (res) => {
            if (res?.result && res.result.score >= 46) {
              renderProtectionUI(res.result, settingsCache.blockCritical);
            }
          });
        }
      }
    });
  }
})();
