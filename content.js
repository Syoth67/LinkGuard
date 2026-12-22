/**
 * LinkGuard - Content Script
 * Injects warning overlays and link tooltips
 */
(function() {
  'use strict';
  let warningShown = false;

  // ── Receive messages from background ─────────────────────────────────────
  chrome.runtime.onMessage.addListener((message) => {
    if (message.type === 'LINKGUARD_THREAT' && !warningShown) {
      const { result } = message;
      if (result.score >= 46) showWarningBanner(result);
    }
  });

  // ── Warning Banner ────────────────────────────────────────────────────────
  function showWarningBanner(result) {
    warningShown = true;
    const isCritical = result.score >= 71;

    const host = document.createElement('div');
    host.id = 'linkguard-host';
    const shadow = host.attachShadow({ mode: 'closed' });

    const style = document.createElement('style');
    style.textContent = `
      .lg-banner {
        position: fixed; top: 0; left: 0; right: 0; z-index: 2147483647;
        background: ${isCritical ? 'linear-gradient(135deg,#7B0000,#CC0000)' : 'linear-gradient(135deg,#CC0000,#FF5722)'};
        color: #fff; font-family: -apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,sans-serif;
        box-shadow: 0 4px 20px rgba(0,0,0,0.5); animation: slideDown 0.4s ease-out;
        padding: 0;
      }
      @keyframes slideDown { from { transform:translateY(-100%); opacity:0; } to { transform:translateY(0); opacity:1; } }
      .lg-inner { display:flex; align-items:center; padding:12px 20px; gap:16px; max-width:100%; flex-wrap:wrap; }
      .lg-icon { font-size:28px; flex-shrink:0; }
      .lg-content { flex:1; min-width:200px; }
      .lg-title { font-size:15px; font-weight:700; margin:0 0 4px 0; }
      .lg-sub { font-size:12px; opacity:0.9; margin:0; }
      .lg-score { background:rgba(0,0,0,0.3); border-radius:8px; padding:4px 10px; font-size:13px; font-weight:700; flex-shrink:0; }
      .lg-btns { display:flex; gap:8px; flex-shrink:0; }
      .lg-btn { border:none; border-radius:6px; padding:8px 16px; font-size:13px; font-weight:600; cursor:pointer; transition:all 0.2s; }
      .lg-btn-leave { background:#00C851; color:#fff; }
      .lg-btn-leave:hover { background:#00A040; transform:translateY(-1px); }
      .lg-btn-proceed { background:rgba(255,255,255,0.2); color:#fff; border:1px solid rgba(255,255,255,0.4); }
      .lg-btn-proceed:hover { background:rgba(255,255,255,0.3); }
      .lg-findings { background:rgba(0,0,0,0.2); padding:8px 20px; font-size:11px; display:flex; flex-wrap:wrap; gap:8px; }
      .lg-finding { background:rgba(0,0,0,0.2); border-radius:4px; padding:3px 8px; }
      .lg-close { background:none; border:none; color:#fff; font-size:20px; cursor:pointer; padding:4px 8px; opacity:0.7; margin-left:auto; }
      .lg-close:hover { opacity:1; }
    `;
    shadow.appendChild(style);

    const banner = document.createElement('div');
    banner.className = 'lg-banner';

    const topFindings = (result.findings || []).filter(f => f.type === 'danger' || f.type === 'warning').slice(0, 3);

    banner.innerHTML = `
      <div class="lg-inner">
        <div class="lg-icon">${isCritical ? '🚨' : '🔴'}</div>
        <div class="lg-content">
          <p class="lg-title">LinkGuard: ${result.level} RISK DETECTED — ${result.summary}</p>
          <p class="lg-sub">URL: ${(result.url || '').substring(0, 80)}${(result.url||'').length > 80 ? '…' : ''}</p>
        </div>
        <div class="lg-score">Risk: ${result.score}/100</div>
        <div class="lg-btns">
          <button class="lg-btn lg-btn-leave" id="lg-leave">← Leave (Safe)</button>
          <button class="lg-btn lg-btn-proceed" id="lg-proceed">Proceed Anyway</button>
        </div>
        <button class="lg-close" id="lg-close">✕</button>
      </div>
      ${topFindings.length > 0 ? `<div class="lg-findings">${topFindings.map(f => `<span class="lg-finding">⚠ ${f.text.substring(0,60)}</span>`).join('')}</div>` : ''}
    `;
    shadow.appendChild(banner);
    document.documentElement.prepend(host);

    shadow.getElementById('lg-leave').addEventListener('click', () => { history.back(); });
    shadow.getElementById('lg-proceed').addEventListener('click', () => { host.remove(); warningShown = false; });
    shadow.getElementById('lg-close').addEventListener('click', () => { host.remove(); warningShown = false; });
  }

  // ── Link Tooltips (hover) ────────────────────────────────────────────────
  let tooltip = null;
  document.addEventListener('mouseover', (e) => {
    const link = e.target.closest('a[href]');
    if (!link) return;
    const href = link.getAttribute('href');
    if (!href || href.startsWith('#') || href.startsWith('javascript:')) return;
    showLinkTooltip(link, href);
  });
  document.addEventListener('mouseout', (e) => {
    if (e.target.closest('a[href]') && tooltip) {
      tooltip.remove(); tooltip = null;
    }
  });

  function showLinkTooltip(link, href) {
    if (tooltip) { tooltip.remove(); tooltip = null; }
    // Quick local checks only (no API call for tooltips)
    let suspicious = false;
    let reason = '';
    if (href.startsWith('http://')) { suspicious = true; reason = '⚠ HTTP link (no encryption)'; }
    else if (/(\d{1,3}\.){3}\d{1,3}/.test(href)) { suspicious = true; reason = '⚠ IP address link'; }
    else if (['bit.ly','tinyurl.com','goo.gl'].some(s => href.includes(s))) { suspicious = true; reason = '⚠ URL shortener'; }
    if (!suspicious) return; // only show tooltip for suspicious links

    tooltip = document.createElement('div');
    tooltip.style.cssText = `position:fixed;z-index:2147483646;background:#CC0000;color:#fff;padding:4px 10px;border-radius:4px;font-size:11px;font-family:sans-serif;pointer-events:none;max-width:250px;box-shadow:0 2px 8px rgba(0,0,0,0.3)`;
    tooltip.textContent = reason;
    document.body.appendChild(tooltip);

    const rect = link.getBoundingClientRect();
    tooltip.style.left = Math.min(rect.left, window.innerWidth - 260) + 'px';
    tooltip.style.top = (rect.top - 30) + 'px';
  }
})();
