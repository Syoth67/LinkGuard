/**
 * LinkGuard - Popup Script
 * Displays real-time multi-stage URL analysis, ML probability, RDAP telemetry & scan history
 */
let currentTab = null;
let currentResult = null;

function escapeHtml(str) {
  return String(str || '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

document.addEventListener('DOMContentLoaded', async () => {
  loadStats();

  const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
  currentTab = tab;
  if (!tab?.url) {
    showError('No active tab URL found.');
    return;
  }

  displayURL(tab.url);

  chrome.runtime.sendMessage({ type: 'ANALYZE_URL', url: tab.url, tabId: tab.id }, (result) => {
    if (chrome.runtime.lastError || !result) {
      showError('Analysis failed.');
      return;
    }
    currentResult = result;
    displayResult(result);
  });

  chrome.runtime.sendMessage({ type: 'GET_HISTORY' }, (data) => {
    if (data?.history) displayHistory(data.history);
    if (data?.todayCount !== undefined) {
      document.getElementById('todayCount').textContent = data.todayCount;
    }
  });

  document.getElementById('settingsBtn').addEventListener('click', () => {
    chrome.runtime.openOptionsPage();
  });

  document.getElementById('deepScanBtn').addEventListener('click', () => {
    deepScan(tab.url, tab.id);
  });

  document.getElementById('trustDomainBtn').addEventListener('click', () => {
    trustCurrentDomain(tab.url, tab.id);
  });

  document.getElementById('clearHistoryBtn').addEventListener('click', () => {
    chrome.storage.local.set({ scanHistory: [], todayCount: 0 });
    document.getElementById('historyList').innerHTML = '<div class="finding-placeholder">History cleared</div>';
    document.getElementById('todayCount').textContent = '0';
  });
});

function displayURL(url) {
  try {
    const p = new URL(url);
    document.getElementById('urlBar').textContent = p.hostname + p.pathname.substring(0, 35);
    document.getElementById('urlBar').title = url;
  } catch (e) {
    document.getElementById('urlBar').textContent = url.substring(0, 50);
  }
}

function displayResult(result) {
  const ring = document.getElementById('ringFill');
  const circumference = 314;
  const offset = circumference - (result.score / 100) * circumference;
  ring.style.strokeDashoffset = offset;
  ring.style.stroke = result.levelColor;

  animateNumber('scoreNumber', 0, result.score, 650);

  const badge = document.getElementById('riskBadge');
  badge.textContent = result.level;
  badge.className = 'risk-badge ' + result.level;

  document.getElementById('riskSummary').textContent = result.summary;

  if (result.timestamp) {
    const d = new Date(result.timestamp);
    document.getElementById('riskTimestamp').textContent = 'Scanned at ' + d.toLocaleTimeString();
  }

  updatePipelineStrip(result);
  displayFindings(result.findings || []);

  const trustBtn = document.getElementById('trustDomainBtn');
  if (result.internal || result.trusted) {
    trustBtn.disabled = true;
    trustBtn.textContent = result.trusted ? '✓ Trusted' : '—';
  } else {
    trustBtn.disabled = false;
    trustBtn.textContent = '✓ Trust';
  }
}

function updatePipelineStrip(result) {
  const stages = result.stages || {};
  const normEl = document.getElementById('stageNorm');
  const cloudEl = document.getElementById('stageCloud');
  const domEl = document.getElementById('stageDom');
  const mlEl = document.getElementById('stageMl');
  const telemetryEl = document.getElementById('telemetryRow');

  normEl.className = 'stage-pill ' + (stages.normalization ? 'active' : '');
  cloudEl.className = 'stage-pill ' + (stages.reputation ? 'active' : '');
  domEl.className = 'stage-pill ' + (stages.dom || stages.heuristics ? 'active' : '');

  if (result.ml) {
    const pct = result.ml.percentage;
    mlEl.textContent = `4. ML: ${pct}%`;
    mlEl.className = 'stage-pill ' + (pct >= 70 ? 'danger' : pct >= 40 ? 'warn' : 'active');
  } else {
    mlEl.textContent = '4. ML: off';
    mlEl.className = 'stage-pill';
  }

  const notes = [];
  if (result.domainAge) notes.push(`Domain Age: ${result.domainAge.ageDays}d (${result.domainAge.createdDate})`);
  if (result.dns?.ips?.length) notes.push(`DNS IP: ${result.dns.ips[0]}`);
  if (result.finalUrl && result.finalUrl !== result.url) {
    notes.push(`Final URL: ${result.finalUrl.slice(0, 40)}`);
  }

  if (notes.length > 0) {
    telemetryEl.style.display = 'flex';
    telemetryEl.textContent = notes.join(' · ');
  } else {
    telemetryEl.style.display = 'none';
  }
}

function displayFindings(findings) {
  const list = document.getElementById('findingsList');
  const count = document.getElementById('findingsCount');
  const realFindings = findings.filter(f => f.code !== 'INTERNAL');
  count.textContent = realFindings.length + ' checks';

  if (realFindings.length === 0) {
    list.innerHTML = '<div class="finding-placeholder">✅ No threats detected</div>';
    return;
  }
  list.innerHTML = realFindings.map(f => `
    <div class="finding-item ${escapeHtml(f.type)}">
      <span class="finding-icon">${f.type === 'danger' ? '🚨' : f.type === 'warning' ? '⚠️' : f.type === 'safe' ? '✅' : 'ℹ️'}</span>
      <div class="finding-text">
        ${escapeHtml(f.text)}
        <div class="finding-module">${escapeHtml(f.module || '')}</div>
      </div>
      ${f.weight > 0 ? `<span class="finding-weight">+${Number(f.weight)}</span>` : ''}
    </div>
  `).join('');
}

function displayHistory(history) {
  const list = document.getElementById('historyList');
  if (!history || history.length === 0) {
    list.innerHTML = '<div class="finding-placeholder">No scan history</div>';
    return;
  }
  list.innerHTML = history.slice(0, 8).map(item => {
    let hostname = item.url;
    try { hostname = new URL(item.url).hostname; } catch (e) {}
    const time = item.timestamp ? new Date(item.timestamp).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' }) : '';
    return `
      <div class="history-item">
        <div class="history-dot" style="background:${escapeHtml(item.levelColor || '#888')}"></div>
        <div class="history-url" title="${escapeHtml(item.url)}">${escapeHtml(hostname)}</div>
        <div class="history-score" style="color:${escapeHtml(item.levelColor || '#888')}">${Number(item.score)}</div>
        <div class="history-time">${escapeHtml(time)}</div>
      </div>
    `;
  }).join('');
}

function loadStats() {
  chrome.runtime.sendMessage({ type: 'GET_STATS' }, (data) => {
    if (data) {
      document.getElementById('threatsCount').textContent = data.threatsBlocked || 0;
      document.getElementById('totalCount').textContent = data.scanCount || 0;
    }
  });
}

function deepScan(url, tabId) {
  const btn = document.getElementById('deepScanBtn');
  const box = document.getElementById('deepScanResult');
  btn.textContent = '⏳ Running Cloud + VT Scan...';
  btn.classList.add('loading');
  btn.disabled = true;
  box.style.display = 'block';
  box.className = 'deep-scan-result';
  box.textContent = 'Checking RDAP, DoH DNS, redirects, Safe Browsing, and VirusTotal...';

  chrome.runtime.sendMessage({ type: 'DEEP_SCAN', url, tabId }, (resp) => {
    btn.innerHTML = '<span class="btn-icon">🔬</span> Deep Scan (Cloud + VT)';
    btn.disabled = false;
    btn.classList.remove('loading');

    if (chrome.runtime.lastError || !resp?.result) {
      box.className = 'deep-scan-result vt-nokey';
      box.textContent = '⚠ Deep scan could not complete for this page.';
      return;
    }

    const r = resp.result;
    currentResult = r;
    displayResult(r);

    const vt = r.virusTotal;
    const sb = r.safeBrowsing;
    const parts = [];

    if (r.domainAge) parts.push(`RDAP age: ${r.domainAge.ageDays}d`);
    if (sb) {
      parts.push(sb.flagged ? `Safe Browsing: ${sb.threatType}` : sb.error ? `Safe Browsing: ${sb.error}` : 'Safe Browsing: Clean');
    }
    if (vt) {
      if (vt.flagged) parts.push(`VirusTotal: ${vt.threatCount}/${vt.totalScans} flagged`);
      else if (vt.pending) parts.push(vt.message);
      else if (vt.error) parts.push(`VirusTotal: ${vt.error}`);
      else parts.push(`VirusTotal: 0/${vt.totalScans} clean`);
    } else if (!resp.hasVtKey) {
      parts.push('No VirusTotal key (add in Settings for 90+ AV engines)');
    }

    if (r.score >= 46 || vt?.flagged || sb?.flagged) {
      box.className = 'deep-scan-result vt-threat';
    } else if (!resp.hasVtKey || vt?.error || vt?.pending) {
      box.className = 'deep-scan-result vt-nokey';
    } else {
      box.className = 'deep-scan-result vt-clean';
    }
    box.textContent = parts.join(' · ') || 'Deep scan complete.';
  });
}

function trustCurrentDomain(url, tabId) {
  let domain = currentResult?.domain || '';
  if (!domain) {
    try { domain = new URL(url).hostname.toLowerCase(); } catch (e) {}
  }
  if (!domain) return;

  chrome.runtime.sendMessage({ type: 'ADD_ALLOWLIST', domain, url, tabId }, (resp) => {
    if (resp?.result) {
      currentResult = resp.result;
      displayResult(resp.result);
    }
  });
}

function animateNumber(id, start, end, duration) {
  const el = document.getElementById(id);
  const range = end - start;
  const startTime = performance.now();
  function update(currentTime) {
    const elapsed = currentTime - startTime;
    const progress = Math.min(elapsed / duration, 1);
    const eased = 1 - Math.pow(1 - progress, 3);
    el.textContent = Math.round(start + range * eased);
    if (progress < 1) requestAnimationFrame(update);
  }
  requestAnimationFrame(update);
}

function showError(msg) {
  document.getElementById('riskSummary').textContent = msg;
  document.getElementById('scoreNumber').textContent = '?';
}
