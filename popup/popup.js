/**
 * LinkGuard - Popup Script
 * Displays real-time URL analysis and scan history
 */
document.addEventListener('DOMContentLoaded', async () => {
  // Load stats
  loadStats();

  // Get active tab and analyze
  const [tab] = await chrome.tabs.query({ active:true, currentWindow:true });
  if (!tab?.url) { showError('No active tab URL found.'); return; }

  displayURL(tab.url);

  // Request analysis from background
  chrome.runtime.sendMessage({ type:'ANALYZE_URL', url: tab.url }, (result) => {
    if (chrome.runtime.lastError || !result) { showError('Analysis failed.'); return; }
    displayResult(result);
  });

  // Load history
  chrome.runtime.sendMessage({ type:'GET_HISTORY' }, (data) => {
    if (data?.history) displayHistory(data.history);
    if (data?.todayCount !== undefined) document.getElementById('todayCount').textContent = data.todayCount;
  });

  // Settings button
  document.getElementById('settingsBtn').addEventListener('click', () => {
    chrome.runtime.openOptionsPage();
  });

  // Deep Scan button
  document.getElementById('deepScanBtn').addEventListener('click', () => deepScan(tab.url));

  // Clear history
  document.getElementById('clearHistoryBtn').addEventListener('click', () => {
    chrome.storage.local.set({ scanHistory:[], todayCount:0 });
    document.getElementById('historyList').innerHTML = '<div class="finding-placeholder">History cleared</div>';
    document.getElementById('todayCount').textContent = '0';
  });
});

function displayURL(url) {
  try {
    const p = new URL(url);
    document.getElementById('urlBar').textContent = p.hostname + p.pathname.substring(0,30);
  } catch(e) {
    document.getElementById('urlBar').textContent = url.substring(0, 50);
  }
}

function displayResult(result) {
  // Animate score ring
  const ring = document.getElementById('ringFill');
  const circumference = 314;
  const offset = circumference - (result.score / 100) * circumference;
  ring.style.strokeDashoffset = offset;
  ring.style.stroke = result.levelColor;

  // Score number (count-up animation)
  animateNumber('scoreNumber', 0, result.score, 800);

  // Risk badge
  const badge = document.getElementById('riskBadge');
  badge.textContent = result.level;
  badge.className = 'risk-badge ' + result.level;

  // Summary
  document.getElementById('riskSummary').textContent = result.summary;

  // Timestamp
  if (result.timestamp) {
    const d = new Date(result.timestamp);
    document.getElementById('riskTimestamp').textContent = 'Scanned at ' + d.toLocaleTimeString();
  }

  // Findings
  displayFindings(result.findings || []);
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
    <div class="finding-item ${f.type}">
      <span class="finding-icon">${f.type==='danger'?'🚨':f.type==='warning'?'⚠️':f.type==='safe'?'✅':'ℹ️'}</span>
      <div class="finding-text">
        ${f.text}
        <div class="finding-module">${f.module||''}</div>
      </div>
      ${f.weight > 0 ? `<span class="finding-weight">+${f.weight}</span>` : ''}
    </div>
  `).join('');
}

function displayHistory(history) {
  const list = document.getElementById('historyList');
  if (!history || history.length === 0) {
    list.innerHTML = '<div class="finding-placeholder">No scan history</div>';
    return;
  }
  list.innerHTML = history.slice(0,8).map(item => {
    let hostname = item.url;
    try { hostname = new URL(item.url).hostname; } catch(e){}
    const time = item.timestamp ? new Date(item.timestamp).toLocaleTimeString([], {hour:'2-digit',minute:'2-digit'}) : '';
    return `
      <div class="history-item">
        <div class="history-dot" style="background:${item.levelColor || '#888'}"></div>
        <div class="history-url" title="${item.url}">${hostname}</div>
        <div class="history-score" style="color:${item.levelColor || '#888'}">${item.score}</div>
        <div class="history-time">${time}</div>
      </div>
    `;
  }).join('');
}

async function loadStats() {
  chrome.runtime.sendMessage({ type:'GET_STATS' }, (data) => {
    if (data) {
      document.getElementById('threatsCount').textContent = data.threatsBlocked || 0;
      document.getElementById('totalCount').textContent = data.scanCount || 0;
    }
  });
}

async function deepScan(url) {
  const btn = document.getElementById('deepScanBtn');
  const result = document.getElementById('deepScanResult');
  btn.textContent = '⏳ Scanning with VirusTotal...';
  btn.classList.add('loading');
  btn.disabled = true;
  result.style.display = 'block';

  const settings = await chrome.storage.sync.get(['vtApiKey']);
  if (!settings.vtApiKey) {
    result.className = 'deep-scan-result vt-nokey';
    result.textContent = '⚠ No VirusTotal API key. Go to Settings → Add your free API key from virustotal.com';
    btn.textContent = '🔬 Deep Scan (VirusTotal)';
    btn.disabled = false;
    btn.classList.remove('loading');
    return;
  }
  // Simulate (real VT call requires background)
  result.className = 'deep-scan-result vt-clean';
  result.textContent = 'VirusTotal API key found. For full scan, use the VirusTotal website directly. Key saved in settings.';
  btn.textContent = '🔬 Deep Scan (VirusTotal)';
  btn.disabled = false;
  btn.classList.remove('loading');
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
