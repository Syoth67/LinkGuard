const DEFAULTS = {
  enabled: true,
  blockCritical: true,
  showTooltips: true,
  showNotifications: true,
  enableCloudChecks: true,
  unwrapRedirects: true,
  enableDomInspection: true,
  enableML: true,
  vtApiKey: '',
  sbApiKey: '',
  allowlist: [],
  blocklist: []
};

document.addEventListener('DOMContentLoaded', () => {
  loadSettings();

  document.getElementById('saveBtn').addEventListener('click', saveSettings);
  document.getElementById('resetBtn').addEventListener('click', resetSettings);
  document.getElementById('testKeysBtn').addEventListener('click', testApiKeys);
  document.getElementById('toggleVtKey').addEventListener('click', () => toggleVis('vtKey'));
  document.getElementById('toggleSbKey').addEventListener('click', () => toggleVis('sbKey'));
});

function escapeHtml(str) {
  return String(str || '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;');
}

function testApiKeys() {
  const btn = document.getElementById('testKeysBtn');
  const box = document.getElementById('apiTestResult');
  const vtApiKey = document.getElementById('vtKey').value.trim();
  const sbApiKey = document.getElementById('sbKey').value.trim();

  btn.disabled = true;
  btn.textContent = '⏳ Testing keys...';
  box.style.display = 'block';
  box.textContent = 'Checking VirusTotal and Google Safe Browsing endpoints...';

  chrome.runtime.sendMessage({ type: 'TEST_API_KEYS', vtApiKey, sbApiKey }, (res) => {
    btn.disabled = false;
    btn.textContent = '🧪 Test API Keys';
    if (chrome.runtime.lastError || !res) {
      box.innerHTML = '<span style="color:#ff6b6b">❌ Could not contact background worker. Reload the extension and try again.</span>';
      return;
    }

    const formatLine = (label, item) => {
      if (!item) return '';
      const color = item.ok ? '#00C851' : item.missing ? '#FFB74D' : '#ff6b6b';
      const icon = item.ok ? '✅' : item.missing ? '⚠️' : '❌';
      return `<div style="color:${color}">${icon} <strong>${label}:</strong> ${escapeHtml(item.detail)}</div>`;
    };

    box.innerHTML = formatLine('VirusTotal v3', res.virusTotal) + formatLine('Google Safe Browsing v4', res.safeBrowsing);
  });
}

function parseDomainList(text) {
  return Array.from(new Set(
    String(text || '')
      .split(/[\r\n,]+/)
      .map(s => s.trim().toLowerCase().replace(/^https?:\/\//, '').split('/')[0])
      .filter(Boolean)
  ));
}

async function loadSettings() {
  const s = await chrome.storage.sync.get(Object.keys(DEFAULTS));
  document.getElementById('vtKey').value = s.vtApiKey || '';
  document.getElementById('sbKey').value = s.sbApiKey || '';
  document.getElementById('enabled').checked = s.enabled !== false;
  document.getElementById('blockCritical').checked = s.blockCritical !== false;
  document.getElementById('showTooltips').checked = s.showTooltips !== false;
  document.getElementById('showNotifications').checked = s.showNotifications !== false;
  document.getElementById('enableCloudChecks').checked = s.enableCloudChecks !== false;
  document.getElementById('unwrapRedirects').checked = s.unwrapRedirects !== false;
  document.getElementById('enableDomInspection').checked = s.enableDomInspection !== false;
  document.getElementById('enableML').checked = s.enableML !== false;
  document.getElementById('allowlist').value = (s.allowlist || []).join('\n');
  document.getElementById('blocklist').value = (s.blocklist || []).join('\n');
}

async function saveSettings() {
  await chrome.storage.sync.set({
    vtApiKey: document.getElementById('vtKey').value.trim(),
    sbApiKey: document.getElementById('sbKey').value.trim(),
    enabled: document.getElementById('enabled').checked,
    blockCritical: document.getElementById('blockCritical').checked,
    showTooltips: document.getElementById('showTooltips').checked,
    showNotifications: document.getElementById('showNotifications').checked,
    enableCloudChecks: document.getElementById('enableCloudChecks').checked,
    unwrapRedirects: document.getElementById('unwrapRedirects').checked,
    enableDomInspection: document.getElementById('enableDomInspection').checked,
    enableML: document.getElementById('enableML').checked,
    allowlist: parseDomainList(document.getElementById('allowlist').value),
    blocklist: parseDomainList(document.getElementById('blocklist').value)
  });
  showToast('Settings saved successfully!', 'success');
}

async function resetSettings() {
  await chrome.storage.sync.set(DEFAULTS);
  await loadSettings();
  showToast('Reset to default settings', 'success');
}

function toggleVis(id) {
  const el = document.getElementById(id);
  el.type = el.type === 'password' ? 'text' : 'password';
}

function showToast(msg, type) {
  const t = document.getElementById('toast');
  t.textContent = msg;
  t.className = 'toast ' + type + ' show';
  setTimeout(() => { t.className = 'toast'; }, 3000);
}
