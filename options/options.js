const DEFAULTS = { enabled: true, blockCritical: true, showTooltips: true, showNotifications: true, vtApiKey: '', sbApiKey: '' };

document.addEventListener('DOMContentLoaded', () => {
  loadSettings();

  document.getElementById('saveBtn').addEventListener('click', saveSettings);
  document.getElementById('resetBtn').addEventListener('click', resetSettings);
  document.getElementById('toggleVtKey').addEventListener('click', () => toggleVis('vtKey'));
  document.getElementById('toggleSbKey').addEventListener('click', () => toggleVis('sbKey'));
});

async function loadSettings() {
  const s = await chrome.storage.sync.get(Object.keys(DEFAULTS));
  document.getElementById('vtKey').value = s.vtApiKey || '';
  document.getElementById('sbKey').value = s.sbApiKey || '';
  document.getElementById('enabled').checked = s.enabled !== false;
  document.getElementById('blockCritical').checked = s.blockCritical !== false;
  document.getElementById('showTooltips').checked = s.showTooltips !== false;
  document.getElementById('showNotifications').checked = s.showNotifications !== false;
}

async function saveSettings() {
  await chrome.storage.sync.set({
    vtApiKey: document.getElementById('vtKey').value.trim(),
    sbApiKey: document.getElementById('sbKey').value.trim(),
    enabled: document.getElementById('enabled').checked,
    blockCritical: document.getElementById('blockCritical').checked,
    showTooltips: document.getElementById('showTooltips').checked,
    showNotifications: document.getElementById('showNotifications').checked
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
