/**
 * LinkGuard - Background Service Worker (Manifest V3)
 * Intercepts navigation, analyzes URLs, manages storage & badge
 */
importScripts('../utils/urlAnalyzer.js');

const BADGE_COLORS = { SAFE:'#00C851', LOW:'#8BC34A', MEDIUM:'#FF8800', HIGH:'#CC0000', CRITICAL:'#7B0000' };
const BADGE_LABELS = { SAFE:'S', LOW:'L', MEDIUM:'M', HIGH:'H', CRITICAL:'C!' };
const MAX_HISTORY = 50;

// ── Default settings on install ──────────────────────────────────────────────
chrome.runtime.onInstalled.addListener(() => {
  chrome.storage.sync.set({
    enabled: true,
    blockCritical: true,
    showTooltips: true,
    showNotifications: true,
    vtApiKey: '',
    sbApiKey: '',
    scanCount: 0,
    threatsBlocked: 0
  });
  chrome.storage.local.set({ scanHistory: [], todayCount: 0, todayDate: new Date().toDateString() });
  console.log('[LinkGuard] Extension installed. Default settings applied.');
});

// ── Intercept navigation events ───────────────────────────────────────────────
chrome.webNavigation.onBeforeNavigate.addListener(async (details) => {
  if (details.frameId !== 0) return; // main frame only
  const settings = await chrome.storage.sync.get(['enabled','blockCritical','showNotifications']);
  if (!settings.enabled) return;

  const result = URLAnalyzer.analyze(details.url);
  await saveToHistory(result);
  updateBadge(details.tabId, result);

  if (result.score === 0 || result.level === 'LOW') return;

  // Send warning to content script
  try {
    await chrome.tabs.sendMessage(details.tabId, {
      type: 'LINKGUARD_THREAT',
      result: result
    });
  } catch(e) { /* content script not yet ready */ }

  // Desktop notification for HIGH+
  if (settings.showNotifications && result.score >= 46) {
    chrome.notifications.create(`lg-${Date.now()}`, {
      type: 'basic',
      iconUrl: '../icons/icon48.png',
      title: `LinkGuard: ${result.level} RISK DETECTED`,
      message: result.summary,
      priority: result.score >= 71 ? 2 : 1
    });
  }

  // Increment threats blocked counter
  if (result.score >= 46) {
    const s = await chrome.storage.sync.get(['threatsBlocked']);
    chrome.storage.sync.set({ threatsBlocked: (s.threatsBlocked || 0) + 1 });
  }
});

// ── Badge management ──────────────────────────────────────────────────────────
function updateBadge(tabId, result) {
  const color = BADGE_COLORS[result.level] || '#808080';
  const text  = BADGE_LABELS[result.level] || '?';
  chrome.action.setBadgeBackgroundColor({ color, tabId });
  chrome.action.setBadgeText({ text, tabId });
}

// ── History management ────────────────────────────────────────────────────────
async function saveToHistory(result) {
  const data = await chrome.storage.local.get(['scanHistory','todayCount','todayDate']);
  let history = data.scanHistory || [];
  history.unshift(result);
  if (history.length > MAX_HISTORY) history = history.slice(0, MAX_HISTORY);

  // Daily counter
  const today = new Date().toDateString();
  let todayCount = (data.todayDate === today) ? (data.todayCount || 0) : 0;
  todayCount++;

  await chrome.storage.local.set({ scanHistory: history, todayCount, todayDate: today });

  // Also update total scan count
  const s = await chrome.storage.sync.get(['scanCount']);
  chrome.storage.sync.set({ scanCount: (s.scanCount || 0) + 1 });
}

// ── Message handler (popup requests) ─────────────────────────────────────────
chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
  if (message.type === 'ANALYZE_URL') {
    const result = URLAnalyzer.analyze(message.url);
    sendResponse(result);
    return true;
  }
  if (message.type === 'GET_HISTORY') {
    chrome.storage.local.get(['scanHistory','todayCount'], (data) => {
      sendResponse({ history: data.scanHistory || [], todayCount: data.todayCount || 0 });
    });
    return true;
  }
  if (message.type === 'GET_STATS') {
    chrome.storage.sync.get(['scanCount','threatsBlocked'], sendResponse);
    return true;
  }
});
