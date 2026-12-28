/**
 * LinkGuard - Background Service Worker (Manifest V3)
 * Orchestrates the Multi-Stage Link Safety Pipeline:
 * Stage 1: Normalization, IDN Homograph & Local Allowlist/Blocklist
 * Stage 2: Cloud Reputation (RDAP Domain Age, DoH DNS, Safe Browsing, VirusTotal)
 * Stage 3: Lexical & Live DOM Heuristics + Shortener Unwrapping
 * Stage 4: On-Device ML Risk Classification
 * Stage 5/6: Active Interstitial Blocking, Badges & Notifications
 */
importScripts('utils/mlScorer.js', 'utils/urlAnalyzer.js', 'utils/apiHandler.js');

const BADGE_COLORS = { SAFE: '#00C851', LOW: '#8BC34A', MEDIUM: '#FF8800', HIGH: '#CC0000', CRITICAL: '#7B0000' };
const BADGE_LABELS = { SAFE: 'S', LOW: 'L', MEDIUM: 'M', HIGH: 'H', CRITICAL: 'C!' };
const MAX_HISTORY = 50;

const DEFAULT_SETTINGS = {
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
  blocklist: [],
  scanCount: 0,
  threatsBlocked: 0
};

// In-memory cache backed by chrome.storage.session when available
const memoryTabScans = new Map();
const notifiedNavs = new Set();

async function getSettings() {
  const stored = await chrome.storage.sync.get(Object.keys(DEFAULT_SETTINGS));
  return { ...DEFAULT_SETTINGS, ...stored };
}

async function setTabScan(tabId, scan) {
  if (typeof tabId !== 'number' || tabId < 0) return;
  memoryTabScans.set(tabId, scan);
  if (chrome.storage.session) {
    try {
      await chrome.storage.session.set({ [`tab_${tabId}`]: scan });
    } catch (e) {}
  }
}

async function getTabScan(tabId) {
  if (typeof tabId !== 'number' || tabId < 0) return null;
  if (memoryTabScans.has(tabId)) return memoryTabScans.get(tabId);
  if (chrome.storage.session) {
    try {
      const data = await chrome.storage.session.get(`tab_${tabId}`);
      if (data && data[`tab_${tabId}`]) {
        memoryTabScans.set(tabId, data[`tab_${tabId}`]);
        return data[`tab_${tabId}`];
      }
    } catch (e) {}
  }
  return null;
}

// ── Default settings on install/update ───────────────────────────────────────
chrome.runtime.onInstalled.addListener(async () => {
  const existing = await chrome.storage.sync.get(null);
  await chrome.storage.sync.set({ ...DEFAULT_SETTINGS, ...existing });
  const local = await chrome.storage.local.get(['scanHistory', 'todayCount', 'todayDate']);
  if (!local.scanHistory) {
    await chrome.storage.local.set({ scanHistory: [], todayCount: 0, todayDate: new Date().toDateString() });
  }
  console.log('[LinkGuard] Multi-stage pipeline initialized.');
});

// ── Clean up tab state on close ──────────────────────────────────────────────
chrome.tabs.onRemoved.addListener((tabId) => {
  memoryTabScans.delete(tabId);
  if (chrome.storage.session) {
    chrome.storage.session.remove(`tab_${tabId}`).catch(() => {});
  }
});

// ── Stage 2 Async Cloud & Redirect Pipeline ──────────────────────────────────
async function runStage2Pipeline(baseResult, settings, options = {}) {
  if (!baseResult || baseResult.internal || baseResult.trusted) return baseResult;
  const url = baseResult.url;
  if (!/^https?:\/\//i.test(url)) return baseResult;

  const extraFindings = [];
  const metadataPatch = { stages: { ...baseResult.stages, reputation: true } };
  let parsedHost = '';
  try { parsedHost = new URL(url).hostname.toLowerCase(); } catch (e) {}
  const domain = baseResult.domain || parsedHost;

  const tasks = [];

  // 1. Auto-unwrap shortened URLs (or any URL on manual Deep Scan)
  const isShortener = URLAnalyzer.URL_SHORTENERS.some(s => parsedHost === s || parsedHost === 'www.' + s);
  if ((settings.unwrapRedirects && isShortener) || options.forceUnwrap) {
    tasks.push(
      APIHandler.unwrapRedirects(url).then((redir) => {
        if (redir && redir.redirected && redir.finalUrl) {
          metadataPatch.finalUrl = redir.finalUrl;
          const destResult = URLAnalyzer.analyze(redir.finalUrl, {
            allowlist: settings.allowlist,
            blocklist: settings.blocklist,
            enableML: settings.enableML
          });
          if (destResult.score >= 30) {
            extraFindings.push({
              type: 'danger',
              code: 'UNWRAPPED_THREAT',
              weight: Math.min(45, destResult.score),
              text: `Shortener/redirect resolves to risky destination: ${destResult.domain || redir.finalUrl.slice(0, 60)} (score ${destResult.score})`,
              module: 'Stage 3: Redirect Unwrapping'
            });
          } else {
            extraFindings.push({
              type: 'info',
              code: 'UNWRAPPED_URL',
              weight: 0,
              text: `Resolves to destination: ${destResult.domain || redir.finalUrl.slice(0, 60)}`,
              module: 'Stage 3: Redirect Unwrapping'
            });
          }
        }
      })
    );
  }

  // 2. Keyless RDAP Domain Age + DNS-over-HTTPS
  if (settings.enableCloudChecks && domain) {
    tasks.push(
      APIHandler.checkDomainAgeRDAP(domain).then((rdap) => {
        if (!rdap) return;
        metadataPatch.domainAge = rdap;
        if (rdap.riskLevel === 'BRAND_NEW') {
          extraFindings.push({
            type: 'danger',
            code: 'NEW_DOMAIN_CRITICAL',
            weight: rdap.riskWeight,
            text: `Domain registered only ${rdap.ageDays} day(s) ago (${rdap.createdDate}) — high zero-day phishing risk`,
            module: 'Stage 2: RDAP Domain Age'
          });
        } else if (rdap.riskLevel === 'RECENT') {
          extraFindings.push({
            type: 'warning',
            code: 'NEW_DOMAIN_RECENT',
            weight: rdap.riskWeight,
            text: `Newly registered domain (${rdap.ageDays} days old, ${rdap.createdDate})`,
            module: 'Stage 2: RDAP Domain Age'
          });
        } else if (rdap.riskLevel === 'YOUNG') {
          extraFindings.push({
            type: 'info',
            code: 'YOUNG_DOMAIN',
            weight: rdap.riskWeight,
            text: `Young domain (${rdap.ageDays} days old, registered ${rdap.createdDate})`,
            module: 'Stage 2: RDAP Domain Age'
          });
        } else if (rdap.ageDays >= 365) {
          extraFindings.push({
            type: 'safe',
            code: 'ESTABLISHED_DOMAIN',
            weight: 0,
            text: `Established domain (${Math.floor(rdap.ageDays / 365)}+ yr old, since ${rdap.createdDate})`,
            module: 'Stage 2: RDAP Domain Age'
          });
        }
      })
    );

    tasks.push(
      APIHandler.checkDNS(parsedHost).then((dns) => {
        if (!dns) return;
        metadataPatch.dns = dns;
        if (dns.dnsRebinding) {
          extraFindings.push({
            type: 'danger',
            code: 'DNS_REBINDING',
            weight: 50,
            text: `Public hostname resolves to private/loopback IP (${dns.ips.join(', ')}) — DNS rebinding risk`,
            module: 'Stage 2: DoH DNS Guard'
          });
        } else if (dns.fastFluxSuspicion) {
          extraFindings.push({
            type: 'warning',
            code: 'FAST_FLUX_DNS',
            weight: 20,
            text: `Low DNS TTL (${dns.minTTL}s) across multiple IPs — possible fast-flux hosting`,
            module: 'Stage 2: DoH DNS Guard'
          });
        } else if (dns.nxdomain) {
          extraFindings.push({
            type: 'warning',
            code: 'DNS_NXDOMAIN',
            weight: 15,
            text: 'Domain returned NXDOMAIN (non-existent DNS record)',
            module: 'Stage 2: DoH DNS Guard'
          });
        }
      })
    );
  }

  // 3. Google Safe Browsing v4 (when key is configured)
  if (settings.sbApiKey) {
    tasks.push(
      APIHandler.checkSafeBrowsing(url, settings.sbApiKey).then((gsb) => {
        if (!gsb) return;
        metadataPatch.safeBrowsing = gsb;
        if (gsb.flagged) {
          extraFindings.push({
            type: 'danger',
            code: 'SAFE_BROWSING_MATCH',
            weight: gsb.scorePenalty || 85,
            text: `Google Safe Browsing flagged threat: ${gsb.threatType}`,
            module: 'Stage 2: Google Safe Browsing'
          });
        } else if (!gsb.error) {
          extraFindings.push({
            type: 'safe',
            code: 'SAFE_BROWSING_CLEAN',
            weight: 0,
            text: 'Google Safe Browsing: no threat match',
            module: 'Stage 2: Google Safe Browsing'
          });
        }
      })
    );
  }

  // 4. VirusTotal v3 (triggered explicitly during Deep Scan)
  if (options.includeVirusTotal && settings.vtApiKey) {
    tasks.push(
      APIHandler.checkVirusTotal(url, settings.vtApiKey, true).then((vt) => {
        if (!vt) return;
        metadataPatch.virusTotal = vt;
        if (vt.flagged) {
          extraFindings.push({
            type: 'danger',
            code: 'VIRUSTOTAL_MATCH',
            weight: vt.scorePenalty || 50,
            text: `VirusTotal: ${vt.threatCount}/${vt.totalScans} security engines flagged malicious`,
            module: 'Stage 2: VirusTotal (90+ Engines)'
          });
        } else if (!vt.error && !vt.pending) {
          extraFindings.push({
            type: 'safe',
            code: 'VIRUSTOTAL_CLEAN',
            weight: 0,
            text: `VirusTotal: 0/${vt.totalScans} engines flagged this URL`,
            module: 'Stage 2: VirusTotal (90+ Engines)'
          });
        }
      })
    );
  }

  await Promise.all(tasks);
  return URLAnalyzer.mergeSignals(baseResult, extraFindings, metadataPatch);
}

// ── Navigation Pipeline ──────────────────────────────────────────────────────
chrome.webNavigation.onBeforeNavigate.addListener(async (details) => {
  if (details.frameId !== 0) return;
  const settings = await getSettings();
  if (!settings.enabled) return;

  const navKey = `${details.tabId}:${details.url}`;
  notifiedNavs.delete(navKey);

  // Stage 1, 3 (URL), 4 (ML)
  const initialResult = URLAnalyzer.analyze(details.url, {
    allowlist: settings.allowlist,
    blocklist: settings.blocklist,
    enableML: settings.enableML
  });

  await setTabScan(details.tabId, initialResult);
  updateBadge(details.tabId, initialResult);
  await saveToHistory(initialResult, true);

  if (initialResult.score >= 46) {
    await triggerThreatAlert(details.tabId, initialResult, settings, navKey);
  }

  // Stage 2 async cloud intelligence
  const cloudUpdated = await runStage2Pipeline(initialResult, settings);
  const current = await getTabScan(details.tabId);
  if (current && current.url === details.url) {
    const merged = URLAnalyzer.mergeSignals(current, cloudUpdated.findings, {
      domainAge: cloudUpdated.domainAge,
      dns: cloudUpdated.dns,
      safeBrowsing: cloudUpdated.safeBrowsing,
      finalUrl: cloudUpdated.finalUrl,
      stages: { ...current.stages, ...cloudUpdated.stages }
    });
    await setTabScan(details.tabId, merged);
    updateBadge(details.tabId, merged);
    await updateLatestHistory(merged);

    if (merged.score >= 46) {
      await triggerThreatAlert(details.tabId, merged, settings, navKey);
    }
  }
});

// Ensure content script receives threat verdict after commit/load
chrome.webNavigation.onCommitted.addListener(async (details) => {
  if (details.frameId !== 0) return;
  const settings = await getSettings();
  if (!settings.enabled) return;
  const scan = await getTabScan(details.tabId);
  if (scan && scan.score >= 46) {
    try {
      await chrome.tabs.sendMessage(details.tabId, {
        type: 'LINKGUARD_THREAT',
        result: scan,
        blockCritical: settings.blockCritical
      });
    } catch (e) {}
  }
});

async function triggerThreatAlert(tabId, result, settings, navKey) {
  try {
    await chrome.tabs.sendMessage(tabId, {
      type: 'LINKGUARD_THREAT',
      result,
      blockCritical: settings.blockCritical
    });
  } catch (e) {}

  if (!notifiedNavs.has(navKey)) {
    notifiedNavs.add(navKey);
    if (notifiedNavs.size > 200) notifiedNavs.clear();

    if (settings.showNotifications) {
      chrome.notifications.create(`lg-${Date.now()}`, {
        type: 'basic',
        iconUrl: 'icons/icon48.png',
        title: `LinkGuard: ${result.level} RISK DETECTED`,
        message: result.summary,
        priority: result.score >= 71 ? 2 : 1
      });
    }

    const s = await chrome.storage.sync.get(['threatsBlocked']);
    await chrome.storage.sync.set({ threatsBlocked: (s.threatsBlocked || 0) + 1 });
  }
}

// ── Badge management ─────────────────────────────────────────────────────────
function updateBadge(tabId, result) {
  if (typeof tabId !== 'number' || tabId < 0) return;
  const color = BADGE_COLORS[result.level] || '#808080';
  const text = BADGE_LABELS[result.level] || '?';
  chrome.action.setBadgeBackgroundColor({ color, tabId });
  chrome.action.setBadgeText({ text, tabId });
}

// ── History management ───────────────────────────────────────────────────────
async function saveToHistory(result, incrementCount = false) {
  if (result.internal) return;
  const data = await chrome.storage.local.get(['scanHistory', 'todayCount', 'todayDate']);
  let history = data.scanHistory || [];
  history.unshift(result);
  if (history.length > MAX_HISTORY) history = history.slice(0, MAX_HISTORY);

  const today = new Date().toDateString();
  let todayCount = (data.todayDate === today) ? (data.todayCount || 0) : 0;
  if (incrementCount) todayCount++;

  await chrome.storage.local.set({ scanHistory: history, todayCount, todayDate: today });

  if (incrementCount) {
    const s = await chrome.storage.sync.get(['scanCount']);
    await chrome.storage.sync.set({ scanCount: (s.scanCount || 0) + 1 });
  }
}

async function updateLatestHistory(updatedResult) {
  if (updatedResult.internal) return;
  const data = await chrome.storage.local.get(['scanHistory']);
  const history = data.scanHistory || [];
  const idx = history.findIndex(item => item.url === updatedResult.url);
  if (idx !== -1) {
    history[idx] = updatedResult;
    await chrome.storage.local.set({ scanHistory: history });
  }
}

// ── Message handler (popup + content script requests) ────────────────────────
chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
  (async () => {
    const settings = await getSettings();

    if (message.type === 'ANALYZE_URL') {
      const tabId = message.tabId;
      let scan = typeof tabId === 'number' ? await getTabScan(tabId) : null;
      if (!scan || scan.url !== message.url) {
        scan = URLAnalyzer.analyze(message.url, {
          allowlist: settings.allowlist,
          blocklist: settings.blocklist,
          enableML: settings.enableML
        });
        if (settings.enableCloudChecks && !scan.internal && !scan.trusted) {
          scan = await runStage2Pipeline(scan, settings);
        }
        if (typeof tabId === 'number') {
          await setTabScan(tabId, scan);
          updateBadge(tabId, scan);
        }
      }
      sendResponse(scan);
      return;
    }

    if (message.type === 'DEEP_SCAN') {
      const base = (typeof message.tabId === 'number' ? await getTabScan(message.tabId) : null) ||
        URLAnalyzer.analyze(message.url, {
          allowlist: settings.allowlist,
          blocklist: settings.blocklist,
          enableML: settings.enableML
        });
      const deepResult = await runStage2Pipeline(base, settings, {
        includeVirusTotal: true,
        forceUnwrap: true
      });
      if (typeof message.tabId === 'number') {
        await setTabScan(message.tabId, deepResult);
        updateBadge(message.tabId, deepResult);
      }
      await updateLatestHistory(deepResult);
      sendResponse({ result: deepResult, hasVtKey: !!settings.vtApiKey, hasSbKey: !!settings.sbApiKey });
      return;
    }

    if (message.type === 'GET_TAB_STATUS') {
      const tabId = sender?.tab?.id;
      let scan = typeof tabId === 'number' ? await getTabScan(tabId) : null;
      if (!scan && sender?.tab?.url) {
        scan = URLAnalyzer.analyze(sender.tab.url, {
          allowlist: settings.allowlist,
          blocklist: settings.blocklist,
          enableML: settings.enableML
        });
        if (typeof tabId === 'number') await setTabScan(tabId, scan);
      }
      sendResponse({
        enabled: settings.enabled,
        blockCritical: settings.blockCritical,
        showTooltips: settings.showTooltips,
        enableDomInspection: settings.enableDomInspection,
        allowlist: settings.allowlist,
        blocklist: settings.blocklist,
        scan
      });
      return;
    }

    if (message.type === 'REPORT_DOM_SIGNALS') {
      const tabId = sender?.tab?.id;
      if (!settings.enabled || typeof tabId !== 'number') {
        sendResponse({ ok: false });
        return;
      }
      let scan = await getTabScan(tabId);
      if (!scan || scan.url !== message.url) {
        scan = URLAnalyzer.analyze(message.url, {
          allowlist: settings.allowlist,
          blocklist: settings.blocklist,
          enableML: settings.enableML
        });
      }
      const merged = URLAnalyzer.mergeSignals(scan, message.domFindings || [], {
        stages: { ...scan.stages, dom: true }
      });
      await setTabScan(tabId, merged);
      updateBadge(tabId, merged);
      await updateLatestHistory(merged);

      if (merged.score >= 46) {
        await triggerThreatAlert(tabId, merged, settings, `${tabId}:${merged.url}`);
      }
      sendResponse({ ok: true, result: merged });
      return;
    }

    if (message.type === 'ADD_ALLOWLIST') {
      let domain = String(message.domain || '').trim().toLowerCase();
      if ((domain === 'github.io' || domain === 'githubusercontent.com') && message.url) {
        try { domain = new URL(message.url).hostname.toLowerCase(); } catch (e) {}
      }
      if (domain) {
        const nextList = Array.from(new Set([...(settings.allowlist || []), domain]));
        await chrome.storage.sync.set({ allowlist: nextList });
        const tabId = message.tabId ?? sender?.tab?.id;
        if (typeof tabId === 'number' && message.url) {
          const rescanned = URLAnalyzer.analyze(message.url, {
            allowlist: nextList,
            blocklist: settings.blocklist,
            enableML: settings.enableML
          });
          await setTabScan(tabId, rescanned);
          updateBadge(tabId, rescanned);
          await updateLatestHistory(rescanned);
          sendResponse({ ok: true, result: rescanned });
          return;
        }
      }
      sendResponse({ ok: true });
      return;
    }

    if (message.type === 'TEST_API_KEYS') {
      const vtKey = message.vtApiKey !== undefined ? message.vtApiKey : settings.vtApiKey;
      const sbKey = message.sbApiKey !== undefined ? message.sbApiKey : settings.sbApiKey;
      const testResult = await APIHandler.testApiKeys({ vtApiKey: vtKey, sbApiKey: sbKey });
      sendResponse(testResult);
      return;
    }

    if (message.type === 'GET_HISTORY') {
      const data = await chrome.storage.local.get(['scanHistory', 'todayCount']);
      sendResponse({ history: data.scanHistory || [], todayCount: data.todayCount || 0 });
      return;
    }

    if (message.type === 'GET_STATS') {
      const stats = await chrome.storage.sync.get(['scanCount', 'threatsBlocked']);
      sendResponse(stats);
      return;
    }
  })();

  return true; // keep async message channel open
});
