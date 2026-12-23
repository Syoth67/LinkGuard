# 🛡️ LinkGuard — Multi-Stage Malicious URL Protector

> **v2.0 | Multi-Stage Link Safety Pipeline (Cisco NetAcad Cybersecurity Essentials)**

![Chrome Extension](https://img.shields.io/badge/Chrome-Extension-blue?logo=googlechrome)
![Manifest V3](https://img.shields.io/badge/Manifest-V3-green)
![Cisco NetAcad](https://img.shields.io/badge/Cisco-NetAcad-049fd9)

A Google Chrome Extension providing **real-time multi-stage protection** against phishing URLs, IDN homographs, credential harvesting pages, and newly registered malicious domains.

---

## 🔬 Multi-Stage Detection Pipeline

LinkGuard follows the same layered funnel architecture used in commercial web-security engines:

| Stage | Name | What It Does |
|-------|------|--------------|
| **Stage 1** | **URL Normalization & Local Screening** | RFC 3492 Punycode decoding & IDN homograph skeleton matching (`pаypal.com` / `xn--...`), hex/dword IP normalization, `@` userinfo spoofing, open-redirect URL extraction, custom Allowlist/Blocklist |
| **Stage 2** | **Cloud Reputation & Threat Intel** | Keyless **RDAP Domain Age** (`<7d`/`<30d`/`<90d` flags), **DNS-over-HTTPS (DoH)** rebinding & fast-flux checks, plus **Google Safe Browsing v4** and **VirusTotal v3** (with TTL caching & timeout failsafes) |
| **Stage 3** | **Lexical & Static DOM Heuristics** | 16+ URL checks including Levenshtein/leetspeak typosquatting (`paypa1.com`), shortener unwrapping (`bit.ly`, `tinyurl.com`), plus live DOM inspection for cross-origin password forms, brand title/favicon spoofing |
| **Stage 4** | **On-Device ML Classifier** | Zero-telemetry logistic regression model ([`mlScorer.js`](utils/mlScorer.js)) over Shannon hostname entropy, character ratios, and structural risk features producing a 0–100% phishing probability |
| **Stage 5/6** | **Behavioral Checks & Active Shield** | Hidden cross-origin `<iframe>` & meta-refresh detection, **Full-Screen Shadow DOM Block Interstitial** for CRITICAL sites (71+), top warning banner for HIGH risk (46–70), and multi-check hover tooltips |

---

## ✨ Features

- 🔍 **Offline-First Heuristic & ML Engine** — Stage 1, 3, and 4 run instantly with zero network latency
- 🌐 **Keyless Domain Age & DNS Guard** — RDAP registration age and Cloudflare DoH checks work out-of-the-box without API keys
- 🛡️ **Live DOM Credential Guard** — Detects fake login forms submitting passwords cross-origin or over plain HTTP
- 🚨 **Full-Screen CRITICAL Interstitial** — Blocks dangerous pages (score 71+) with Back to Safety, Trust Domain, and explicit bypass options
- 🔬 **Working Deep Scan (VirusTotal + Cloud)** — Triggered on demand from the popup, including URL-safe Base64 lookup and automatic submission for unscanned URLs
- 📋 **Custom Allowlist / Blocklist** — Manage trusted or blocked domains from Settings or one-click Trust buttons
- 📊 **Pipeline Telemetry & Scan History** — Live stage indicators, ML percentage, RDAP domain age, and last 50 scans

---

## 🚀 Installation (Load in Chrome)

1. Clone or download this repository
2. Run `python generate_icons.py` (only needed if regenerating icon PNGs)
3. Open Chrome → `chrome://extensions/`
4. Enable **Developer Mode** (top right)
5. Click **Load unpacked** and select the `LinkGuard/` folder

---

## 🔑 Optional: Threat Intelligence API Keys

Open **Settings** (⚙️ in the popup) to configure optional keys:
- **VirusTotal API v3** (`virustotal.com`) — 90+ AV engines during Deep Scan
- **Google Safe Browsing API v4** (`console.cloud.google.com`) — Real-time URL threat lookups

---

## 📁 Project Structure

```
LinkGuard/
├── manifest.json         Chrome Extension config (Manifest V3)
├── background.js         Multi-stage pipeline orchestrator & badge/history worker
├── content.js            DOM credential/brand guard, Shadow DOM shield & hover tooltips
├── content.css           Content script base file
├── utils/
│   ├── urlAnalyzer.js    Stage 1 & 3 engine (Punycode, typosquatting, heuristics, signal merger)
│   ├── mlScorer.js       Stage 4 on-device logistic regression ML classifier
│   └── apiHandler.js     Stage 2 cloud intel (RDAP, DoH DNS, Safe Browsing, VirusTotal, redirects)
├── popup/
│   ├── popup.html        Popup UI with pipeline stage strip
│   ├── popup.js          Real-time score, Deep Scan, Trust Domain & history
│   └── popup.css         Dark theme styles
├── options/
│   ├── options.html      Pipeline settings, API keys & Allowlist/Blocklist UI
│   └── options.js        Settings persistence
├── tests/
│   └── run_tests.js      Automated test suite for all pipeline stages
└── generate_icons.py     Icon generator script
```
