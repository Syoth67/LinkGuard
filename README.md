# 🛡️ LinkGuard — Malicious URL Protector

> **Summer Internship Project 2025 | Cisco NetAcad Cybersecurity Essentials**

![Chrome Extension](https://img.shields.io/badge/Chrome-Extension-blue?logo=googlechrome)
![Manifest V3](https://img.shields.io/badge/Manifest-V3-green)
![Cisco NetAcad](https://img.shields.io/badge/Cisco-NetAcad-049fd9)
![Course](https://img.shields.io/badge/Course-Cybersecurity%20Essentials-red)

A Google Chrome Extension that provides **real-time protection** against phishing URLs,
malicious links, and dangerous websites using a 4-layer threat detection system.

---

## 🎯 Project Overview

LinkGuard scans every URL you visit using **14 automated threat checks** and displays
an instant risk score (0–100). For HIGH or CRITICAL risk sites, it shows a warning
overlay blocking access until you confirm.

### Course Module Coverage

| Module | Topic | Feature |
|--------|-------|---------|
| **M1** | Cybersecurity Threats & Attacks | Phishing keyword detection |
| **M4** | Attacking What We Do | Brand impersonation, URL spoofing |
| **M18** | Cryptography | HTTPS/SSL validation |
| **M19** | Technologies & Protocols | Protocol & port analysis |
| **M21** | Evaluating Alerts | Real-time risk scoring |
| **M24** | Threat Intelligence | VirusTotal + Safe Browsing APIs |
| **M26** | Risk Management | 5-level risk classification |

---

## ✨ Features

- 🔍 **14 Heuristic URL Checks** — works 100% offline, no API key needed
- 🚦 **5-Level Risk Classification** — SAFE / LOW / MEDIUM / HIGH / CRITICAL
- 🚨 **Real-time Warning Overlay** — blocks dangerous pages with Leave/Proceed options
- 🔬 **VirusTotal Deep Scan** — 90+ antivirus engines (optional, free API key)
- 🌐 **Google Safe Browsing** — Google's phishing database (optional, free)
- 🔔 **Desktop Notifications** — instant alerts for threats
- 📊 **Scan History** — tracks last 50 URLs with risk scores
- ⚙️ **Settings Page** — configure API keys and protection options
- 🔗 **Link Hover Tooltips** — quick warning on suspicious links

---

## 🚀 Installation (Load in Chrome)

```
1. Download or clone this project folder
2. Run: python generate_icons.py   (creates icon PNG files)
3. Open Chrome → chrome://extensions/
4. Enable "Developer Mode" (toggle, top right)
5. Click "Load unpacked"
6. Select the LinkGuard/ folder
7. Extension appears in toolbar ✅
```

---

## 🔑 Optional: Add API Keys (Enhanced Detection)

Go to **Settings** (⚙️ icon in popup):

**VirusTotal** (free):
1. Create account at https://virustotal.com
2. Go to your profile → API Key
3. Paste in Settings → Save

**Google Safe Browsing** (free):
1. Go to https://console.cloud.google.com
2. Create project → Enable "Safe Browsing API"
3. APIs & Services → Credentials → Create API Key
4. Paste in Settings → Save

---

## 🧪 Test the Extension

Try these URLs to see LinkGuard in action:

| URL | Expected Result |
|-----|----------------|
| `https://google.com` | ✅ SAFE |
| `http://example.com` | 🟡 LOW (HTTP) |
| `http://paypal-verify.tk/login` | 🚨 CRITICAL |
| `https://192.168.1.1/admin` | 🔴 HIGH (IP) |

---

## 📁 Project Structure

```
LinkGuard/
├── manifest.json         Chrome Extension config (Manifest V3)
├── background.js         Service worker (URL scanning + badge)
├── content.js            Warning overlay + link tooltips
├── content.css           Content styles
├── utils/
│   ├── urlAnalyzer.js    14-check heuristic engine (core)
│   └── apiHandler.js     VirusTotal + Safe Browsing integration
├── popup/
│   ├── popup.html        Extension popup UI
│   ├── popup.js          Risk display + animations
│   └── popup.css         Dark theme styles
├── options/
│   ├── options.html      Settings page
│   └── options.js        Settings management
├── icons/                Extension icons (16/48/128px)
└── generate_icons.py     Icon generator script
```

---

## 🛠️ Technology Stack

- **JavaScript (ES6+)** — Extension logic
- **Chrome Extension Manifest V3** — Service workers, declarative APIs
- **HTML5 + CSS3** — Popup & options UI with dark theme
- **Shadow DOM** — Warning overlay (CSS isolation)
- **Chrome Storage API** — Settings & scan history persistence
- **VirusTotal API v3** — 90+ antivirus engine scanning
- **Google Safe Browsing API v4** — Phishing URL database
- **Python + Pillow** — Icon generation

---

*Built as a Summer Internship Project demonstrating practical application of
Cisco NetAcad Cybersecurity Essentials curriculum (CCST aligned) | 2025*
