/**
 * LinkGuard - URL Analyzer Engine
 * Maps to: Cisco NetAcad Cybersecurity Essentials
 * Module 1: Threats | Module 4: Attacks | Module 18: Crypto
 * Module 19: Protocols | Module 24: Threat Intel | Module 26: Risk Mgmt
 */
const URLAnalyzer = {
  SUSPICIOUS_TLDS: ['.tk','.ml','.ga','.cf','.gq','.xyz','.top','.work','.click','.link','.loan','.win','.download','.stream','.gdn','.racing','.online','.science','.party','.review'],
  URL_SHORTENERS: ['bit.ly','tinyurl.com','goo.gl','t.co','ow.ly','buff.ly','is.gd','bl.ink','tiny.cc','lnkd.in','db.tt','adf.ly','rb.gy','shorturl.at'],
  PHISHING_KEYWORDS: ['verify','verification','confirm','update','secure','login','signin','account','banking','payment','invoice','suspended','limited','restricted','unusual','activity','password','credential','alert','warning','urgent','claim','prize','winner','congratulation','reward'],
  BRAND_NAMES: ['paypal','netflix','amazon','microsoft','apple','google','facebook','instagram','twitter','linkedin','dropbox','ebay','walmart','target','bestbuy','bankofamerica','wellsfargo','chase','citibank','hsbc','barclays','dhl','fedex','ups','usps','irs'],
  LEGITIMATE_DOMAINS: ['google.com','youtube.com','facebook.com','amazon.com','microsoft.com','apple.com','netflix.com','paypal.com','twitter.com','instagram.com','linkedin.com','github.com','stackoverflow.com','wikipedia.org','reddit.com'],

  analyze(url) {
    if (!url || typeof url !== 'string') return this._buildResult(0, [], url);
    if (url.startsWith('chrome://') || url.startsWith('chrome-extension://') || url.startsWith('about:')) {
      return this._buildResult(0, [{ type:'info', code:'INTERNAL', weight:0, text:'Internal browser page', module:'N/A' }], url);
    }
    const findings = [];
    let riskScore = 0;
    try {
      const p = new URL(url);
      const host = p.hostname.toLowerCase();
      const urlLower = url.toLowerCase();
      const hostParts = host.split('.');

      // Check 1: HTTP no HTTPS (Module 18)
      if (p.protocol === 'http:') {
        riskScore += 25;
        findings.push({ type:'warning', code:'NO_HTTPS', weight:25, text:'No HTTPS — data sent in plain text (no encryption)', module:'Module 18: Cryptography' });
      }
      // Check 2: IP in URL (Module 4)
      if (/^(\d{1,3}\.){3}\d{1,3}$/.test(host)) {
        riskScore += 40;
        findings.push({ type:'danger', code:'IP_IN_URL', weight:40, text:'Raw IP address used instead of domain — classic phishing indicator', module:'Module 4: Attacking What We Do' });
      }
      // Check 3: @ Symbol (Module 4)
      if (url.includes('@')) {
        riskScore += 35;
        findings.push({ type:'danger', code:'AT_SYMBOL', weight:35, text:'@ symbol in URL — redirects to different site than displayed', module:'Module 4: Attacking What We Do' });
      }
      // Check 4: Suspicious TLD (Module 1)
      const badTLD = this.SUSPICIOUS_TLDS.find(t => host.endsWith(t));
      if (badTLD) {
        riskScore += 20;
        findings.push({ type:'warning', code:'SUSPICIOUS_TLD', weight:20, text:`Suspicious TLD "${badTLD}" — free domains frequently used in phishing`, module:'Module 1: Cybersecurity Threats' });
      }
      // Check 5: URL Shortener (Module 4)
      if (this.URL_SHORTENERS.some(s => host === s)) {
        riskScore += 20;
        findings.push({ type:'warning', code:'URL_SHORTENER', weight:20, text:'URL shortener detected — hides true destination', module:'Module 4: Attacking What We Do' });
      }
      // Check 6: Excessive subdomains (Module 4)
      if (hostParts.length > 4) {
        riskScore += 20;
        findings.push({ type:'warning', code:'EXCESS_SUBDOMAINS', weight:20, text:`${hostParts.length} subdomain levels — possible domain spoofing`, module:'Module 4: Attacking What We Do' });
      }
      // Check 7: Non-standard port (Module 19)
      if (p.port && !['80','443','8080','8443'].includes(p.port)) {
        riskScore += 15;
        findings.push({ type:'warning', code:'UNUSUAL_PORT', weight:15, text:`Non-standard port (${p.port}) detected`, module:'Module 19: Technologies & Protocols' });
      }
      // Check 8: Phishing keywords (Module 1)
      const foundKW = this.PHISHING_KEYWORDS.filter(k => urlLower.includes(k));
      if (foundKW.length > 0) {
        const s = Math.min(35, foundKW.length * 12);
        riskScore += s;
        findings.push({ type:'warning', code:'PHISHING_KW', weight:s, text:`Phishing keywords: "${foundKW.slice(0,3).join('", "')}"`, module:'Module 1: Cybersecurity Threats' });
      }
      // Check 9: Brand in subdomain (Module 1)
      const domain = hostParts.slice(-2).join('.');
      const sub = hostParts.slice(0,-2).join('.');
      const brandHit = this.BRAND_NAMES.find(b => sub.includes(b) && !this.LEGITIMATE_DOMAINS.includes(domain));
      if (brandHit) {
        riskScore += 45;
        findings.push({ type:'danger', code:'BRAND_IMPERSONATION', weight:45, text:`Brand impersonation: "${brandHit}" in subdomain — likely phishing!`, module:'Module 1: Cybersecurity Threats' });
      }
      // Check 10: Long URL (Module 4)
      if (url.length > 100) {
        const s = Math.min(15, Math.floor((url.length-100)/20)*5);
        riskScore += s;
        findings.push({ type:'info', code:'LONG_URL', weight:s, text:`URL is ${url.length} chars — obfuscation technique`, module:'Module 4: Attacking What We Do' });
      }
      // Check 11: Double slash in path (Module 19)
      if ((p.pathname.match(/\/\//g)||[]).length > 0) {
        riskScore += 15;
        findings.push({ type:'warning', code:'DOUBLE_SLASH', weight:15, text:'Double slashes in path — redirect obfuscation', module:'Module 19: Technologies & Protocols' });
      }
      // Check 12: Excessive hyphens (Module 4)
      const hyphens = (host.match(/-/g)||[]).length;
      if (hyphens >= 4) {
        riskScore += 15;
        findings.push({ type:'warning', code:'EXCESS_HYPHENS', weight:15, text:`${hyphens} hyphens in domain — typical phishing domain pattern`, module:'Module 4: Attacking What We Do' });
      }
      // Check 13: URL encoding (Module 4)
      const encoded = (url.match(/%[0-9A-Fa-f]{2}/g)||[]).length;
      if (encoded > 5) {
        riskScore += 15;
        findings.push({ type:'warning', code:'URL_ENCODING', weight:15, text:`Heavy URL encoding (${encoded} chars) — obfuscation technique`, module:'Module 4: Attacking What We Do' });
      }
      // Check 14: Known legitimate domain (Module 24)
      const isLegit = this.LEGITIMATE_DOMAINS.some(d => host === d || host.endsWith('.'+d));
      if (isLegit && riskScore === 0) {
        findings.push({ type:'safe', code:'KNOWN_SAFE', weight:0, text:'Domain matches a known legitimate site', module:'Module 24: Threat Intelligence' });
      }
      riskScore = Math.min(100, riskScore);
    } catch(e) {
      riskScore = 50;
      findings.push({ type:'warning', code:'INVALID_URL', weight:50, text:'URL could not be parsed — malformed or obfuscated', module:'Module 4: Attacking What We Do' });
    }
    return this._buildResult(riskScore, findings, url);
  },

  _buildResult(score, findings, url) {
    const l = this._getLevel(score);
    return { url, score, level: l.name, levelColor: l.color, levelIcon: l.icon, findings, timestamp: new Date().toISOString(), summary: this._summary(score) };
  },
  _getLevel(s) {
    if (s === 0)    return { name:'SAFE',     color:'#00C851', icon:'✅' };
    if (s <= 20)    return { name:'LOW',      color:'#8BC34A', icon:'🟡' };
    if (s <= 45)    return { name:'MEDIUM',   color:'#FF8800', icon:'⚠️' };
    if (s <= 70)    return { name:'HIGH',     color:'#CC0000', icon:'🔴' };
    return               { name:'CRITICAL', color:'#7B0000', icon:'🚨' };
  },
  _summary(s) {
    if (s === 0) return 'No threats detected. This URL appears safe.';
    if (s <= 20) return 'Minor concerns. Proceed with awareness.';
    if (s <= 45) return 'Multiple risk factors found. Verify before proceeding.';
    if (s <= 70) return 'High risk URL! Likely phishing or malicious.';
    return 'CRITICAL THREAT! Do not visit this site.';
  }
};
