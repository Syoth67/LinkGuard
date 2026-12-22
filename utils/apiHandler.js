/**
 * LinkGuard - Threat Intelligence API Handler
 * Integrates Cloud APIs for Real-Time Threat Analysis
 * Features: Google Safe Browsing (v4) & VirusTotal (v3) Integration
 * Uses Asynchronous JS (fetch) for external JSON payloads.
 */

const APIHandler = {
    // --- Google Safe Browsing Integration ---
    async checkSafeBrowsing(url, apiKey) {
        if (!apiKey) return null;
        
        const endpoint = `https://safebrowsing.googleapis.com/v4/threatMatches:find?key=${apiKey}`;
        const payload = {
            client: { clientId: "linkguard-ext", clientVersion: "1.0.0" },
            threatInfo: {
                threatTypes: ["MALWARE", "SOCIAL_ENGINEERING", "UNWANTED_SOFTWARE", "POTENTIALLY_HARMFUL_APPLICATION"],
                platformTypes: ["ANY_PLATFORM"],
                threatEntryTypes: ["URL"],
                threatEntries: [{ url: url }]
            }
        };

        try {
            const response = await fetch(endpoint, {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify(payload)
            });
            
            if (!response.ok) throw new Error(`Google API Error: ${response.status}`);
            
            const data = await response.json();
            // If matches array exists, the URL is malicious
            if (data.matches && data.matches.length > 0) {
                return {
                    flagged: true,
                    provider: 'Google Safe Browsing',
                    threatType: data.matches[0].threatType,
                    scorePenalty: 85
                };
            }
            return { flagged: false, provider: 'Google Safe Browsing' };
            
        } catch (error) {
            console.error("Safe Browsing Error:", error);
            return null;
        }
    },

    // --- VirusTotal Integration ---
    async checkVirusTotal(url, apiKey) {
        if (!apiKey) return null;

        // Base64 encode the URL (without padding) for VirusTotal v3 API endpoint
        const encodedUrl = btoa(url).replace(/=/g, '');
        const endpoint = `https://www.virustotal.com/api/v3/urls/${encodedUrl}`;

        try {
            const response = await fetch(endpoint, {
                method: 'GET',
                headers: {
                    'x-apikey': apiKey,
                    'Accept': 'application/json'
                }
            });

            if (!response.ok) throw new Error(`VirusTotal API Error: ${response.status}`);

            const data = await response.json();
            const stats = data.data.attributes.last_analysis_stats;
            
            // Calculate malicious consensus
            const maliciousCount = stats.malicious + stats.suspicious;
            
            if (maliciousCount > 0) {
                return {
                    flagged: true,
                    provider: 'VirusTotal',
                    threatCount: maliciousCount,
                    totalScans: maliciousCount + stats.harmless + stats.undetected,
                    scorePenalty: Math.min(maliciousCount * 15, 90) // +15 risk per engine flag (max 90)
                };
            }
            return { flagged: false, provider: 'VirusTotal' };

        } catch (error) {
            console.error("VirusTotal Error:", error);
            return null;
        }
    }
};
