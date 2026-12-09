// ============================================================
// securityHeaders.js - HTTP Security Headers Checker
// Pure Node.js (http/https built-in) — No AI dependency
// ============================================================
const https = require('https');
const http = require('http');

function fetchHeadersWithRedirect(urlStr, maxRedirects = 5) {
    return new Promise((resolve, reject) => {
        try {
            const urlObj = new URL(urlStr);
            const protocol = urlObj.protocol === 'https:' ? https : http;

            const options = {
                hostname: urlObj.hostname,
                port: urlObj.port || (urlObj.protocol === 'https:' ? 443 : 80),
                path: urlObj.pathname + urlObj.search,
                method: 'GET', // GET often triggers security headers that HEAD skips
                timeout: 10000,
                rejectUnauthorized: false, // Ignore self-signed certs
                headers: {
                    'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/114.0.0.0 Safari/537.36'
                }
            };

            const req = protocol.request(options, (res) => {
                // If redirect, follow it up to maxRedirects
                if (res.statusCode >= 300 && res.statusCode < 400 && res.headers.location && maxRedirects > 0) {
                    let redirectUrl = res.headers.location;
                    if (!redirectUrl.startsWith('http')) {
                        redirectUrl = new URL(redirectUrl, urlStr).toString();
                    }
                    res.resume(); // Clean up current response and follow redirect
                    resolve(fetchHeadersWithRedirect(redirectUrl, maxRedirects - 1));
                    return;
                }

                // Destroy stream early to avoid downloading large bodies since we only need headers
                res.destroy();
                resolve({ headers: res.headers, statusCode: res.statusCode });
            });

            req.on('error', reject);
            req.setTimeout(10000, () => {
                req.destroy(new Error('Connection timed out (10s)'));
            });

            req.end();
        } catch (err) {
            reject(err);
        }
    });
}

/**
 * Check HTTP security headers for a URL
 * @param {string} url - Full URL (http:// or https://)
 * @param {Object} gemini - Optional Gemini AI instance
 * @returns {Promise<Object>}
 */
async function checkSecurityHeaders(url, gemini = null) {
    try {
        const targetUrl = url.startsWith('http') ? url : `https://${url}`;
        const { headers, statusCode } = await fetchHeadersWithRedirect(targetUrl);

        const findings = [];
        let securityScore = 0;

        // Security headers to check with weights and descriptions
        const securityHeaderMap = {
            'strict-transport-security': {
                name: 'HSTS (Strict-Transport-Security)',
                weight: 20,
                description: 'Enforces HTTPS connections — prevents downgrade attacks'
            },
            'content-security-policy': {
                name: 'Content-Security-Policy (CSP)',
                weight: 25,
                description: 'Prevents XSS and code injection attacks'
            },
            'x-frame-options': {
                name: 'X-Frame-Options',
                weight: 15,
                description: 'Prevents clickjacking by blocking iframe embedding'
            },
            'x-content-type-options': {
                name: 'X-Content-Type-Options',
                weight: 10,
                description: 'Prevents MIME-sniffing attacks'
            },
            'referrer-policy': {
                name: 'Referrer-Policy',
                weight: 10,
                description: 'Controls how much referrer info is shared'
            },
            'permissions-policy': {
                name: 'Permissions-Policy',
                weight: 10,
                description: 'Controls access to browser APIs (camera, mic, etc.)'
            },
            'x-xss-protection': {
                name: 'X-XSS-Protection',
                weight: 10,
                description: 'Legacy XSS filter (older browsers)'
            }
        };

        const presentHeaders = {};

        // Check each header
        Object.entries(securityHeaderMap).forEach(([key, info]) => {
            let foundVal = headers[key];
            let actualKey = key;

            // Check for alternative headers like CSP-Report-Only
            if (!foundVal && key === 'content-security-policy' && headers['content-security-policy-report-only']) {
                foundVal = headers['content-security-policy-report-only'];
                actualKey = 'content-security-policy-report-only';
            }

            if (foundVal) {
                if (key === 'x-xss-protection' && foundVal === '0') {
                    findings.push(`✅ ${info.name}: 0 (Disabled intentionally - Modern Best Practice)`);
                } else if (actualKey !== key) {
                    findings.push(`✅ ${info.name} (Report-Only): ${foundVal}`);
                } else {
                    findings.push(`✅ ${info.name}: ${foundVal}`);
                }
                securityScore += info.weight;
                presentHeaders[actualKey] = foundVal;
            } else {
                findings.push(`❌ Missing: ${info.name} — ${info.description}`);
            }
        });

        // Penalize info-leaking headers
        if (headers['server']) {
            const serverVal = headers['server'].toLowerCase();
            const safeServers = ['gws', 'cloudflare', 'akamaigghost', 'amazons3', 'kestrel', 'vercel', 'netlify', 'github.com'];
            const hasVersion = /[0-9]/.test(serverVal) || serverVal.includes('/');

            if (!safeServers.includes(serverVal) && hasVersion) {
                findings.push(`⚠️ Server header exposed: ${headers['server']} (leaks server info)`);
                securityScore = Math.max(0, securityScore - 5);
            } else {
                findings.push(`✅ Server header is generic/safe: ${headers['server']}`);
            }
        }
        if (headers['x-powered-by']) {
            findings.push(`⚠️ X-Powered-By exposed: ${headers['x-powered-by']} (leaks framework info)`);
            securityScore = Math.max(0, securityScore - 5);
        }

        // Check for modern Cross-Origin headers (bonus points)
        const modernHeaders = {
            'cross-origin-opener-policy': 'COOP',
            'cross-origin-embedder-policy': 'COEP',
            'cross-origin-resource-policy': 'CORP'
        };

        let bonusPoints = 0;
        Object.entries(modernHeaders).forEach(([key, name]) => {
            if (headers[key]) {
                findings.push(`✅ ${name}: ${headers[key]} (Modern Best Practice)`);
                bonusPoints += 5;
                presentHeaders[key] = headers[key];
            }
        });

        securityScore += bonusPoints;

        // Clamp score 0-100
        securityScore = Math.max(0, Math.min(100, securityScore));

        // Letter grade
        let grade = 'F';
        if (securityScore >= 90) grade = 'A+';
        else if (securityScore >= 80) grade = 'A';
        else if (securityScore >= 70) grade = 'B';
        else if (securityScore >= 60) grade = 'C';
        else if (securityScore >= 50) grade = 'D';

        findings.unshift(`📊 Security Score: ${securityScore}/100 (Grade: ${grade})`);
        findings.unshift(`ℹ️ ملاحظة هامة: هذا التقييم يخص "إعدادات حماية الخادم" (Server Configuration) فقط، ولا يعني إطلاقاً أن الموقع احتيالي أو وهمي. العديد من المواقع الجامعية أو الحكومية الشرعية تحصل على تقييم منخفض لعدم تحديث الترويسات.`);

        let aiAnalysis = null;
        let enhanced = false;

        if (gemini && gemini.canMakeRequest()) {
            try {
                aiAnalysis = await gemini.analyzeHeadersNetwork(url, headers, findings);
                enhanced = true;
                if (aiAnalysis && aiAnalysis.explanation) {
                    findings.unshift(`🤖 AI: ${aiAnalysis.explanation}`);
                }
            } catch (error) {
                console.warn('[securityHeaders] AI enhancement skipped:', error.message);
            }
        }

        return {
            success: true,
            url,
            securityScore,
            grade,
            presentHeaders,
            allHeaders: headers,
            statusCode,
            findings,
            aiAnalysis,
            enhanced,
            timestamp: new Date().toISOString()
        };

    } catch (error) {
        return {
            success: false,
            error: error.message,
            findings: [`❌ Request failed: ${error.message}`]
        };
    }
}

module.exports = { checkSecurityHeaders };
