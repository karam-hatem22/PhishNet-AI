// ============================================================
// sslChecker.js - SSL/TLS Certificate Analyzer with AI
// Depends on: Node.js built-in 'https', GeminiService (optional)
// ============================================================
const https = require('https');
const tls = require('tls');

function matchHostname(hostname, certName) {
    if (!certName) return false;
    hostname = hostname.toLowerCase();
    certName = certName.toLowerCase();
    if (hostname === certName) return true;
    if (certName.startsWith('*.')) {
        const base = certName.substring(2);
        const parts = hostname.split('.');
        parts.shift();
        if (parts.join('.') === base) return true;
    }
    return false;
}

/**
 * Check SSL certificate for a URL (local, no AI)
 * @param {string} url - Must begin with https://
 * @returns {Promise<Object>}
 */
function checkLocalSSL(url) {
    return new Promise((resolve) => {
        try {
            const urlObj = new URL(url.startsWith('http') ? url : `https://${url}`);

            if (urlObj.protocol !== 'https:') {
                return resolve({
                    success:  false,
                    error:    'URL must use HTTPS protocol',
                    findings: ['❌ Not using HTTPS — no SSL certificate']
                });
            }

            const options = {
                host:               urlObj.hostname,
                port:               urlObj.port || 443,
                servername:         urlObj.hostname, // Crucial for SNI
                rejectUnauthorized: false, // We want to inspect even invalid certs
            };

            let resolved = false;

            const socket = tls.connect(options, () => {
                if (resolved) return;
                
                const cert = socket.getPeerCertificate(true);
                socket.destroy(); // Properly close the socket without waiting for the server

                if (!cert || Object.keys(cert).length === 0) {
                    resolved = true;
                    return resolve({
                        success:  false,
                        error:    'No certificate found',
                        findings: ['❌ No SSL certificate returned']
                    });
                }

                const findings = [];
                const now       = new Date();
                const validFrom = new Date(cert.valid_from);
                const validTo   = new Date(cert.valid_to);

                // Validity check
                if (now < validFrom) {
                    findings.push('❌ Certificate is NOT yet valid');
                } else if (now > validTo) {
                    findings.push('❌ Certificate has EXPIRED');
                } else {
                    findings.push('✅ Certificate is currently valid');
                }

                // Days until expiry
                const daysUntilExpiry = Math.floor((validTo - now) / (1000 * 60 * 60 * 24));
                if (daysUntilExpiry < 14) {
                    findings.push(`🚨 Certificate expires in ${daysUntilExpiry} days — URGENT renewal needed`);
                } else if (daysUntilExpiry < 30) {
                    findings.push(`⚠️ Certificate expires soon: ${daysUntilExpiry} days remaining`);
                } else {
                    findings.push(`✅ Certificate valid for ${daysUntilExpiry} more days`);
                }

                // Hostname match
                const subject = cert.subject?.CN || '';
                const sanList = cert.subjectaltname || '';
                const sanNames = sanList.split(',').map(s => s.trim().replace(/^DNS:/, ''));
                
                if (matchHostname(urlObj.hostname, subject) || sanNames.some(name => matchHostname(urlObj.hostname, name))) {
                    findings.push('✅ Certificate matches hostname (CN/SAN)');
                } else {
                    findings.push(`⚠️ Hostname mismatch — cert CN: ${subject}`);
                }

                // Issuer / self-signed
                const issuer = cert.issuer?.O || cert.issuer?.CN || 'Unknown';
                findings.push(`ℹ️ Issuer: ${issuer}`);
                if (cert.issuer?.CN === cert.subject?.CN) {
                    findings.push('⚠️ Self-signed certificate detected');
                }

                resolved = true;
                resolve({
                    success: true,
                    certificate: {
                        subject,
                        issuer,
                        validFrom:      cert.valid_from,
                        validTo:        cert.valid_to,
                        daysUntilExpiry,
                        serialNumber:   cert.serialNumber,
                        fingerprint:    cert.fingerprint,
                        subjectAltName: cert.subjectaltname || null
                    },
                    findings,
                    timestamp: new Date().toISOString()
                });
            });

            socket.on('error', (error) => {
                if (resolved) return;
                resolved = true;
                resolve({
                    success:  false,
                    error:    error.message,
                    findings: [`❌ SSL check failed: ${error.message}`]
                });
            });

            socket.setTimeout(10000, () => {
                if (resolved) return;
                resolved = true;
                socket.destroy();
                resolve({
                    success:  false,
                    error:    'Request timeout',
                    findings: ['❌ Connection timed out (10s)']
                });
            });

        } catch (error) {
            resolve({
                success:  false,
                error:    error.message,
                findings: [`❌ Invalid URL: ${error.message}`]
            });
        }
    });
}

/**
 * Check SSL with optional AI analysis
 * @param {string} url
 * @param {GeminiService} gemini - Optional GeminiService instance
 * @returns {Promise<Object>}
 */
async function checkSSL(url, gemini = null) {
    const localResult = await checkLocalSSL(url);

    let aiAnalysis = null;
    let enhanced   = false;
    let verdict    = localResult.success ? 'clean' : 'error';
    let score      = 0;

    if (gemini && gemini.canMakeRequest() && localResult.success) {
        try {
            aiAnalysis = await gemini.analyzeSSLNetwork(url, localResult.certificate, localResult.findings);
            enhanced   = true;
            verdict    = aiAnalysis.verdict || verdict;

            // Robust verdict normalization
            const v = (aiAnalysis.verdict || 'clean').toLowerCase();
            if (['malicious', 'phishing', 'dangerous', 'danger', 'threat'].includes(v)) {
                verdict = 'malicious';
                score = Math.max(0.7, (aiAnalysis.confidence || 80) / 100);
            } else if (['suspicious', 'warning', 'unsafe'].includes(v)) {
                verdict = 'suspicious';
                score = Math.max(0.4, (aiAnalysis.confidence || 50) / 100 * 0.7);
            } else {
                verdict = 'clean';
                score = 0;
            }

            if (aiAnalysis.explanation) {
                localResult.findings.unshift(`🤖 AI: ${aiAnalysis.explanation}`);
            }

            if (aiAnalysis.certType) {
                localResult.findings.push(`ℹ️ Certificate Type: ${aiAnalysis.certType}`);
            }

            if (aiAnalysis.threats && aiAnalysis.threats.length > 0) {
                aiAnalysis.threats.forEach(t => {
                    localResult.findings.push(`🚨 [${t.severity.toUpperCase()}] ${t.type}: ${t.description}`);
                });
            }

            if (aiAnalysis.recommendations) {
                aiAnalysis.recommendations.forEach(r => localResult.findings.push(`💡 ${r}`));
            }
        } catch (error) {
            console.warn('[sslChecker] AI enhancement skipped:', error.message);
        }
    }

    return {
        ...localResult,
        verdict,
        score: parseFloat(score.toFixed(2)),
        aiAnalysis,
        enhanced
    };
}

module.exports = { checkSSL, checkLocalSSL };
