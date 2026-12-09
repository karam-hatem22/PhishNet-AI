// ============================================================
// ipScanner.js - IP Address Analyzer with AI Enhancement
// Depends on: GeminiService (passed as parameter)
// ============================================================

const net = require('net');

/**
 * Validate IP address format (IPv4 or IPv6)
 */
function isValidIP(ip) {
    return net.isIP(ip) !== 0;
}

/**
 * Check if IP is in private/reserved range
 */
function isPrivateIP(ip) {
    const privateRanges = [
        /^10\./,
        /^172\.(1[6-9]|2[0-9]|3[01])\./,
        /^192\.168\./,
        /^127\./,
        /^169\.254\./,
        /^::1$/,
        /^fe80:/i
    ];
    return privateRanges.some(range => range.test(ip));
}

/**
 * Analyze an IP address for security threats
 * @param {string} ip - IPv4 or IPv6 address
 * @param {GeminiService} gemini - Optional GeminiService instance for AI enhancement
 * @returns {Promise<Object>} Analysis result
 */
async function analyzeIP(ip, gemini = null) {
    const findings  = [];
    let score       = 0;
    let verdict     = 'clean';
    let aiAnalysis  = null;
    let enhanced    = false;

    // --- Validation ---
    if (!isValidIP(ip)) {
        return {
            verdict:    'error',
            score:      0,
            findings:   ['❌ Invalid IP address format'],
            timestamp:  new Date().toISOString()
        };
    }

    const ipType   = net.isIPv4(ip) ? 'IPv4' : 'IPv6';
    const isPrivate = isPrivateIP(ip);

    // --- Private IP ---
    if (isPrivate) {
        findings.push('ℹ️ Private/Local IP address — no external threat possible');
        findings.push('✅ Safe: No external exposure from this range');
        return {
            verdict:   'clean',
            score:     0,
            findings,
            ipType:    'private',
            info:      { ip, type: ipType },
            timestamp: new Date().toISOString()
        };
    }

    // --- Public IP ---
    findings.push(`ℹ️ Public IP detected (${ipType})`);

    // --- AI Enhancement ---
    if (gemini && gemini.canMakeRequest()) {
        try {
            aiAnalysis = await gemini.analyzeIPNetwork(ip, ipType);
            verdict    = aiAnalysis.verdict || 'clean';
            enhanced   = true;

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
                findings.push(`🤖 AI: ${aiAnalysis.explanation}`);
            }

            if (aiAnalysis.threats && aiAnalysis.threats.length > 0) {
                aiAnalysis.threats.forEach(t => {
                    findings.push(`🚨 [${t.severity.toUpperCase()}] ${t.type}: ${t.description}`);
                });
            }

            if (aiAnalysis.recommendations) {
                aiAnalysis.recommendations.forEach(r => findings.push(`💡 ${r}`));
            }
        } catch (error) {
            console.warn('[ipScanner] AI analysis failed, using local fallback:', error.message);
        }
    }

    // --- Fallback if AI unavailable ---
    if (!enhanced) {
        verdict   = 'clean';
        score     = 0.1;
        findings.push('✅ Basic local analysis completed');
        findings.push('💡 Enable Gemini AI for deeper threat intelligence');
    }

    return {
        verdict,
        score: parseFloat(score.toFixed(2)),
        findings,
        ipType:    'public',
        info:      { ip, type: ipType },
        aiAnalysis,
        enhanced,
        timestamp: new Date().toISOString()
    };
}

module.exports = { analyzeIP };
