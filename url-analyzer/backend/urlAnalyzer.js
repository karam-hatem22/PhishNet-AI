'use strict';

const geminiService = require('./geminiService');

const suspiciousPatterns = [
    /login|signin|account|verify|update|secure|payment|billing/i,
    /paypal|amazon|apple|microsoft|google|facebook/i,
    /click|urgent|immediate|suspended|locked|expire/i,
    /confirm|validate|restore|recover|reset/i
];

const maliciousTLDs = ['.tk', '.ml', '.ga', '.cf', '.gq', '.xyz', '.top', '.work'];

/**
 * Local (offline) URL analysis
 */
async function analyzeLocalURL(url) {
    const findings = [];  // findings = المشاكل اللي اكتشفها
    let score = 0; // نسبه الخطوره 
    // Rule-based phishing detection  تحليل url بدون انترنت 


    try {
        const urlObj = new URL(url); // ده بيحول الرابط لكائن فيه: البروتوكول - النطاق - المسار 

        if (urlObj.protocol === 'http:') {
            findings.push(' Using insecure HTTP protocol'); // يعني الموقع مش مؤمن 
            score += 0.2;
        }

        if (/^\d+\.\d+\.\d+\.\d+$/.test(urlObj.hostname)) {
            findings.push(' Using IP address instead of domain');
            score += 0.3;
        }

        if (maliciousTLDs.some(tld => urlObj.hostname.endsWith(tld))) {
            findings.push(' Suspicious top-level domain');
            score += 0.4;
        }

        if (url.includes('@')) {
            findings.push(' Contains @ symbol (phishing indicator)');
            score += 0.5;
        }

        if (urlObj.hostname.split('.').length > 4) {
            findings.push('Too many subdomains');
            score += 0.2;
        }

        suspiciousPatterns.forEach(pattern => {
            if (pattern.test(url)) {
                findings.push(` Contains suspicious keyword pattern`);
                score += 0.1;
            }
        });

        if (url.length > 200) {
            findings.push(' Unusually long URL');
            score += 0.1;
        }

        score = Math.min(score, 1);

        let verdict = 'clean';
        if (score > 0.6) verdict = 'malicious';
        else if (score > 0.3) verdict = 'suspicious';

        return {
            verdict,
            score: parseFloat(score.toFixed(2)),
            findings: findings.length > 0 ? findings : [' No issues detected'],
            protocol: urlObj.protocol,
            hostname: urlObj.hostname,
            pathname: urlObj.pathname
        };

    } catch (error) {
        return {
            verdict: 'error',
            score: 0,
            findings: [' Invalid URL format'],
            error: error.message
        };
    }
}

/**
 * تحليل اللينك باستخدام ال API 
 */
async function analyzeURL(url) {
    const localResult = await analyzeLocalURL(url);

    let aiAnalysis = null;
    let enhanced = false;

    try {
        if (geminiService.canMakeRequest()) {
            aiAnalysis = await geminiService.analyzeURL(url);
            enhanced = true;
            console.log('URL analysis enhanced with AI');

            if (aiAnalysis) {
                if (aiAnalysis.verdict) localResult.verdict = aiAnalysis.verdict;

                if (aiAnalysis.verdict === 'clean') {
                    localResult.score = 0;
                } else if (aiAnalysis.verdict === 'suspicious') {
                    localResult.score = Math.max(0.4, (aiAnalysis.confidence || 50) / 100 * 0.7);
                } else if (aiAnalysis.verdict === 'malicious') {
                    localResult.score = Math.max(0.7, (aiAnalysis.confidence || 80) / 100);
                }

                if (aiAnalysis.explanation) {
                    localResult.findings.unshift(`AI: ${aiAnalysis.explanation}`);
                }
            }
        }
    } catch (error) {
        console.warn('AI enhancement skipped:', error.message);
        aiAnalysis = { error: error.message };
    }

    return {
        ...localResult,
        aiAnalysis,
        enhanced,
        timestamp: new Date().toISOString()
    };
}

module.exports = { analyzeURL, analyzeLocalURL };
