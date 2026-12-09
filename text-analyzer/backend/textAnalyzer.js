const log = {
    info: (msg) => console.log(`[TextAnalyzer] ℹ️  ${msg}`),
    warn: (msg) => console.warn(`[TextAnalyzer] ⚠️  ${msg}`),
    error: (msg) => console.error(`[TextAnalyzer] ❌ ${msg}`)
};

// Local detection patterns
const maliciousPatterns = [
    /credit\s*card/i, /social\s*security/i, /ssn/i, /cvv/i,
    /password\s*:/i, /login\s*:/i, /pin\s*code/i,
    /bank\s*account/i, /routing\s*number/i
];

const scamKeywords = [
    /click.*here.*win/i, /congratulations.*prize/i, /free.*money/i,
    /nigerian\s*prince/i, /inheritance/i, /lottery/i, /million\s*dollars/i
];

async function analyzeLocalText(text) {
    const findings = [];
    let riskScore = 0;
    let knowledgeUsed = 0;

    if (!text || text.trim().length === 0) {
        return { verdict: 'error', riskScore: 0, findings: ['❌ Empty text provided'], knowledgeUsed: 0 };
    }

    maliciousPatterns.forEach(pattern => {
        if (pattern.test(text)) {
            findings.push(`🚨 Sensitive data pattern detected`);
            riskScore += 20;
        }
    });

    scamKeywords.forEach(pattern => {
        if (pattern.test(text)) {
            findings.push(`🚨 Scam indicator detected`);
            riskScore += 15;
        }
    });

    if (/('\s*OR\s*'1'\s*=\s*'1|--|\bUNION\b|\bSELECT\b.*\bFROM\b)/i.test(text)) {
        findings.push('🚨 Possible SQL injection attempt');
        riskScore += 30;
    }

    if (/<script|javascript:|onerror=|onload=/i.test(text)) {
        findings.push('🚨 Possible XSS attack pattern');
        riskScore += 30;
    }

    if (/;\s*(rm|del|format|shutdown|reboot)/i.test(text)) {
        findings.push('🚨 Possible command injection');
        riskScore += 30;
    }

    if (/([A-Za-z0-9+\/]{40,}={0,2})/.test(text) && text.length > 100) {
        findings.push('⚠️ Contains base64 encoded data (potential obfuscation)');
        riskScore += 10;
    }

    riskScore = Math.min(Math.round(riskScore), 100);

    let verdict = 'clean';
    if (riskScore > 60) verdict = 'malicious';
    else if (riskScore > 30) verdict = 'suspicious';

    if (findings.length === 0) {
        findings.push('✅ No suspicious patterns detected');
    }

    return {
        verdict,
        riskScore,
        findings,
        textLength: text.length,
        wordCount: text.split(/\s+/).length,
        knowledgeUsed
    };
}

async function analyzeText(text, geminiService, analysisType = 'auto') {
    const localResult = await analyzeLocalText(text);

    let aiAnalysis = null;
    let enhanced = false;

    try {
        if (geminiService && geminiService.canMakeRequest()) {
            // Include context based on analysis type
            const contextMsg = analysisType === 'company' 
                ? `Please analyze this company name for phishing or scams: "${text}"` 
                : text;
            aiAnalysis = await geminiService.analyzeText(contextMsg);
            enhanced = true;
            log.info('Text analysis enhanced with AI');

            if (aiAnalysis) {
                if (aiAnalysis.verdict) localResult.verdict = aiAnalysis.verdict;
                if (aiAnalysis.riskScore) localResult.riskScore = aiAnalysis.riskScore;
                if (aiAnalysis.threats && Array.isArray(aiAnalysis.threats)) {
                    aiAnalysis.threats.forEach(t => {
                        localResult.findings.push(`🧠 AI: ${t.description}`);
                    });
                }
            }
        }
    } catch (error) {
        log.warn(`AI enhancement skipped: ${error.message}`);
    }

    return {
        ...localResult,
        aiAnalysis,
        enhanced,
        timestamp: new Date().toISOString()
    };
}

module.exports = { analyzeText, analyzeLocalText };
