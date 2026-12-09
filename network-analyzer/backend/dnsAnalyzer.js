// ============================================================
// dnsAnalyzer.js - DNS Records Analyzer with ML + AI Enhancement
// ============================================================
const dns    = require('dns').promises;
const { spawn } = require('child_process');
const path   = require('path');

// ─── ML Prediction ────────────────────────────────────────────────────────────

/**
 * Run the Python ML model to predict if a domain is DGA / malicious.
 * @param {string} domain
 * @returns {Promise<Object>}
 */
function runMLPrediction(domain) {
    return new Promise((resolve) => {
        const scriptPath = path.join(__dirname, '..', 'ml', 'predict_dns.py');
        const python     = process.platform === 'win32' ? 'python' : 'python3';
        const proc       = spawn(python, [scriptPath, domain]);

        let stdout = '';
        let stderr = '';

        proc.stdout.on('data', d => { stdout += d.toString(); });
        proc.stderr.on('data', d => { stderr += d.toString(); });

        proc.on('close', (code) => {
            try {
                // Extract the last valid JSON line from stdout
                const lines      = stdout.trim().split('\n');
                const jsonLine   = lines.reverse().find(l => l.trim().startsWith('{'));
                const result     = jsonLine ? JSON.parse(jsonLine) : null;
                if (result && !result.error) {
                    resolve({ success: true, data: result });
                } else {
                    resolve({ success: false, error: result?.error || 'No output from ML model' });
                }
            } catch (e) {
                resolve({ success: false, error: `Parse error: ${e.message}` });
            }
        });

        proc.on('error', (e) => {
            resolve({ success: false, error: `Process error: ${e.message}` });
        });

        // Timeout after 15 seconds
        setTimeout(() => {
            proc.kill();
            resolve({ success: false, error: 'ML prediction timed out' });
        }, 15000);
    });
}

// ─── DNS Record Analysis ──────────────────────────────────────────────────────

/**
 * Analyze DNS records for a domain.
 * @param {string} domain
 * @returns {Promise<Object>}
 */
async function analyzeLocalDNS(domain) {
    const findings = [];
    const records  = {};

    try {
        domain = domain.replace(/^https?:\/\//, '').split('/')[0];

        // A Records (IPv4)
        try {
            const aRecords = await dns.resolve4(domain);
            records.A = aRecords;
            findings.push(`✅ A Records (IPv4): ${aRecords.join(', ')}`);
        } catch { findings.push('⚠️ No A records found'); }

        // AAAA Records (IPv6)
        try {
            const aaaaRecords = await dns.resolve6(domain);
            records.AAAA = aaaaRecords;
            findings.push(`✅ AAAA Records (IPv6): ${aaaaRecords.join(', ')}`);
        } catch { /* IPv6 not always present */ }

        // MX Records (Mail Exchange)
        try {
            const mxRecords = await dns.resolveMx(domain);
            records.MX = mxRecords;
            findings.push(`✅ MX Records: ${mxRecords.map(r => r.exchange).join(', ')}`);
        } catch { findings.push('⚠️ No MX records found'); }

        // TXT Records (SPF / DMARC)
        try {
            const txtRecords = await dns.resolveTxt(domain);
            records.TXT = txtRecords;
            const spfRecord = txtRecords.find(r => r.some(txt => txt.startsWith('v=spf1')));
            if (spfRecord) {
                findings.push('✅ SPF record present (email spoofing protection)');
            } else {
                findings.push('⚠️ No SPF record detected (email spoofing risk)');
            }
            try {
                const dmarcRecords = await dns.resolveTxt(`_dmarc.${domain}`);
                if (dmarcRecords.length > 0) findings.push('✅ DMARC record present');
            } catch { findings.push('⚠️ No DMARC record'); }
        } catch { findings.push('⚠️ No TXT records found'); }

        // NS Records
        try {
            const nsRecords = await dns.resolveNs(domain);
            records.NS = nsRecords;
            findings.push(`✅ Name Servers: ${nsRecords.join(', ')}`);
        } catch { findings.push('⚠️ No NS records found'); }

        // CNAME
        try {
            const cname = await dns.resolveCname(domain);
            records.CNAME = cname;
            findings.push(`ℹ️ CNAME: ${cname.join(', ')}`);
        } catch { /* Not always present */ }

        return { success: true, domain, records, findings, timestamp: new Date().toISOString() };

    } catch (error) {
        return {
            success:   false,
            domain,
            error:     error.message,
            findings:  [`❌ DNS lookup failed: ${error.message}`],
            timestamp: new Date().toISOString()
        };
    }
}

// ─── Main Analyzer ────────────────────────────────────────────────────────────

/**
 * Analyze a domain using ML (primary) + optional AI enhancement.
 * @param {string} domain
 * @param {GeminiService} gemini - Optional
 * @returns {Promise<Object>}
 */
async function analyzeDNS(domain, gemini = null) {
    // Run DNS records lookup and ML prediction in parallel
    const [localResult, mlResult] = await Promise.all([
        analyzeLocalDNS(domain),
        runMLPrediction(domain)
    ]);

    let verdict    = 'clean';
    let score      = 0;
    let aiAnalysis = null;
    let enhanced   = false;

    // ── Apply ML prediction ───────────────────────────────────────────────────
    if (mlResult.success && mlResult.data) {
        const ml = mlResult.data;
        verdict  = ml.verdict || 'clean';
        score    = ml.score   || 0;

        // Prepend ML findings to the findings list
        const mlFindings = ml.findings || [];
        localResult.findings = [...mlFindings, ...localResult.findings];

        // Add ML confidence info
        localResult.findings.splice(mlFindings.length, 0,
            `🤖 ML Model: DGA Probability ${((ml.dga_prob || 0) * 100).toFixed(1)}% | Legit Probability ${((ml.legit_prob || 0) * 100).toFixed(1)}%`
        );
    } else {
        // ML failed — do basic heuristic check
        const cleanDomain = domain.replace(/^https?:\/\//, '').split('/')[0];
        const sld = cleanDomain.split('.').slice(0, -1).join('.');
        const entropy = sld.length > 0 ? (() => {
            const freq = {};
            for (const c of sld) freq[c] = (freq[c] || 0) + 1;
            return -Object.values(freq).reduce((s, n) => s + (n/sld.length) * Math.log2(n/sld.length), 0);
        })() : 0;

        if (entropy > 3.5 && sld.length > 10) {
            verdict = 'suspicious';
            score   = 0.5;
            localResult.findings.unshift('⚠️ High entropy detected — domain may be DGA generated (ML model unavailable)');
        } else {
            localResult.findings.unshift('ℹ️ ML model unavailable — using heuristic analysis only');
        }

        console.warn('[dnsAnalyzer] ML prediction failed:', mlResult.error);
    }

    // ── Optional AI enhancement ───────────────────────────────────────────────
    if (gemini && gemini.canMakeRequest() && localResult.success) {
        try {
            aiAnalysis = await gemini.analyzeDNSNetwork(domain, localResult.records, localResult.findings);
            enhanced   = true;

            const v = (aiAnalysis.verdict || '').toLowerCase();
            if (['malicious', 'phishing', 'dangerous', 'danger', 'threat'].includes(v)) {
                // Upgrade verdict if AI is more confident
                if (verdict !== 'malicious') {
                    verdict = 'malicious';
                    score   = Math.max(score, 0.75);
                }
            } else if (['suspicious', 'warning', 'unsafe'].includes(v)) {
                if (verdict === 'clean') {
                    verdict = 'suspicious';
                    score   = Math.max(score, 0.45);
                }
            }

            if (aiAnalysis.explanation) {
                localResult.findings.unshift(`🤖 AI Analysis: ${aiAnalysis.explanation}`);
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
            console.warn('[dnsAnalyzer] AI enhancement skipped:', error.message);
        }
    }

    return {
        ...localResult,
        verdict,
        score:     parseFloat(score.toFixed(2)),
        mlResult:  mlResult.success ? mlResult.data : null,
        aiAnalysis,
        enhanced
    };
}

module.exports = { analyzeDNS, analyzeLocalDNS };
