'use strict';

const API_BASE = 'http://localhost:5001/api';

// ─── Utilities ──────────────────────────────────────────────────────────────

function showToast(message, type = 'success') {
    const container = document.getElementById('toast-container');
    const toast = document.createElement('div');
    toast.className = `toast ${type}`;
    toast.innerHTML = `
        <i class="fas ${type === 'success' ? 'fa-check-circle' : 'fa-exclamation-circle'}"></i>
        <span>${message}</span>
    `;
    container.appendChild(toast);
    setTimeout(() => toast.remove(), 3000);
}

function showLoading(show) {
    document.getElementById('loading').classList.toggle('hidden', !show);
}

function showResult(show) {
    document.getElementById('result-section').classList.toggle('hidden', !show);
}

// ─── Result Rendering ────────────────────────────────────────────────────────

function renderResult(data) {
    showResult(true);

    // -- Verdict Banner --
    const banner = document.getElementById('verdict-banner');
    const verdictText = document.getElementById('verdict-text');
    const scoreValue = document.getElementById('score-value');
    const verdictIcon = document.getElementById('verdict-icon');

    const verdict = (data.verdict || 'safe').toLowerCase();

    banner.className = `verdict-banner ${verdict}`;
    verdictText.textContent = verdict.toUpperCase();

    // Risk Score
    const score = data.score !== undefined ? data.score : (data.riskScore !== undefined ? data.riskScore : (data.confidence !== undefined ? data.confidence : 0));
    const displayScore = typeof score === 'number' && score <= 1 ? score * 100 : score;
    scoreValue.textContent = displayScore !== undefined ? displayScore.toFixed(0) + '%' : '—';

    const iconMap = {
        clean: 'fa-shield-check',
        safe: 'fa-shield-check',
        suspicious: 'fa-exclamation-triangle',
        malicious: 'fa-skull-crossbones',
        phishing: 'fa-skull-crossbones',
        scam: 'fa-skull-crossbones',
        error: 'fa-times-circle'
    };
    verdictIcon.className = `fas ${iconMap[verdict] || 'fa-shield-alt'}`;

    // -- AI Panel --
    const aiPanel = document.getElementById('ai-panel');

    // Check if it's nested under aiAnalysis or directly on root
    const aiAnalysis = data.aiAnalysis || data;
    const isML = !data.aiAnalysis && data.label;

    if (aiAnalysis && !aiAnalysis.error && (aiAnalysis.explanation || (aiAnalysis.threats && aiAnalysis.threats.length > 0) || (aiAnalysis.findings && aiAnalysis.findings.length > 0))) {
        aiPanel.classList.remove('hidden');
        const panelHeader = aiPanel.querySelector('.panel-header');

        if (isML) {
            panelHeader.innerHTML = `<i class="fas fa-brain"></i> ML Model Analysis Details`;
        } else {
            panelHeader.innerHTML = `<i class="fas fa-robot"></i> AI Analysis & Insights`;
        }

        // Explanation
        const explanationEl = document.getElementById('ai-explanation');
        explanationEl.textContent = '';
        if (aiAnalysis.explanation) {
            explanationEl.textContent = aiAnalysis.explanation;
        } else if (isML) {
            explanationEl.innerHTML = `<strong>ML Verdict:</strong> This text was classified as <span style="color: var(--primary)">${aiAnalysis.label.toUpperCase()}</span> with <span style="color: var(--primary)">${(aiAnalysis.confidence * 100).toFixed(2)}%</span> confidence.`;
        }

        // Threats / Findings
        const threatsEl = document.getElementById('ai-threats');
        threatsEl.innerHTML = '';

        const threats = aiAnalysis.threats || [];
        const findings = aiAnalysis.findings || [];

        if (threats.length > 0) {
            threats.forEach(t => {
                const isObject = typeof t === 'object';
                const severity = isObject ? (t.severity || 'high') : 'high';
                const desc = isObject ? (t.description || t.type || JSON.stringify(t)) : t;

                threatsEl.innerHTML += `
                    <div class="threat-card ${severity.toLowerCase()}">
                        <div class="threat-type"><i class="fas fa-exclamation-triangle"></i> ${severity.toUpperCase()} THREAT</div>
                        <div class="threat-desc">${desc}</div>
                    </div>
                `;
            });
        } else if (findings.length > 0) {
            findings.forEach(f => {
                const isWarning = f.includes('Warning') || f.includes('🚨') || f.includes('⚠️');
                const severity = isWarning ? 'high' : 'low';
                const type = isWarning ? 'ALERT' : 'INFO';

                threatsEl.innerHTML += `
                    <div class="threat-card ${severity}">
                        <div class="threat-type"><i class="fas ${isWarning ? 'fa-exclamation-circle' : 'fa-info-circle'}"></i> ML ${type}</div>
                        <div class="threat-desc">${f}</div>
                    </div>
                `;
            });
        }

        // Recommendations
        const recsEl = document.getElementById('ai-recommendations');
        recsEl.innerHTML = '';
        const recommendations = aiAnalysis.recommendations || (isML && data.verdict !== 'clean' ? ["Do not click any links in this text", "Be cautious of any requests for sensitive information", "Report this message if it's an email or SMS"] : []);

        if (recommendations.length > 0) {
            recsEl.innerHTML = `<div class="rec-title"><i class="fas fa-lightbulb"></i> Recommendations</div>`;
            recommendations.forEach(rec => {
                recsEl.innerHTML += `
                    <div class="rec-item">
                        <i class="fas fa-chevron-right"></i>
                        <span>${rec}</span>
                    </div>
                `;
            });
        }
    } else {
        aiPanel.classList.add('hidden');
    }
}

// ─── Form Submission ─────────────────────────────────────────────────────────

const textForm = document.getElementById('text-form');
const textInput = document.getElementById('text-input');
const scanBtn = document.getElementById('scan-btn');
const charCount = document.getElementById('char-count');
const MAX_CHARS = 10000;

// Change placeholder and height based on analysis type
const analysisTypeRadios = document.querySelectorAll('input[name="analysisType"]');
analysisTypeRadios.forEach(radio => {
    radio.addEventListener('change', (e) => {
        if (e.target.value === 'company') {
            textInput.placeholder = "Enter a company name here... (e.g., Google, Amazon, Profit 1000x)";
            textInput.style.height = '60px';
        } else {
            textInput.placeholder = "Paste suspicious emails, messages, or text content here... e.g. 'Urgent: Your account will be suspended in 24 hours.'";
            textInput.style.height = '180px';
        }
    });
});

textInput.addEventListener('input', () => {
    const len = textInput.value.length;
    charCount.textContent = `${len} / ${MAX_CHARS}`;
    if (len > MAX_CHARS) {
        charCount.style.color = 'var(--danger)';
    } else {
        charCount.style.color = 'var(--text-muted)';
    }
});

textForm.addEventListener('submit', async (e) => {
    e.preventDefault();
    const text = textInput.value.trim();
    if (!text) return;

    if (text.length > MAX_CHARS) {
        showToast(`Text exceeds the maximum length of ${MAX_CHARS} characters.`, 'error');
        return;
    }

    // Reset UI
    showResult(false);
    showLoading(true);
    scanBtn.disabled = true;

    const engine = document.querySelector('input[name="engine"]:checked').value;
    const analysisType = document.querySelector('input[name="analysisType"]:checked').value;
    const endpoint = engine === 'ml' ? '/text/predict' : '/text/analyze';

    try {
        const res = await fetch(`${API_BASE}${endpoint}`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ text, analysisType })
        });

        const data = await res.json();
        showLoading(false);

        if (!res.ok || !data.success) {
            throw new Error(data.error || 'Analysis failed');
        }

        renderResult(data);

        // Update AI badge
        const badge = document.getElementById('ai-enhanced-badge');
        if (engine === 'ml') {
            badge.innerHTML = '<i class="fas fa-brain"></i> ML Model';
            badge.style.borderColor = 'var(--primary)';
        } else {
            badge.innerHTML = '<i class="fas fa-robot"></i> AI Enhanced';
        }

        showToast('Analysis complete!', 'success');

    } catch (err) {
        showLoading(false);
        showToast(err.message || 'Something went wrong', 'error');
        console.error(err);
    } finally {
        scanBtn.disabled = false;
    }
});

// ─── Clear Button ─────────────────────────────────────────────────────────────

document.getElementById('clear-text-btn').addEventListener('click', () => {
    textInput.value = '';
    charCount.textContent = `0 / ${MAX_CHARS}`;
    charCount.style.color = 'var(--text-muted)';
    showResult(false);
    textInput.focus();
});

document.getElementById('scan-again-btn').addEventListener('click', () => {
    textInput.value = '';
    charCount.textContent = `0 / ${MAX_CHARS}`;
    charCount.style.color = 'var(--text-muted)';
    showResult(false);
    window.scrollTo({ top: 0, behavior: 'smooth' });
    textInput.focus();
});
