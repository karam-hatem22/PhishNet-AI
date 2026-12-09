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

    banner.className = `verdict-banner ${data.verdict || 'error'}`;
    verdictText.textContent = (data.verdict || 'ERROR').toUpperCase();
    scoreValue.textContent = data.score !== undefined ? (parseFloat(data.score) * 100).toFixed(0) + '%' : '—';

    const iconMap = {
        clean: 'fa-shield-check',
        suspicious: 'fa-exclamation-triangle',
        malicious: 'fa-skull-crossbones',
        phishing: 'fa-skull-crossbones',
        safe: 'fa-shield-check',
        error: 'fa-times-circle'
    };
    verdictIcon.className = `fas ${iconMap[data.verdict] || 'fa-shield-alt'}`;

    // AI enhanced badge
    if (data.enhanced) {
        document.getElementById('ai-enhanced-badge').classList.remove('hidden');
    } else {
        document.getElementById('ai-enhanced-badge').classList.add('hidden');
    }

    // -- URL Meta Chips --
    const meta = document.getElementById('url-meta');
    meta.innerHTML = '';
    if (data.hostname) {
        meta.innerHTML += `<div class="meta-chip"><i class="fas fa-globe"></i> ${data.hostname}</div>`;
    }
    if (data.protocol) {
        const isSecure = data.protocol === 'https:';
        meta.innerHTML += `<div class="meta-chip"><i class="fas fa-${isSecure ? 'lock' : 'lock-open'}"></i> ${data.protocol.replace(':', '').toUpperCase()}</div>`;
    }
    if (data.pathname && data.pathname !== '/') {
        meta.innerHTML += `<div class="meta-chip"><i class="fas fa-route"></i> ${data.pathname}</div>`;
    }

    // -- AI Panel --
    const aiPanel = document.getElementById('ai-panel');
    const aiAnalysis = data.aiAnalysis;

    if (aiAnalysis && !aiAnalysis.error) {
        aiPanel.classList.remove('hidden');

        // Explanation
        const explanationEl = document.getElementById('ai-explanation');
        explanationEl.textContent = '';
        if (aiAnalysis.explanation) {
            explanationEl.textContent = aiAnalysis.explanation;
        }

        // Threats
        const threatsEl = document.getElementById('ai-threats');
        threatsEl.innerHTML = '';
        if (aiAnalysis.threats && aiAnalysis.threats.length > 0) {
            aiAnalysis.threats.forEach(t => {
                threatsEl.innerHTML += `
                    <div class="threat-card ${t.severity || 'low'}">
                        <div class="threat-type">${t.severity || 'info'} · ${t.type || 'Unknown'}</div>
                        <div class="threat-desc">${t.description || ''}</div>
                    </div>
                `;
            });
        }

        // Recommendations
        const recsEl = document.getElementById('ai-recommendations');
        recsEl.innerHTML = '';
        if (aiAnalysis.recommendations && aiAnalysis.recommendations.length > 0) {
            recsEl.innerHTML = `<div class="rec-title"><i class="fas fa-lightbulb"></i> Recommendations</div>`;
            aiAnalysis.recommendations.forEach(rec => {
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

    // -- ML Panel --
    const mlPanel = document.getElementById('ml-panel');
    const mlDetails = document.getElementById('ml-details');

    // Check if it's ML result or API Result
    if (data.confidence !== undefined) {
        // It's an ML result
        document.getElementById('findings-panel').classList.add('hidden');
        aiPanel.classList.add('hidden');
        mlPanel.classList.remove('hidden');

        const isMalicious = data.verdict === 'malicious' || data.verdict === 'phishing';
        const confPercent = (parseFloat(data.confidence) * 100).toFixed(1) + '%';

        mlDetails.innerHTML = `
            <div>
                Our trained Random Forest model predicts this URL is 
                <strong style="color: ${isMalicious ? 'var(--danger)' : 'var(--success)'};">${data.verdict.toUpperCase()}</strong>.
            </div>
            <div style="margin-top: 10px; font-size: 0.9rem; color: var(--text-dim);">
                Confidence Level: <strong>${confPercent}</strong>
            </div>
        `;

        scoreValue.textContent = confPercent;

    } else {
        // It's an API result
        mlPanel.classList.add('hidden');
        document.getElementById('findings-panel').classList.remove('hidden');

        // -- Findings List --
        const findingsList = document.getElementById('findings-list');
        findingsList.innerHTML = '';
        if (data.findings && data.findings.length > 0) {
            data.findings.forEach(f => {
                findingsList.innerHTML += `
                    <li>
                        <i class="fas fa-info-circle"></i>
                        <span>${f}</span>
                    </li>
                `;
            });
        } else {
            findingsList.innerHTML = `<li><i class="fas fa-check-circle" style="color:var(--success)"></i><span>No additional findings.</span></li>`;
        }
    }
}

// ─── Form Submission ─────────────────────────────────────────────────────────

const urlForm = document.getElementById('url-form');
const urlInput = document.getElementById('url-input');
const scanBtn = document.getElementById('scan-btn');

urlForm.addEventListener('submit', async (e) => {
    e.preventDefault();
    const url = urlInput.value.trim();
    if (!url) return;

    const engineInput = document.querySelector('input[name="engine"]:checked');
    if (!engineInput) {
        showToast('Please select an analysis engine (API or ML)', 'error');
        return;
    }
    const selectedEngine = engineInput.value;

    // Reset UI
    showResult(false);
    showLoading(true);
    scanBtn.disabled = true;

    try {
        const endpoint = selectedEngine === 'ml' ? `${API_BASE}/url/predict` : `${API_BASE}/url/analyze`;

        const res = await fetch(endpoint, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ url })
        });

        const data = await res.json();
        showLoading(false);

        if (!res.ok || !data.success) {
            throw new Error(data.error || 'Analysis failed');
        }

        renderResult(data);
        showToast('Analysis complete!', 'success');


    } catch (err) {
        showLoading(false);
        showToast(err.message || 'Something went wrong', 'error');
        console.error(err);
    } finally {
        scanBtn.disabled = false;
    }
});

// ─── Example Buttons ─────────────────────────────────────────────────────────

document.querySelectorAll('.example-btn').forEach(btn => {
    btn.addEventListener('click', () => {
        urlInput.value = btn.dataset.url;
        urlForm.dispatchEvent(new Event('submit'));
    });
});

// ─── Clear Button ─────────────────────────────────────────────────────────────

document.getElementById('clear-btn').addEventListener('click', () => {
    urlInput.value = '';
    showResult(false);
    urlInput.focus();
});

// ─── Init ─────────────────────────────────────────────────────────────────────


