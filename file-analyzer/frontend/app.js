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

function formatBytes(bytes) {
    if (bytes < 1024) return bytes + ' B';
    if (bytes < 1024 ** 2) return (bytes / 1024).toFixed(1) + ' KB';
    if (bytes < 1024 ** 3) return (bytes / 1024 ** 2).toFixed(2) + ' MB';
    return (bytes / 1024 ** 3).toFixed(2) + ' GB';
}

function getFileIconClass(name) {
    const ext = name.split('.').pop().toLowerCase();
    const map = {
        exe: 'fa-gear', dll: 'fa-puzzle-piece', bat: 'fa-terminal', cmd: 'fa-terminal',
        pdf: 'fa-file-pdf', doc: 'fa-file-word', docx: 'fa-file-word',
        xls: 'fa-file-excel', xlsx: 'fa-file-excel',
        zip: 'fa-file-zipper', rar: 'fa-file-zipper', '7z': 'fa-file-zipper',
        js: 'fa-file-code', py: 'fa-file-code', php: 'fa-file-code',
        jpg: 'fa-file-image', png: 'fa-file-image', gif: 'fa-file-image',
        mp4: 'fa-file-video', mp3: 'fa-file-audio',
    };
    return map[ext] || 'fa-file';
}

// ─── DOM refs ────────────────────────────────────────────────────────────────

const uploadZone = document.getElementById('uploadZone');
const fileInput = document.getElementById('fileInput');
const browseBtn = document.getElementById('browseBtn');
const fileInfoCard = document.getElementById('fileInfoCard');
const fileIcon = document.getElementById('fileIcon');
const fileName = document.getElementById('fileName');
const fileSize = document.getElementById('fileSize');
const clearBtn = document.getElementById('clearBtn');
const analyzeBtn = document.getElementById('analyzeBtn');
const analyzeBtnText = document.getElementById('analyzeBtnText');

let selectedFile = null;

// ─── File Selection ──────────────────────────────────────────────────────────

function setFile(file) {
    selectedFile = file;
    fileIcon.innerHTML = `<i class="fas ${getFileIconClass(file.name)}"></i>`;
    fileName.textContent = file.name;
    fileSize.textContent = formatBytes(file.size);
    fileInfoCard.style.display = 'flex';
    uploadZone.style.display = 'none';
    showResult(false);
}

function clearFile() {
    selectedFile = null;
    fileInput.value = '';
    fileInfoCard.style.display = 'none';
    uploadZone.style.display = '';
    showResult(false);
    showLoading(false);
}

// ─── Drag & Drop ─────────────────────────────────────────────────────────────

uploadZone.addEventListener('dragover', e => { e.preventDefault(); uploadZone.classList.add('drag-over'); });
uploadZone.addEventListener('dragleave', () => uploadZone.classList.remove('drag-over'));
uploadZone.addEventListener('drop', e => {
    e.preventDefault();
    uploadZone.classList.remove('drag-over');
    const f = e.dataTransfer.files[0];
    if (f) setFile(f);
});
uploadZone.addEventListener('click', e => {
    if (e.target !== browseBtn && !browseBtn.contains(e.target)) fileInput.click();
});
browseBtn.addEventListener('click', e => { e.stopPropagation(); fileInput.click(); });
fileInput.addEventListener('change', () => { if (fileInput.files[0]) setFile(fileInput.files[0]); });
clearBtn.addEventListener('click', clearFile);

// ─── Result Rendering ────────────────────────────────────────────────────────

function renderResult(data, engine) {
    showResult(true);

    const banner = document.getElementById('verdict-banner');
    const verdictText = document.getElementById('verdict-text');
    const scoreValue = document.getElementById('score-value');
    const verdictIcon = document.getElementById('verdict-icon');

    // Determine verdict
    let verdict = (data.verdict || 'error').toLowerCase();
    banner.className = `verdict-banner ${verdict}`;
    verdictText.textContent = verdict.toUpperCase();

    // Confidence score
    let confPercent = '—';
    if (engine === 'ml') {
        confPercent = data.confidence !== undefined ? (parseFloat(data.confidence) * 100).toFixed(0) + '%' : '—';
    } else {
        const ai = data.aiAnalysis || {};
        confPercent = ai.confidence !== undefined ? ai.confidence + '%' : (data.score !== undefined ? (parseFloat(data.score) * 100).toFixed(0) + '%' : '—');
    }
    scoreValue.textContent = confPercent;

    // Verdict icon
    const iconMap = {
        clean: 'fa-shield-check', benign: 'fa-shield-check', safe: 'fa-shield-check',
        suspicious: 'fa-exclamation-triangle',
        malicious: 'fa-skull-crossbones', malware: 'fa-skull-crossbones',
        error: 'fa-times-circle'
    };
    verdictIcon.className = `fas ${iconMap[verdict] || 'fa-shield-alt'}`;

    // AI enhanced badge
    if (data.enhanced) {
        document.getElementById('ai-enhanced-badge').classList.remove('hidden');
    } else {
        document.getElementById('ai-enhanced-badge').classList.add('hidden');
    }

    // File meta chips
    const meta = document.getElementById('file-meta');
    meta.innerHTML = '';
    if (data.filename) {
        meta.innerHTML += `<div class="meta-chip"><i class="fas fa-file"></i> ${data.filename}</div>`;
    }
    if (data.size) {
        meta.innerHTML += `<div class="meta-chip"><i class="fas fa-weight-hanging"></i> ${formatBytes(data.size)}</div>`;
    }
    if (data.mimetype) {
        meta.innerHTML += `<div class="meta-chip"><i class="fas fa-tag"></i> ${data.mimetype}</div>`;
    }

    // ML Panel
    const mlPanel = document.getElementById('ml-panel');
    const mlDetails = document.getElementById('ml-details');
    const aiPanel = document.getElementById('ai-panel');
    const fileDetailsPanel = document.getElementById('file-details-panel');
    const findingsPanel = document.getElementById('findings-panel');

    if (engine === 'ml') {
        // ML mode
        aiPanel.classList.add('hidden');
        mlPanel.classList.remove('hidden');
        fileDetailsPanel.classList.remove('hidden');
        findingsPanel.classList.add('hidden');

        const isMalware = verdict === 'malware' || verdict === 'malicious';
        const confText = data.confidence !== undefined ? (parseFloat(data.confidence) * 100).toFixed(1) + '%' : '—';
        const malProb = data.malware_prob !== undefined ? (parseFloat(data.malware_prob) * 100).toFixed(1) + '%' : '—';
        const benProb = data.benign_prob !== undefined ? (parseFloat(data.benign_prob) * 100).toFixed(1) + '%' : '—';

        mlDetails.innerHTML = `
            <div>
                Our trained Random Forest model predicts this file is 
                <strong style="color: ${isMalware ? 'var(--danger)' : 'var(--success)'};">${verdict.toUpperCase()}</strong>.
            </div>
            <div style="margin-top: 15px; display: flex; justify-content: center; gap: 30px;">
                <div>
                    <div style="font-size: 0.75rem; color: var(--text-muted); text-transform: uppercase;">Benign</div>
                    <div style="font-size: 1.2rem; font-weight: 700; color: var(--success);">${benProb}</div>
                </div>
                <div>
                    <div style="font-size: 0.75rem; color: var(--text-muted); text-transform: uppercase;">Malware</div>
                    <div style="font-size: 1.2rem; font-weight: 700; color: var(--danger);">${malProb}</div>
                </div>
                <div>
                    <div style="font-size: 0.75rem; color: var(--text-muted); text-transform: uppercase;">Confidence</div>
                    <div style="font-size: 1.2rem; font-weight: 700; color: var(--primary);">${confText}</div>
                </div>
            </div>
        `;

        // File details grid
        const grid = document.getElementById('fileDetailGrid');
        const extRiskMap = { 0: 'Low', 1: 'Medium', 2: 'High' };
        const extRiskClass = { 0: 'safe', 1: '', 2: 'danger' };
        grid.innerHTML = `
            <div class="detail-item">
                <span class="detail-label">File Name</span>
                <span class="detail-value">${data.filename || '—'}</span>
            </div>
            <div class="detail-item">
                <span class="detail-label">Size</span>
                <span class="detail-value">${data.size ? formatBytes(data.size) : '—'}</span>
            </div>
            <div class="detail-item">
                <span class="detail-label">Entropy</span>
                <span class="detail-value">${data.entropy != null ? data.entropy.toFixed(3) : '—'}</span>
            </div>
            <div class="detail-item">
                <span class="detail-label">PE Header</span>
                <span class="detail-value ${data.has_mz_header ? 'danger' : 'safe'}">${data.has_mz_header ? 'Yes (MZ)' : 'No'}</span>
            </div>
            <div class="detail-item">
                <span class="detail-label">Extension Risk</span>
                <span class="detail-value ${extRiskClass[data.extension_risk] || ''}">${extRiskMap[data.extension_risk] || '—'}</span>
            </div>
            <div class="detail-item">
                <span class="detail-label">Malware Probability</span>
                <span class="detail-value ${(data.malware_prob || 0) > 0.5 ? 'danger' : 'safe'}">${malProb}</span>
            </div>
        `;

    } else {
        // API mode
        mlPanel.classList.add('hidden');
        fileDetailsPanel.classList.add('hidden');

        // -- Findings List (like URL analyzer) --
        const findingsList = document.getElementById('findings-list');
        findingsList.innerHTML = '';
        if (data.findings && data.findings.length > 0) {
            findingsPanel.classList.remove('hidden');
            data.findings.forEach(f => {
                findingsList.innerHTML += `
                    <li>
                        <i class="fas fa-info-circle"></i>
                        <span>${f}</span>
                    </li>
                `;
            });
        } else {
            findingsPanel.classList.remove('hidden');
            findingsList.innerHTML = `<li><i class="fas fa-check-circle" style="color:var(--success)"></i><span>No additional findings.</span></li>`;
        }

        const aiAnalysis = data.aiAnalysis;
        if (aiAnalysis && !aiAnalysis.error) {
            aiPanel.classList.remove('hidden');

            // Explanation
            const explanationEl = document.getElementById('ai-explanation');
            explanationEl.textContent = aiAnalysis.explanation || '';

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
    }
}

// ─── Analyze File ────────────────────────────────────────────────────────────

analyzeBtn.addEventListener('click', analyzeFile);

async function analyzeFile() {
    if (!selectedFile) return;

    const engineInput = document.querySelector('input[name="engine"]:checked');
    if (!engineInput) {
        showToast('Please select an analysis engine (API or ML)', 'error');
        return;
    }
    const engine = engineInput.value;
    const endpoint = engine === 'ml' ? `${API_BASE}/file/predict` : `${API_BASE}/file/analyze`;

    analyzeBtn.disabled = true;
    analyzeBtnText.textContent = 'Analyzing...';
    showResult(false);
    showLoading(true);

    try {
        const formData = new FormData();
        formData.append('file', selectedFile);

        const res = await fetch(endpoint, { method: 'POST', body: formData });
        const data = await res.json();
        showLoading(false);

        if (!res.ok || !data.success) {
            throw new Error(data.error || 'Analysis failed');
        }

        renderResult(data, engine);
        showToast('Analysis complete!', 'success');

    } catch (err) {
        showLoading(false);
        showToast(err.message || 'Something went wrong', 'error');
        console.error(err);
    } finally {
        analyzeBtn.disabled = false;
        analyzeBtnText.textContent = 'Analyze File';
    }
}

// ─── Clear / Reset ───────────────────────────────────────────────────────────

document.getElementById('clear-btn').addEventListener('click', () => {
    clearFile();
    showResult(false);
});




