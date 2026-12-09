'use strict';
require('dotenv').config();

const express = require('express');
const cors = require('cors');
const path = require('path');
const { exec } = require('child_process');
const fs = require('fs');
const multer = require('multer');

const { analyzeURL } = require('./url-analyzer/backend/urlAnalyzer');
const geminiService = require('./url-analyzer/backend/geminiService');

// ── Network Analyzer Services ────────────────────────────
const NetworkGeminiAdapter = require('./network-analyzer/backend/geminiService');

const { analyzeIP } = require('./network-analyzer/backend/ipScanner');
const { analyzeDNS } = require('./network-analyzer/backend/dnsAnalyzer');
const { checkSSL } = require('./network-analyzer/backend/sslChecker');
const { checkSecurityHeaders } = require('./network-analyzer/backend/securityHeaders');

// ── Text Analyzer Service ─────────────────────────────────
const { analyzeText: analyzeTextData } = require('./text-analyzer/backend/textAnalyzer');

// ── Email Analyzer Service ────────────────────────────────
const { analyzeText: analyzeEmail } = require('./Email-analyzer/backend/emailAnalyzer');

// Shared Gemini adapter (wraps main singleton — no extra API calls)
const networkGemini = new NetworkGeminiAdapter(geminiService);

const app = express();
const PORT = process.env.PORT || 5001;

const uploadsDir = path.join(__dirname, 'uploads');
if (!fs.existsSync(uploadsDir)) fs.mkdirSync(uploadsDir, { recursive: true });

const storage = multer.diskStorage({
    destination: (req, file, cb) => cb(null, uploadsDir),
    filename: (req, file, cb) => {
        const unique = Date.now() + '-' + Math.round(Math.random() * 1e6);
        cb(null, unique + path.extname(file.originalname));
    },
});
const upload = multer({ storage, limits: { fileSize: 50 * 1024 * 1024 } });

app.use(cors());
app.use(express.json());

app.use(express.static(path.join(__dirname, 'url-analyzer', 'frontend')));
app.use('/file-analyzer', express.static(path.join(__dirname, 'file-analyzer', 'frontend')));
app.use('/network-analyzer', express.static(path.join(__dirname, 'network-analyzer', 'frontend')));
app.use('/text-analyzer', express.static(path.join(__dirname, 'text-analyzer', 'frontend')));
app.use('/email-analyzer', express.static(path.join(__dirname, 'Email-analyzer', 'frontend')));


app.post('/api/url/analyze', async (req, res) => {
    try {
        const { url } = req.body;
        if (!url || typeof url !== 'string') {
            return res.status(400).json({ success: false, error: 'A valid URL is required.' });
        }
        const result = await analyzeURL(url.trim());
        res.json({ success: true, ...result });
    } catch (error) {
        console.error('URL Analysis failed:', error.message);
        res.status(500).json({ success: false, error: 'Analysis failed. Please try again.' });
    }
});


app.post('/api/url/predict', (req, res) => {
    try {
        const { url } = req.body;
        if (!url || typeof url !== 'string') {
            return res.status(400).json({ success: false, error: 'A valid URL is required.' });
        }

        const pythonScript = path.join(__dirname, 'url-analyzer', 'ml', 'predict.py');
        exec(`python "${pythonScript}" "${url.trim()}"`, (error, stdout, stderr) => {
            if (error) {
                console.error(`URL ML error: ${error.message}`);
                return res.status(500).json({ success: false, error: 'ML Prediction failed. Ensure model is trained.' });
            }
            if (stderr) console.warn(`URL ML stderr: ${stderr}`);
            try {
                res.json({ success: true, ...JSON.parse(stdout) });
            } catch (e) {
                res.status(500).json({ success: false, error: 'Failed to parse ML output.' });
            }
        });
    } catch (error) {
        res.status(500).json({ success: false, error: 'ML Prediction failed.' });
    }
});


app.post('/api/file/analyze', upload.single('file'), async (req, res) => {
    if (!req.file) {
        return res.status(400).json({ success: false, error: 'No file uploaded.' });
    }

    const filePath = req.file.path;
    const originalName = req.file.originalname;

    try {
        const data = fs.readFileSync(filePath);
        const extension = path.extname(originalName).toLowerCase();
        const hasMZ = data.length >= 2 && data[0] === 0x4D && data[1] === 0x5A;
        const hasELF = data.length >= 4 && data.slice(0, 4).toString() === '\x7fELF';
        const headerHex = data.slice(0, 64).toString('hex').match(/../g).join(' ');

        const findings = [];
        const HIGH_RISK_EXT = ['.exe', '.dll', '.bat', '.cmd', '.vbs', '.ps1', '.scr', '.com', '.msi', '.jar', '.hta'];
        const MEDIUM_RISK_EXT = ['.zip', '.rar', '.7z', '.js', '.py', '.php', '.doc', '.docm', '.xlsm', '.pptm'];

        if (hasMZ) {
            findings.push(' الملف يحتوي على ترويسة MZ — تم اكتشاف ملف تنفيذي لويندوز');
        }
        if (hasELF) {
            findings.push(' الملف يحتوي على ترويسة ELF — تم اكتشاف ملف تنفيذي للينكس');
        }
        if (HIGH_RISK_EXT.includes(extension)) {
            findings.push(` امتداد ملف عالي الخطورة: ${extension}`);
        } else if (MEDIUM_RISK_EXT.includes(extension)) {
            findings.push(` امتداد ملف متوسط الخطورة: ${extension}`);
        } else {
            const extDisplay = extension || '(بدون)';
            findings.push(` امتداد ملف منخفض الخطورة: ${extDisplay}`);
        }
        if (req.file.size > 10 * 1024 * 1024) {
            findings.push(' حجم الملف كبير (> 10 ميجابايت)');
        } else if (req.file.size < 100) {
            findings.push(' الملف صغير جداً (< 100 بايت)');
        }
        if (req.file.mimetype && req.file.mimetype.startsWith('application/x-executable')) {
            findings.push(' نوع MIME يشير إلى ملف تنفيذي');
        }
        if (!hasMZ && !hasELF && !HIGH_RISK_EXT.includes(extension) && findings.length <= 2) {
            findings.push(' لم يتم العثور على مؤشرات لملف تنفيذي');
        }

        const textExtensions = ['.js', '.py', '.txt', '.html', '.css', '.md', '.json', '.csv', '.xml', '.vbs', '.bat', '.cmd', '.ps1', '.sh', '.php', '.java', '.c', '.cpp', '.cs'];
        const isTextFile = textExtensions.includes(extension) || (req.file.mimetype && req.file.mimetype.startsWith('text/'));
        let extractedContent = '';

        if (isTextFile) {
            // For text scripts, extract the first 4000 characters of actual code/text
            extractedContent = data.slice(0, 4000).toString('utf8');
        } else {
            // For binary files, scan up to 100KB for printable ASCII strings
            const dataStr = data.slice(0, 102400).toString('ascii');
            const strings = dataStr.match(/[ -~]{5,}/g) || [];

            // Filter interesting strings (suspicious keywords or URLs)
            const interesting = strings.filter(s =>
                /http|cmd\.exe|powershell|WScript|ShellExecute|VirtualAlloc|CreateRemote|base64|socket|wget|curl|eval|bypass|RunPE/i.test(s)
            );

            if (interesting.length > 0) {
                extractedContent = "Suspicious Strings Found:\n" + interesting.slice(0, 50).join('\n');
            } else {
                extractedContent = "No obvious readable text or suspicious strings mapped in the first 100KB.";
            }
        }

        let aiResult = {};
        try {
            if (geminiService.canMakeRequest()) {
                aiResult = await geminiService.analyzeFile({
                    name: originalName,
                    size: req.file.size,
                    extension,
                    mimetype: req.file.mimetype,
                    hasMZ,
                    hasELF,
                    headerHex,
                    extractedContent,
                });

                if (aiResult.explanation) {
                    findings.unshift(` AI: ${aiResult.explanation}`);
                }
            }
        } catch (error) {
            console.warn('File AI analysis skipped:', error.message);
            aiResult = { error: error.message };
        }

        res.json({
            success: true,
            enhanced: !!aiResult.explanation,
            filename: originalName,
            size: req.file.size,
            mimetype: req.file.mimetype,
            verdict: aiResult.verdict || 'clean',
            score: (aiResult.confidence || 0) / 100,
            findings,
            aiAnalysis: aiResult.error || !aiResult.explanation ? null : aiResult,
        });
    } finally {
        fs.unlink(filePath, () => { });
    }
});


app.post('/api/file/predict', upload.single('file'), (req, res) => {
    if (!req.file) {
        return res.status(400).json({ success: false, error: 'No file uploaded.' });
    }

    const filePath = req.file.path;
    const originalName = req.file.originalname;
    const pythonScript = path.join(__dirname, 'file-analyzer', 'ml', 'predict.py');

    exec(`python "${pythonScript}" "${filePath}"`, (error, stdout, stderr) => {
        // Clean up temp file after analysis
        fs.unlink(filePath, () => { });

        if (error) {
            console.error('File ML error:', error.message);
            return res.status(500).json({
                success: false,
                error: 'ML Prediction failed. Ensure model is trained: python "File Analyzer/ml/train.py"',
            });
        }
        if (stderr) console.warn(`File ML stderr: ${stderr}`);

        try {
            const result = JSON.parse(stdout.trim());
            res.json({
                success: true,
                filename: originalName,
                size: req.file.size,
                mimetype: req.file.mimetype,
                ...result,
            });
        } catch (e) {
            res.status(500).json({ success: false, error: 'Failed to parse ML output.' });
        }
    });
});


app.get('/api/file/status', (req, res) => {
    const modelExists = fs.existsSync(
        path.join(__dirname, 'file-analyzer', 'ml', 'model.pkl')
    );
    res.json({ success: true, modelLoaded: modelExists });
});


app.get('/api/ai/status', (req, res) => {
    res.json({ success: true, ...geminiService.getStatus() });
});

// ── Network Analyzer Routes ───────────────────────────────

function asyncHandler(fn) {
    return (req, res, next) => Promise.resolve(fn(req, res, next)).catch(next);
}

/** GET /api/network/status — health check */
app.get('/api/network/status', (req, res) => {
    res.json({
        success: true,
        module: 'Network Analyzer',
        version: '1.0.0',
        ai: networkGemini.getStatus(),
        timestamp: new Date().toISOString()
    });
});



/** POST /api/network/ip   { ip: "8.8.8.8" } */
app.post('/api/network/ip', asyncHandler(async (req, res) => {
    const { ip } = req.body;
    if (!ip || typeof ip !== 'string' || ip.trim() === '')
        return res.status(400).json({ success: false, error: 'IP address is required' });
    const result = await analyzeIP(ip.trim(), networkGemini);
    res.json({ success: true, ...result });
}));

/** POST /api/network/predict { ip: "8.8.8.8" } - ML Prediction */
app.post('/api/network/predict', asyncHandler(async (req, res) => {
    const { ip } = req.body;
    if (!ip) return res.status(400).json({ success: false, error: 'IP is required' });

    const pythonScript = path.join(__dirname, 'network-analyzer', 'ml', 'predict_network.py');
    exec(`python "${pythonScript}" "${ip.trim()}"`, (error, stdout, stderr) => {
        if (error) {
            console.error('Network ML error:', error.message);
            return res.status(500).json({ success: false, error: 'ML Prediction failed.' });
        }
        try {
            const result = JSON.parse(stdout.trim());
            res.json({ success: true, ...result });
        } catch (e) {
            res.status(500).json({ success: false, error: 'Failed to parse ML output.' });
        }
    });
}));

/** POST /api/network/dns  { domain: "example.com" } */
app.post('/api/network/dns', asyncHandler(async (req, res) => {
    const { domain } = req.body;
    if (!domain || typeof domain !== 'string' || domain.trim() === '')
        return res.status(400).json({ success: false, error: 'Domain is required' });
    const result = await analyzeDNS(domain.trim(), networkGemini);
    res.json({ success: true, ...result });
}));

/** POST /api/network/predict-dns { domain: "example.com" } - DNS ML Prediction */
app.post('/api/network/predict-dns', asyncHandler(async (req, res) => {
    const { domain } = req.body;
    if (!domain) return res.status(400).json({ success: false, error: 'Domain is required' });

    const pythonScript = path.join(__dirname, 'network-analyzer', 'ml', 'predict_dns.py');
    exec(`python "${pythonScript}" "${domain.trim()}"`, (error, stdout, stderr) => {
        if (error) {
            console.error('DNS ML error:', error.message);
            return res.status(500).json({ success: false, error: 'DNS ML Prediction failed.' });
        }
        try {
            const result = JSON.parse(stdout.trim());
            res.json({ success: true, ...result });
        } catch (e) {
            res.status(500).json({ success: false, error: 'Failed to parse DNS ML output.' });
        }
    });
}));

/** POST /api/network/ssl  { url: "https://example.com" } */
app.post('/api/network/ssl', asyncHandler(async (req, res) => {
    const { url } = req.body;
    if (!url || typeof url !== 'string' || url.trim() === '')
        return res.status(400).json({ success: false, error: 'URL is required' });
    const result = await checkSSL(url.trim(), networkGemini);
    res.json({ success: true, ...result });
}));

/** POST /api/network/headers { url: "https://example.com" } */
app.post('/api/network/headers', asyncHandler(async (req, res) => {
    const { url } = req.body;
    if (!url || typeof url !== 'string' || url.trim() === '')
        return res.status(400).json({ success: false, error: 'URL is required' });
    const result = await checkSecurityHeaders(url.trim(), networkGemini);
    res.json({ success: true, ...result });
}));

// ── Text Analyzer Routes ─────────────────────────────────

/** POST /api/text/analyze  { text: "...", analysisType: "auto" } */
app.post('/api/text/analyze', asyncHandler(async (req, res) => {
    const { text, analysisType = 'auto' } = req.body;
    if (!text || typeof text !== 'string' || text.trim() === '')
        return res.status(400).json({ success: false, error: 'Text is required' });
    if (text.length > 10000)
        return res.status(400).json({ success: false, error: 'Text too long (max 10000 characters)' });
    const result = await analyzeTextData(text.trim(), geminiService, analysisType);
    res.json({ success: true, ...result });
}));

// ── Email Analyzer Routes ─────────────────────────────────

/** POST /api/email/analyze  { email_text: "..." } */
app.post('/api/email/analyze', asyncHandler(async (req, res) => {
    const { email_text } = req.body;
    if (!email_text || typeof email_text !== 'string' || email_text.trim() === '')
        return res.status(400).json({ success: false, error: 'Email content is required' });
    if (email_text.length > 10000)
        return res.status(400).json({ success: false, error: 'Email content too long (max 10000 characters)' });
    const result = await analyzeEmail(email_text.trim(), geminiService);
    res.json({ success: true, ...result });
}));

/** POST /api/email/predict { email_text: "..." } - ML Prediction */
app.post('/api/email/predict', asyncHandler(async (req, res) => {
    const { email_text } = req.body;
    if (!email_text || typeof email_text !== 'string' || email_text.trim() === '')
        return res.status(400).json({ success: false, error: 'Email content is required' });

    const pythonScript = path.join(__dirname, 'Email-analyzer', 'ml', 'predict_email.py');
    const { spawn } = require('child_process');
    const py = spawn('python', [pythonScript]);

    let stdout = '';
    let stderr = '';

    py.stdout.on('data', (data) => { stdout += data.toString(); });
    py.stderr.on('data', (data) => { stderr += data.toString(); });

    py.on('close', (code) => {
        if (code !== 0) {
            console.error('Email ML error:', stderr);
            return res.status(500).json({ success: false, error: 'ML Prediction failed. Ensure model is trained.' });
        }
        if (stderr) console.warn(`Email ML stderr: ${stderr}`);
        try {
            const result = JSON.parse(stdout.trim());
            res.json({ success: true, ...result });
        } catch (e) {
            console.error('Email ML parse error. stdout:', stdout);
            res.status(500).json({ success: false, error: 'Failed to parse ML output.' });
        }
    });

    // Send the email text via stdin — avoids command-line escaping issues
    py.stdin.write(email_text.trim());
    py.stdin.end();
}));

/** GET /api/email/status */
app.get('/api/email/status', (req, res) => {
    res.json({
        success: true,
        module: 'Email Analyzer',
        version: '1.0.0',
        gemini: geminiService.getStatus(),
        timestamp: new Date().toISOString()
    });
});

/** POST /api/text/predict { text: "...", analysisType: "auto" } - ML Prediction */
app.post('/api/text/predict', asyncHandler(async (req, res) => {
    const { text, analysisType = 'auto' } = req.body;
    if (!text || typeof text !== 'string' || text.trim() === '')
        return res.status(400).json({ success: false, error: 'Text is required' });

    const pythonScript = path.join(__dirname, 'text-analyzer', 'ml', 'predict_text.py');
    exec(`python "${pythonScript}" "${text.trim().replace(/"/g, '\\"')}" "${analysisType}"`, (error, stdout, stderr) => {
        if (error) {
            console.error('Text ML error:', error.message);
            return res.status(500).json({ success: false, error: 'ML Prediction failed. Ensure model is trained.' });
        }
        if (stderr) console.warn(`Text ML stderr: ${stderr}`);
        try {
            const result = JSON.parse(stdout.trim());
            res.json({ success: true, ...result });
        } catch (e) {
            res.status(500).json({ success: false, error: 'Failed to parse ML output.' });
        }
    });
}));

/** GET /api/text/status */
app.get('/api/text/status', (req, res) => {
    res.json({
        success: true,
        module: 'Text Analyzer',
        version: '1.0.0',
        gemini: geminiService.getStatus(),
        timestamp: new Date().toISOString()
    });
});

// ── Frontend catch-all routes ─────────────────────────────

app.get('/file-analyzer', (req, res) => res.sendFile(path.join(__dirname, 'file-analyzer', 'frontend', 'index.html')));
app.get('/file-analyzer/*', (req, res) => res.sendFile(path.join(__dirname, 'file-analyzer', 'frontend', 'index.html')));
app.get('/network-analyzer', (req, res) => res.sendFile(path.join(__dirname, 'network-analyzer', 'frontend', 'index.html')));
app.get('/network-analyzer/*', (req, res) => res.sendFile(path.join(__dirname, 'network-analyzer', 'frontend', 'index.html')));
app.get('/text-analyzer', (req, res) => res.sendFile(path.join(__dirname, 'text-analyzer', 'frontend', 'index.html')));
app.get('/text-analyzer/*', (req, res) => res.sendFile(path.join(__dirname, 'text-analyzer', 'frontend', 'index.html')));
app.get('/email-analyzer', (req, res) => res.sendFile(path.join(__dirname, 'Email-analyzer', 'frontend', 'index.html')));
app.get('/email-analyzer/*', (req, res) => res.sendFile(path.join(__dirname, 'Email-analyzer', 'frontend', 'index.html')));

app.get('*', (req, res) => {
    res.sendFile(path.join(__dirname, 'url-analyzer', 'frontend', 'index.html'));
});

function trainModelIfMissing(modelName, modelPath, trainScript) {
    return new Promise((resolve) => {
        if (fs.existsSync(modelPath)) {
            console.log(` ${modelName} Model  :  Ready`);
            return resolve(true);
        }

        console.log(` ${modelName} Model  :  Training automatically...`);
        exec(`python "${trainScript}"`, { maxBuffer: 50 * 1024 * 1024 }, (error, stdout, stderr) => {
            if (stdout) console.log(stdout);
            if (error) {
                console.error(` ${modelName} training failed:`, error.message);
                if (stderr) console.error(stderr);
                return resolve(false);
            }
            console.log(` ${modelName} Model  :  Trained and ready!`);
            resolve(true);
        });
    });
}

async function startServer() {
    const urlModelPath = path.join(__dirname, 'url-analyzer', 'ml', 'model.pkl');
    const urlTrainScript = path.join(__dirname, 'url-analyzer', 'ml', 'train.py');
    const fileModelPath = path.join(__dirname, 'file-analyzer', 'ml', 'model.pkl');
    const fileTrainScript = path.join(__dirname, 'file-analyzer', 'ml', 'train.py');
    const textModelPath = path.join(__dirname, 'text-analyzer', 'ml', 'threat_model.pkl');
    const textTrainScript = path.join(__dirname, 'text-analyzer', 'ml', 'threat_model.py');
    const dnsModelPath = path.join(__dirname, 'network-analyzer', 'ml', 'dns_model.pkl');
    const dnsTrainScript = path.join(__dirname, 'network-analyzer', 'ml', 'train_dns.py');
    const ipModelPath = path.join(__dirname, 'network-analyzer', 'ml', 'network_model.joblib');
    const ipTrainScript = path.join(__dirname, 'network-analyzer', 'ml', 'train_network.py');
    const emailModelPath = path.join(__dirname, 'Email-analyzer', 'ml', 'spam_model.pkl');
    const emailTrainScript = path.join(__dirname, 'Email-analyzer', 'ml', 'train_email.py');

    console.log(`\nAI    Status : ${geminiService.enabled ? 'ENABLED' : 'DISABLED'}`);
    console.log('─────────────────────────────────────────────');
    console.log('Checking ML models...\n');

    await Promise.all([
        trainModelIfMissing('URL ', urlModelPath, urlTrainScript),
        trainModelIfMissing('File', fileModelPath, fileTrainScript),
        trainModelIfMissing('Text', textModelPath, textTrainScript),
        trainModelIfMissing('DNS ', dnsModelPath, dnsTrainScript),
        trainModelIfMissing('IP  ', ipModelPath, ipTrainScript),
        trainModelIfMissing('Email', emailModelPath, emailTrainScript),
    ]);

    console.log('\n─────────────────────────────────────────────');

    app.listen(PORT, () => {
        console.log(`\n Project running at: http://localhost:${PORT}`);
        console.log(` URL  Analyzer    : http://localhost:${PORT}`);
        console.log(` File Analyzer    : http://localhost:${PORT}/file-analyzer`);
        console.log(` Network Analyzer : http://localhost:${PORT}/network-analyzer`);
        console.log(` Text Analyzer    : http://localhost:${PORT}/text-analyzer`);
        console.log(` Email Analyzer   : http://localhost:${PORT}/email-analyzer`);
        console.log('─────────────────────────────────────────────\n');
    });
}

startServer();
