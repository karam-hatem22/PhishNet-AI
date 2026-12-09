'use strict';
require('dotenv').config();

const express = require('express');
const cors = require('cors');
const path = require('path');
const { exec } = require('child_process');
const fs = require('fs');

// ── Email/Text Analyzer Services ───────────────────────────
const { analyzeText } = require('./backend/emailAnalyzer');
const geminiService = require('./backend/geminiService');

const app = express();
const PORT = process.env.PORT || 5001;

app.use(cors());
app.use(express.json());

// Serve Frontend
app.use(express.static(path.join(__dirname, 'frontend')));

// ── API Routes ─────────────────────────────────────────────

/** POST /api/email/analyze - AI Analysis */
app.post('/api/email/analyze', async (req, res) => {
    try {
        const { text } = req.body;
        if (!text || typeof text !== 'string' || text.trim() === '')
            return res.status(400).json({ success: false, error: 'Email content is required' });
        
        if (text.length > 10000)
            return res.status(400).json({ success: false, error: 'Content too long (max 10000 characters)' });

        const result = await analyzeText(text.trim(), geminiService);
        res.json({ success: true, ...result });
    } catch (error) {
        console.error('Email Analysis failed:', error.message);
        res.status(500).json({ success: false, error: 'Analysis failed. Please try again.' });
    }
});

/** POST /api/email/predict - ML Prediction */
app.post('/api/email/predict', (req, res) => {
    try {
        const { text } = req.body;
        if (!text || typeof text !== 'string' || text.trim() === '')
            return res.status(400).json({ success: false, error: 'Email content is required' });

        const pythonScript = path.join(__dirname, 'ml', 'predict_text.py');
        // Escape quotes for command line
        const safeText = text.trim().replace(/"/g, '\\"').replace(/\n/g, ' ');
        
        exec(`python "${pythonScript}" "${safeText}"`, (error, stdout, stderr) => {
            if (error) {
                console.error('Email ML error:', error.message);
                return res.status(500).json({ success: false, error: 'ML Prediction failed. Ensure model is trained.' });
            }
            if (stderr) console.warn(`Email ML stderr: ${stderr}`);
            try {
                const result = JSON.parse(stdout.trim());
                res.json({ success: true, ...result });
            } catch (e) {
                res.status(500).json({ success: false, error: 'Failed to parse ML output.' });
            }
        });
    } catch (error) {
        res.status(500).json({ success: false, error: 'ML Prediction failed.' });
    }
});

/** GET /api/status */
app.get('/api/status', (req, res) => {
    res.json({
        success:   true,
        module:    'StaySafe Mail Scanner',
        version:   '1.0.0',
        gemini:    geminiService.getStatus(),
        timestamp: new Date().toISOString()
    });
});

// Catch-all to serve index.html
app.get('*', (req, res) => {
    res.sendFile(path.join(__dirname, 'frontend', 'index.html'));
});

// ── Startup Logic ──────────────────────────────────────────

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
    const textModelPath = path.join(__dirname, 'ml', 'threat_model.pkl');
    const textTrainScript = path.join(__dirname, 'ml', 'threat_model.py');

    console.log(`\nAI Status : ${geminiService.enabled ? 'ENABLED' : 'DISABLED'}`);
    console.log('─────────────────────────────────────────────');
    console.log('Checking ML models...\n');

    await trainModelIfMissing('Email Spam', textModelPath, textTrainScript);

    console.log('\n─────────────────────────────────────────────');

    app.listen(PORT, () => {
        console.log(`\n StaySafe Mail Scanner running at: http://localhost:${PORT}`);
        console.log('─────────────────────────────────────────────\n');
    });
}

startServer();
