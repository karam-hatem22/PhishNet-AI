# Security Analyzer Suite (URL, File, Network, Text & Email)

Multi-module cybersecurity analysis platform combining local heuristics, Machine Learning models, and Google Gemini AI.

## Features

- **URL Analyzer** (`/`) — Phishing/malicious URL detection (rules, ML, and Gemini AI)
- **File Analyzer** (`/file-analyzer`) — Binary/script inspection, header & string extraction, ML, and Gemini AI
- **Network Analyzer** (`/network-analyzer`) — IP reputation & ML, DNS/DGA analysis, SSL/TLS inspection, and HTTP security headers
- **Text Analyzer** (`/text-analyzer`) — Scam, injection, and threat classification (rules, ML, and Gemini AI)
- **Email Analyzer** (`/email-analyzer`) — Spam and phishing email detection (ML + keyword scoring + Gemini AI)

## Prerequisites

- **Node.js** (LTS recommended)
- **Python** (3.10+)

## Setup

1. Install Node.js dependencies:
   ```bash
   npm install
   ```

2. Install Python dependencies:
   ```bash
   pip install -r requirements.txt
   ```

3. Create your environment file from the example:
   ```bash
   cp .env.example .env
   ```
   Add your `GEMINI_API_KEY` inside `.env` (or set `GEMINI_ENABLED=false` to run local + ML analysis without Gemini).

4. Start the server:
   ```bash
   npm start
   ```
   Missing ML models (`.pkl` / `.joblib`) are automatically trained on first startup.

5. Open http://localhost:5001 in your browser.
