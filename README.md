# PhishNet AI

A local security workbench with five analyzers in one web app: URLs, uploaded files, network endpoints, free text and email content. Each one combines rule-based checks, a scikit-learn model trained on the datasets bundled in this repository, and an optional Google Gemini pass that explains the verdict in plain language.

Everything runs on your machine. The only outbound calls are the Gemini requests, and those stay off until you add a key.

## Analyzers

| Page | URL | What it looks at |
| --- | --- | --- |
| URL analyzer | `/` | URL structure, suspicious keyword and TLD patterns, host and path checks, ML phishing score, Gemini verdict |
| File analyzer | `/file-analyzer` | Magic bytes (MZ / ELF), file extension risk tier, size and MIME checks, printable strings from the first 100 KB, optional Gemini verdict |
| Network analyzer | `/network-analyzer` | IP reputation (private and reserved ranges, ML), DNS and DGA classification, SSL/TLS certificate inspection, HTTP security headers |
| Text analyzer | `/text-analyzer` | Sensitive-data patterns, SQL and command injection attempts, scam wording, ML threat score, Gemini verdict |
| Email analyzer | `/email-analyzer` | Spam and phishing indicators in email bodies: keyword scoring plus a trained classifier |

## How it works

`server.js` is an Express app. It serves the five single-page front ends from their `frontend` folders and exposes a JSON API for each analyzer. The modules in each `backend` folder do the local analysis, and the Python scripts in each `ml` folder train and load the models; Node runs them through `child_process`.

Trained model files are not committed (see `.gitignore`). On startup the server checks for each model and runs the matching training script if the file is missing, so the first launch spends a few minutes training and later launches start quickly.

## Requirements

- Node.js 18 or newer
- Python 3.10 or newer with the packages in `requirements.txt`

## Setup

```bash
npm install
pip install -r requirements.txt
cp .env.example .env
npm start
```

Edit `.env` before starting if you want the Gemini analysis (see below). Then open http://localhost:5001.

`npm run dev` runs the same server under nodemon.

The server launches the training scripts with `python`, so on Linux or macOS make sure that command exists. `python3` on its own is not enough; a virtual environment with a `python` entry point works.

## Configuration

Settings are read from `.env` through dotenv.

| Variable | Default | Meaning |
| --- | --- | --- |
| `PORT` | `5001` | HTTP port |
| `GEMINI_ENABLED` | `true` | Set to `false` to run local rules and ML only |
| `GEMINI_API_KEY` | none | Google AI Studio key |
| `GEMINI_API_KEY_FALLBACK` to `GEMINI_API_KEY_FALLBACK_10` | none | Extra keys the client tries in order when one hits its quota |
| `GEMINI_MODEL` | `gemini-2.0-flash` | Model name; the client retries with a short list of alternates when it is unavailable |

With `GEMINI_ENABLED=false`, or with no key set, every analyzer still returns its local and ML result.

## Project structure

```
server.js                  Express app: routes, static files, file uploads
package.json               Node dependencies and scripts
requirements.txt           Python dependencies
.env.example               Template for .env
url-analyzer/
  backend/                 urlAnalyzer.js (rules), geminiService.js (AI client)
  frontend/                index.html, app.js, style.css, logo
  ml/                      train.py, predict.py, url_features.py, phishing_site_urls.csv
file-analyzer/
  backend/                 upload handling
  frontend/
  ml/                      train.py, predict.py, evaluate.py, Malware-Benign.csv
network-analyzer/
  backend/                 ipScanner.js, dnsAnalyzer.js, sslChecker.js, securityHeaders.js
  frontend/
  ml/                      train_dns.py, train_network.py, predict scripts, dga_data.csv
text-analyzer/
  backend/                 textAnalyzer.js
  frontend/
  ml/                      threat_model.py, predict_text.py, threat datasets and split files
Email-analyzer/
  backend/                 emailAnalyzer.js
  frontend/
  ml/                      train_email.py, predict_email.py, spam.csv
uploads/                   runtime uploads, created at startup, gitignored
```

## API

| Method | Endpoint | Purpose |
| --- | --- | --- |
| POST | `/api/url/analyze` | Full URL analysis (rules, ML, Gemini) |
| POST | `/api/url/predict` | Model-only URL prediction |
| POST | `/api/file/analyze` | Upload a file (multipart, field `file`) for header, extension and string analysis |
| POST | `/api/file/predict` | Upload a file for the malware classifier |
| GET | `/api/file/status` | Whether the file model is loaded |
| GET | `/api/ai/status` | Whether Gemini is enabled and available |
| GET | `/api/network/status` | Whether the network models are loaded |
| POST | `/api/network/ip` | IP address analysis |
| POST | `/api/network/predict` | Model-only IP prediction |
| POST | `/api/network/dns` | DNS and DGA analysis |
| POST | `/api/network/predict-dns` | Model-only DNS prediction |
| POST | `/api/network/ssl` | SSL/TLS certificate check |
| POST | `/api/network/headers` | HTTP security header check |
| POST | `/api/text/analyze` | Text analysis (rules, ML, Gemini) |
| POST | `/api/text/predict` | Model-only text prediction |
| GET | `/api/text/status` | Whether the text model is loaded |
| POST | `/api/email/analyze` | Email body analysis (keywords, ML, Gemini) |
| POST | `/api/email/predict` | Model-only email prediction |
| GET | `/api/email/status` | Whether the email model is loaded |

## Notes

- Uploads are capped at 50 MB by multer and deleted from disk after the analysis finishes.
- Trained models (`*.pkl`, `*.joblib`) and the `uploads` folder are gitignored; only the datasets and training scripts are in the repository.
- Model quality depends on the CSVs in each `ml` folder. They are the training data, not a benchmark.
