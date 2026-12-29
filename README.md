# FRAUD SHIELD AI

FRAUD SHIELD AI is a hackathon-originated web application prototype for inspecting suspicious messages and URLs. It combines explainable rule-based indicators, structured risk scoring, and optional Google Gemini semantic analysis for message inspection.

> **Safety and accuracy note:** This tool produces heuristic risk signals, not a definitive fraud verdict. A low score does not prove that a message, sender, website, or transaction is safe. Do not share passwords, OTPs, PINs, CVVs, or sensitive personal information with untrusted parties. Verify requests independently through official channels.

## Current capabilities

### 1. Message scanner

- Accepts SMS, WhatsApp, and email message text, with optional sender and email subject fields.
- Detects multiple explainable indicators such as credential/OTP solicitation, KYC lures, urgency or suspension threats, authority impersonation, payment demands, job/task lures, and related patterns.
- Can extract URLs from messages and optionally inspect them with the URL analysis engine.
- Optionally requests Gemini semantic findings when the user enables that option and a Gemini API key is configured.
- Returns structured indicators, evidence, explanations, risk category, score, and engine metadata.
- Uses rule-based analysis as the baseline and fallback when Gemini is not configured or unavailable.

### 2. URL intelligence scanner

- Inspects URL structure, host and domain patterns, suspicious TLDs, lookalike/brand impersonation signals, deceptive subdomains, credential-related paths, encoded or obfuscated hosts, and other heuristics.
- Can inspect redirect behavior using bounded, timeout-limited, SSRF-guarded network checks.
- Does not execute page scripts or download target files.
- Reports observed evidence and limitations; it does not certify that a URL is safe.

### 3. Risk transparency

- Presents detected indicators and supporting evidence rather than only a single score.
- Distinguishes rule-based signals from Gemini-generated findings in the response metadata.
- Uses thresholds and scoring rules defined in the backend; scores are heuristic prioritization aids, not calibrated probabilities of fraud.

## Technology

| Layer | Technologies |
|---|---|
| Frontend | React 19, Vite |
| Styling | Tailwind CSS 4 |
| Backend API | Python 3.11+, FastAPI, Uvicorn |
| Validation | Pydantic schemas |
| Optional semantic analysis | Google GenAI SDK / Gemini |
| Tests | pytest |

## Repository structure

```text
.
├── backend/
│   ├── app/
│   │   ├── analyzer.py       # Message indicators and scoring inputs
│   │   ├── url_analyzer.py   # URL parsing, heuristics and guarded redirects
│   │   ├── gemini_service.py # Optional Gemini integration
│   │   ├── scoring.py        # Risk categories and thresholds
│   │   ├── schemas.py        # Request/response models
│   │   ├── config.py         # Environment configuration
│   │   └── main.py           # FastAPI routes
│   ├── tests/
│   │     ├── test_analyze.py
│   │   └── test_url_analyzer.py
│   └── requirements.txt
└── frontend/
    ├── src/
    │   ├── components/
    │   │   ├── MessageScanner.jsx
    │   │   ├── UrlScanner.jsx
    │   │   └── RiskMeterBar.jsx
    │   ├── data/             # Demonstration message and URL samples
    │   └── App.jsx
    └── package.json
```

## Run locally

Prerequisites:
- Python 3.11 or newer
- Node.js 20 or newer and npm

### 1. Configure the backend

From the repository root:

```powershell
cd backend
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
```

On macOS/Linux, activate with:

```bash
source .venv/bin/activate
```

The backend reads environment variables from a root `.env` file or `backend/.env`. Create one locally if needed:

```env
APP_ENV=development
BACKEND_HOST=127.0.0.1
BACKEND_PORT=8000
CORS_ORIGINS=http://localhost:5173,http://127.0.0.1:5173
GEMINI_API_KEY=
```

Gemini is optional. Leave `GEMINI_API_KEY` empty to use rule-based message analysis only. Never commit real API keys or `.env` files.

Start the API:

```powershell
uvicorn app.main:app --reload --host 127.0.0.1 --port 8000
```

Useful endpoints:
- Health: `GET http://127.0.0.1:8000/api/health`
- Message analysis: `POST http://127.0.0.1:8000/api/analyze`
- URL analysis: `POST http://127.0.0.1:8000/api/analyze-url`
- Interactive API documentation: `http://127.0.0.1:8000/docs`

### 2. Configure the frontend

Open a second terminal from the repository root:

```powershell
cd frontend
npm install
npm run dev
```

Vite normally serves the app at `http://localhost:5173`.

The frontend reads `VITE_API_BASE_URL`; its local fallback is `http://localhost:8000`. For a deployed frontend, set this variable to the backend origin (without an additional `/api` suffix).

## Run tests

From the repository root:

```powershell
cd backend
python -m pytest
```

The test suite includes message-analysis and URL-analysis tests. Run tests after changing scoring rules, URL parsing, redirect handling, or response schemas. This README does not claim a test run was performed as part of this documentation update.

## API request examples

### Message analysis

```http
POST /api/analyze
Content-Type: application/json
```

```json
{
  "channel": "sms",
  "message": "Your account will be suspended. Verify your KYC immediately.",
  "sender": null,
  "subject": null,
  "check_redirects": false,
  "include_gemini": false
}
```

### URL analysis

```http
POST /api/analyze-url
Content-Type: application/json
```

```json
{
  "url": "https://example.com",
  "check_redirects": true
}
```

Refer to the Pydantic request and response models in `backend/app/schemas.py` for the complete API contract.

## Configuration

| Variable | Purpose |
|---|---|
| `APP_ENV` | Runtime environment label |
| `BACKEND_HOST` | Configured backend host |
| `BACKEND_PORT` | Configured backend port |
| `CORS_ORIGINS` | Comma-separated frontend origins |
| `GEMINI_API_KEY` | Optional Gemini API key |
| `VITE_API_BASE_URL` | Frontend backend origin; defaults to localhost port 8000 |

## Important limitations

- Detection is based on heuristics and optional LLM analysis; false positives and false negatives are possible.
- Risk scores are not probabilities, and the tool cannot confirm that a message or URL is fraudulent or legitimate.
- Gemini findings may be unavailable, incomplete, or incorrect. Rule-based results remain the fallback.
- If Gemini is enabled, submitted message content is sent to Google's Gemini service for analysis. Do not submit private messages or personal data unless you have permission and understand the provider's data handling.
- URL redirect inspection makes network requests to the submitted URL. The backend applies safety checks and limits, but URL analysis is not a guarantee of safety.
- The tool does not block messages, remove malware, recover funds, contact banks, or report scams on the user's behalf.

## Contributing

Contributions are welcome. For detection changes, include representative benign and suspicious test cases, explain why a signal is useful, and consider false-positive behavior. For URL-analysis changes, preserve SSRF protections and bounded network behavior.

## License

No license file was present in the repository when this README was updated. Unless a license is added, standard copyright applies and reuse permissions are not explicitly granted.
