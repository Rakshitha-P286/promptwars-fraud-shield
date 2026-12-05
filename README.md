# FRAUD SHIELD AI

AI-powered cybersecurity solution for detecting and preventing digital fraud and scams, built for the **PromptWars x Quad AI Hackathon**.

## Tech Stack

- **Frontend:** React + Vite + Tailwind CSS
- **Backend:** Python 3.11 + FastAPI + Uvicorn
- **AI Layer:** Google Gemini API (configured via environment variables; detection engine coming in the next milestone)

## Project Structure

```text
promptwars-fraud-shield/
  frontend/           # React + Vite + Tailwind CSS client
  backend/            # Python 3.11 + FastAPI server
  .gitignore
  .env.example
  README.md
```

## Prerequisites

- **Python 3.11**
- **Node.js 20+** and **npm**

## Environment Setup

1. Copy `.env.example` to `.env` in the repository root:

   ```powershell
   Copy-Item .env.example .env
   ```

2. Update `GEMINI_API_KEY` in `.env` with your Google Gemini API key. Never commit `.env` or hardcode API keys in source files.

## Installation & Startup

### 1. Backend (FastAPI)

From the repository root:

```powershell
cd backend
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
uvicorn app.main:app --reload --host 127.0.0.1 --port 8000
```

- Health check endpoint: `GET http://127.0.0.1:8000/api/health`
- Interactive API docs: `http://127.0.0.1:8000/docs`

### 2. Frontend (React + Vite)

In a separate terminal from the repository root:

```powershell
cd frontend
npm install
npm run dev
```

- Frontend URL: `http://localhost:5173`

## Verification

With both servers running:
1. Open `http://localhost:5173` in your browser.
2. Confirm the **System Telemetry** card reports **API Connected** from `GET http://localhost:8000/api/health`.
