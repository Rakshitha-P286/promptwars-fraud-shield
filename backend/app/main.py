"""FastAPI entrypoint for FRAUD SHIELD AI."""

from datetime import datetime, timezone
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from app.analyzer import analyze_message
from app.config import settings
from app.schemas import (
    AnalyzeMessageRequest,
    AnalyzeMessageResponse,
    AnalyzeUrlRequest,
    AnalyzeUrlResponse,
)
from app.url_analyzer import analyze_url

app = FastAPI(
    title=f"{settings.app_name} API",
    version=settings.app_version,
    description="Backend API for FRAUD SHIELD AI.",
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.cors_origins,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


@app.get("/")
async def root() -> dict[str, str]:
    """Return basic API metadata."""
    return {
        "service": settings.app_name,
        "version": settings.app_version,
        "health": "/api/health",
    }


@app.get("/api/health")
async def health_check() -> dict[str, str | bool]:
    """Return service health status without exposing secret credentials."""
    return {
        "status": "ok",
        "service": settings.app_name,
        "version": settings.app_version,
        "environment": settings.app_env,
        "gemini_configured": settings.gemini_configured,
        "timestamp": datetime.now(timezone.utc).isoformat(),
    }


@app.post("/api/analyze", response_model=AnalyzeMessageResponse)
async def analyze_message_endpoint(
    payload: AnalyzeMessageRequest,
) -> AnalyzeMessageResponse:
    """Analyze an SMS, WhatsApp, or email message for multi-signal fraud indicators."""
    return analyze_message(payload)


@app.post("/api/analyze-url", response_model=AnalyzeUrlResponse)
async def analyze_url_endpoint(
    payload: AnalyzeUrlRequest,
) -> AnalyzeUrlResponse:
    """Analyze a URL structurally and heuristically with SSRF-guarded redirect checks."""
    return analyze_url(payload)
