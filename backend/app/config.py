"""Application configuration loaded from environment variables."""

from dataclasses import dataclass
import os
from pathlib import Path
from dotenv import load_dotenv

BASE_DIR = Path(__file__).resolve().parents[2]
BACKEND_DIR = Path(__file__).resolve().parents[1]

# Load root .env first, then optional backend/.env without overriding process env.
load_dotenv(BASE_DIR / ".env", override=False)
load_dotenv(BACKEND_DIR / ".env", override=False)


def _parse_cors_origins(raw_origins: str) -> list[str]:
    """Parse a comma-separated CORS origins string into a clean list."""
    return [origin.strip() for origin in raw_origins.split(",") if origin.strip()]


@dataclass(frozen=True)
class Settings:
    """Runtime settings for the FRAUD SHIELD AI backend."""

    app_name: str
    app_version: str
    app_env: str
    backend_host: str
    backend_port: int
    cors_origins: list[str]
    gemini_api_key: str

    @property
    def gemini_configured(self) -> bool:
        """Return whether a non-placeholder Gemini API key is configured."""
        return bool(
            self.gemini_api_key
            and self.gemini_api_key != "your_gemini_api_key_here"
        )


def get_settings() -> Settings:
    """Build settings from current environment variables."""
    default_origins = "http://localhost:5173,http://127.0.0.1:5173"
    return Settings(
        app_name="FRAUD SHIELD AI",
        app_version="0.1.0",
        app_env=os.getenv("APP_ENV", "development"),
        backend_host=os.getenv("BACKEND_HOST", "127.0.0.1"),
        backend_port=int(os.getenv("BACKEND_PORT", "8000")),
        cors_origins=_parse_cors_origins(os.getenv("CORS_ORIGINS", default_origins)),
        gemini_api_key=os.getenv("GEMINI_API_KEY", ""),
    )


settings = get_settings()
