"""Pydantic request and response schemas for message and URL analysis."""

from typing import Literal
from pydantic import BaseModel, Field, field_validator


ChannelType = Literal["sms", "whatsapp", "email"]
RiskCategory = Literal["LOW", "MEDIUM", "HIGH"]
SeverityLevel = Literal["low", "medium", "high"]


class AnalyzeMessageRequest(BaseModel):
    """Input payload for POST /api/analyze."""
    include_gemini: bool = Field(
    default=False,
    description="Enable additional Gemini semantic analysis when requested.",
    )
    channel: ChannelType = Field(
        default="sms",
        description="Origin channel of the message (sms, whatsapp, or email).",
    )
    message: str = Field(
        ...,
        min_length=1,
        max_length=10000,
        description="Raw text content of the message to inspect.",
    )
    sender: str | None = Field(
        default=None,
        max_length=255,
        description="Optional sender phone number, display name, or email address.",
    )
    subject: str | None = Field(
        default=None,
        max_length=255,
        description="Optional subject line (primarily for email messages).",
    )
    check_redirects: bool = Field(
        default=False,
        description="Optionally perform SSRF-safe, timeout-limited redirect checks on extracted URLs.",
    )

    @field_validator("message")
    @classmethod
    def validate_non_empty_message(cls, value: str) -> str:
        cleaned = value.strip()
        if not cleaned:
            raise ValueError("Message content cannot be blank.")
        return cleaned


class AnalyzeUrlRequest(BaseModel):
    """Input payload for POST /api/analyze-url."""

    url: str = Field(
        ...,
        min_length=1,
        max_length=2048,
        description="URL submitted for structural and heuristic inspection.",
    )
    check_redirects: bool = Field(
        default=True,
        description="Perform controlled, timeout-limited, SSRF-guarded HTTP redirect checks.",
    )

    @field_validator("url")
    @classmethod
    def validate_non_empty_url(cls, value: str) -> str:
        cleaned = value.strip()
        if not cleaned:
            raise ValueError("URL cannot be blank.")
        if any(ch.isspace() for ch in cleaned):
            raise ValueError("URL cannot contain whitespace.")
        return cleaned


class DetectedIndicator(BaseModel):
    """Individual fraud or URL risk signal triggered during inspection."""

    id: str
    label: str
    severity: SeverityLevel
    points: int = Field(..., ge=0, le=100)
    evidence: list[str]
    explanation: str
    source: Literal["message", "url", "gemini"] = "message"


class EngineMetadata(BaseModel):
    """Transparency metadata about the active detection engine."""

    mode: str
    version: str
    gemini_powered: bool
    gemini_status: Literal[
        "used",
        "unavailable",
        "not_requested",
        "not_configured",
    ] = "not_requested"
    disclosure: str


class RedirectHop(BaseModel):
    """Observed HTTP redirect hop during controlled inspection."""

    hop: int
    status_code: int
    from_url: str
    to_url: str


class RedirectAnalysis(BaseModel):
    """Controlled redirect check status and observations."""

    checked: bool
    status: str
    hop_count: int = 0
    final_url: str | None = None
    hops: list[RedirectHop] = Field(default_factory=list)
    note: str


class UrlObservedEvidence(BaseModel):
    """Factual structural attributes parsed directly from the submitted URL."""

    submitted_url: str
    normalized_url: str
    scheme: str
    hostname: str
    port: int | None = None
    subdomain: str | None = None
    registrable_domain: str
    tld: str
    path: str
    query_keys: list[str] = Field(default_factory=list)
    is_https: bool
    is_ip_address: bool
    is_punycode: bool
    has_userinfo: bool
    is_official_known_domain: bool
    redirect_analysis: RedirectAnalysis


class AnalyzeUrlResponse(BaseModel):
    """Structured URL intelligence analysis returned by POST /api/analyze-url."""

    risk_score: int = Field(..., ge=0, le=100)
    risk_category: RiskCategory
    verdict_label: str
    observed_evidence: UrlObservedEvidence
    suspicious_heuristics: list[DetectedIndicator]
    explanation: str
    recommended_safe_actions: list[str]
    engine: EngineMetadata


class AnalyzeMessageResponse(BaseModel):
    """Structured fraud risk analysis returned by POST /api/analyze."""

    channel: ChannelType
    risk_score: int = Field(..., ge=0, le=100)
    risk_category: RiskCategory
    scam_type: str
    signal_count: int = Field(..., ge=0)
    detected_indicators: list[DetectedIndicator]
    suspicious_phrases: list[str]
    extracted_urls: list[str] = Field(default_factory=list)
    url_analyses: list[AnalyzeUrlResponse] = Field(default_factory=list)
    combined_summary: str | None = None
    explanation: str
    recommended_safe_actions: list[str]
    engine: EngineMetadata
