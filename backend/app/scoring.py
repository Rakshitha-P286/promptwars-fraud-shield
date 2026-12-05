"""Shared scoring thresholds and transparency disclosures."""

from app.schemas import RiskCategory

ENGINE_DISCLOSURE = (
    "Initial multi-signal rule-based engine (not yet Gemini-powered). "
    "Low risk scores do not guarantee that a message or link is safe, "
    "and no external threat-reputation database was queried."
)

MEDIUM_RISK_THRESHOLD = 30
HIGH_RISK_THRESHOLD = 60


def classify_risk_category(risk_score: int) -> RiskCategory:
    """Map a 0-100 risk score to LOW (0-29), MEDIUM (30-59), or HIGH (60-100)."""
    if risk_score >= HIGH_RISK_THRESHOLD:
        return "HIGH"
    if risk_score >= MEDIUM_RISK_THRESHOLD:
        return "MEDIUM"
    return "LOW"
