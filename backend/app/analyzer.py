"""Explainable multi-signal rule-based fraud detection engine (Milestones 2 & 3).

Combines message-level heuristic signals with URL Intelligence Engine findings
without double-counting. Discloses that this is an initial rule-based engine
(not yet Gemini-powered) and avoids claiming certainty.
"""

from dataclasses import dataclass
import re

from app.schemas import (
    AnalyzeMessageRequest,
    AnalyzeMessageResponse,
    AnalyzeUrlRequest,
    AnalyzeUrlResponse,
    DetectedIndicator,
    EngineMetadata,
    RiskCategory,
    SeverityLevel,
)
from app.scoring import (
    ENGINE_DISCLOSURE,
    HIGH_RISK_THRESHOLD,
    MEDIUM_RISK_THRESHOLD,
    classify_risk_category,
)
from app.gemini_service import analyze_with_gemini
from app.config import settings
from app.url_analyzer import (
    analyze_url,
    extract_urls_from_text,
    mask_urls_in_text,
)

MAX_EXTRACTED_URLS = 5
def _map_gemini_findings(gemini_result) -> list[DetectedIndicator]:
    """Convert validated Gemini findings into application indicators."""
    indicators = []

    for index, finding in enumerate(gemini_result.findings):
        severity_text = finding.severity.strip().lower()

        if severity_text in {"critical", "high"}:
            severity = "high"
            points = 12
        elif severity_text == "medium":
            severity = "medium"
            points = 7
        else:
            severity = "low"
            points = 3

        indicators.append(
            DetectedIndicator(
                id=f"gemini_finding_{index + 1}",
                label=finding.category[:100],
                severity=severity,
                points=points,
                evidence=[finding.evidence[:300]],
                explanation=finding.explanation[:500],
                source="gemini",
            )
        )

    return indicators


@dataclass(frozen=True)
class SignalSpec:
    """Definition of an independent heuristic signal category."""

    id: str
    label: str
    severity: SeverityLevel
    base_points: int
    patterns: tuple[str, ...]
    explanation: str


SIGNAL_SPECS: tuple[SignalSpec, ...] = (
    SignalSpec(
        id="otp_pin_request",
        label="OTP / PIN / Credential Solicitation",
        severity="high",
        base_points=32,
        patterns=(
            r"\b(?:share|send|provide|enter|tell|forward|confirm|verify)\b[^.!?\n]{0,35}\b(?:otp|one[- ]time password|pin|mpin|atm pin|cvv|passcode)\b",
            r"\b(?:otp|pin|cvv|mpin)\b[^.!?\n]{0,30}\b(?:with our|to verify|to cancel|to stop|to receive|immediately|agent|officer)\b",
            r"\bverify\b[^.!?\n]{0,25}\b(?:debit card|credit card|card details|aadhaar|pan)\b",
        ),
        explanation=(
            "Legitimate banks and support teams never ask users to share OTPs, "
            "PINs, or CVVs to verify identity or cancel transactions."
        ),
    ),
    SignalSpec(
        id="kyc_threat",
        label="KYC / Compliance Update Lure",
        severity="high",
        base_points=24,
        patterns=(
            r"\b(?:kyc|re-?kyc|e-?kyc)\b[^.!?\n]{0,40}\b(?:pending|expired|incomplete|update|verify|suspended|blocked|mandatory|required)\b",
            r"\b(?:update|verify|link)\b[^.!?\n]{0,35}\b(?:kyc|pan|aadhaar|aadhar)\b",
            r"\bkyc\s+(?:verification|update|expired|alert)\b",
        ),
        explanation=(
            "Fraudsters frequently fabricate urgent KYC or PAN/Aadhaar "
            "expiry warnings to trick recipients into opening phishing links."
        ),
    ),
    SignalSpec(
        id="urgency_suspension",
        label="Urgency, Suspension, or Coercion Pressure",
        severity="high",
        base_points=24,
        patterns=(
            r"\b(?:account|card|upi|wallet|sim|number)\b[^.!?\n]{0,35}\b(?:suspended|blocked|frozen|deactivated|closed|terminated|restricted)\b",
            r"\b(?:within\s+\d+\s*(?:hours?|hrs?|minutes?|mins?)|immediately|urgent(?:ly)?|final\s+notice|last\s+warning|act\s+now|today\s+only)\b",
            r"\b(?:digital\s+arrest|arrest\s+warrant|legal\s+action|fir\s+registered|non[- ]bailable|stay\s+on\s+(?:video\s+call|skype)|do\s+not\s+inform(?:\s+anyone|\s+family)?)\b",
        ),
        explanation=(
            "Artificial deadlines, account-freeze threats, and secrecy/arrest "
            "intimidation are used to force quick action before verification."
        ),
    ),
    SignalSpec(
        id="authority_impersonation",
        label="Bank / Government / Brand Impersonation Cue",
        severity="medium",
        base_points=18,
        patterns=(
            r"\b(?:cbi|enforcement\s+directorate|ed\s+dept|narcotics\s+(?:dept|bureau|control)|cyber\s*crime(?:\s+police|\s+cell)?|customs\s+(?:department|dept|officer)|trai|income\s+tax\s+dept)\b",
            r"\b(?:rbi|reserve\s+bank|sbi|hdfc|icici|axis\s+bank|india\s+post)\b[^.!?\n]{0,40}\b(?:officer|desk|alert|notice|kyc|verification|department|suspended|blocked)\b",
            r"\b(?:verification\s+officer|bank\s+representative|nodal\s+officer)\b",
        ),
        explanation=(
            "Scammers often impersonate banks, regulators, or law enforcement "
            "to borrow authority and intimidate targets."
        ),
    ),
    SignalSpec(
        id="payment_upi_request",
        label="Payment, Fee, or UPI Transfer Demand",
        severity="high",
        base_points=25,
        patterns=(
            r"\b(?:pay|transfer|send|deposit|remit)\b[^.!?\n]{0,40}\b(?:rs\.?|inr|₹|\$|fee|deposit|charge|fine|duty|penalty|amount)\b",
            r"\b(?:registration\s+fee|processing\s+fee|redelivery\s+fee|customs\s+(?:duty|fee|clearance)|verification\s+deposit|refundable\s+fee|security\s+deposit)\b",
            r"\b[a-z0-9._-]{2,}@(?:okaxis|okicici|okhdfcbank|oksbi|ybl|ibl|axl|paytm|upi)\b",
            r"\b(?:scan\s+(?:the\s+)?qr|accept\s+collect\s+request|approve\s+upi\s+request)\b",
        ),
        explanation=(
            "Requests to pay upfront fees, transfer verification deposits, or "
            "approve UPI/QR requests to claim parcels, jobs, or refunds are major fraud indicators."
        ),
    ),
    SignalSpec(
        id="job_courier_scam",
        label="Job / Task or Courier Parcel Lure",
        severity="medium",
        base_points=22,
        patterns=(
            r"\b(?:part[- ]time\s+job|work\s+from\s+home|earn\s+(?:rs\.?|inr|₹)?\s*\d[\d,]*\s*(?:to|-)\s*(?:rs\.?|inr|₹)?\s*\d[\d,]*\s*(?:daily|per\s+day)|liking\s+(?:youtube|instagram)\s+videos|prepaid\s+task|telegram\s+(?:task|hr))\b",
            r"\b(?:parcel|package|consignment|shipment)\b[^.!?\n]{0,45}\b(?:held|seized|customs|incomplete\s+address|undelivered|redelivery|illegal\s+(?:items?|drugs?|passport))\b",
        ),
        explanation=(
            "Unsolicited high-pay task jobs and customs/undelivered parcel "
            "alerts are widespread lures used to extract fees or personal data."
        ),
    ),
)

BENIGN_BANK_TXN_PATTERNS = (
    r"\b(?:debited|credited)\s+(?:from|to|by)\s+(?:a/c|acct|account)\s*(?:no\.?)?\s*(?:x{2,}\d{2,6}|\*{2,}\d{2,6})\b",
    r"\b(?:avl|available)\s+bal(?:ance)?\s*[:\-]?\s*(?:rs\.?|inr|₹)\s*[\d,.]+\b",
    r"\b(?:never|do\s+not|don't)\s+share\s+(?:your\s+)?(?:otp|pin|cvv|mpin)\b",
)

SEVERITY_RANK = {"low": 1, "medium": 2, "high": 3}


def _dedupe_preserve_order(items: list[str]) -> list[str]:
    seen: set[str] = set()
    result: list[str] = []
    for item in items:
        normalized = item.strip()
        key = normalized.lower()
        if normalized and key not in seen:
            seen.add(key)
            result.append(normalized)
    return result


def _match_signal(spec: SignalSpec, text: str) -> DetectedIndicator | None:
    """Evaluate one independent signal specification against message text."""
    matches: list[str] = []
    for pattern in spec.patterns:
        for match in re.finditer(pattern, text, re.IGNORECASE):
            snippet = match.group(0).strip()
            if snippet:
                matches.append(snippet)

    deduped = _dedupe_preserve_order(matches)
    if not deduped:
        return None

    return DetectedIndicator(
        id=spec.id,
        label=spec.label,
        severity=spec.severity,
        points=spec.base_points,
        evidence=deduped[:5],
        explanation=spec.explanation,
        source="message",
    )


def _merge_url_heuristics(url_analyses: list[AnalyzeUrlResponse]) -> list[DetectedIndicator]:
    """Deduplicate URL heuristic signals across extracted URLs to prevent double-counting."""
    by_id: dict[str, DetectedIndicator] = {}
    for analysis in url_analyses:
        for item in analysis.suspicious_heuristics:
            existing = by_id.get(item.id)
            if existing is None:
                by_id[item.id] = item.model_copy(deep=True)
            else:
                merged_evidence = _dedupe_preserve_order(
                    existing.evidence + item.evidence
                )
                higher_severity = (
                    item.severity
                    if SEVERITY_RANK[item.severity] > SEVERITY_RANK[existing.severity]
                    else existing.severity
                )
                by_id[item.id] = DetectedIndicator(
                    id=existing.id,
                    label=existing.label,
                    severity=higher_severity,
                    points=max(existing.points, item.points),
                    evidence=merged_evidence[:5],
                    explanation=existing.explanation,
                    source="url",
                )
    return list(by_id.values())


def _infer_scam_type(
    indicator_ids: set[str],
    risk_category: RiskCategory,
    combined_text: str,
) -> str:
    """Determine the most descriptive scam pattern from combined signals."""
    if risk_category == "LOW" and len(indicator_ids) <= 1:
        return "No Multi-Signal Scam Pattern Detected"

    lowered = combined_text.lower()
    has_arrest_coercion = any(
        term in lowered
        for term in (
            "digital arrest",
            "arrest warrant",
            "cbi",
            "narcotics",
            "cyber crime",
            "enforcement directorate",
            "fir registered",
        )
    )

    if (
        has_arrest_coercion
        and "authority_impersonation" in indicator_ids
        and ("urgency_suspension" in indicator_ids or "payment_upi_request" in indicator_ids)
    ):
        return "Digital Arrest / Authority Impersonation Scam"

    if "otp_pin_request" in indicator_ids:
        return "OTP / Credential Harvesting Scam"

    if "kyc_threat" in indicator_ids:
        return "Bank KYC & Account Suspension Phishing"

    if "job_courier_scam" in indicator_ids:
        if any(term in lowered for term in ("parcel", "package", "courier", "india post", "redelivery", "consignment")):
            return "Fake Courier / Customs Fee Scam"
        return "Fraudulent Job / Task Scam"

    if "payment_upi_request" in indicator_ids:
        return "Payment / UPI Fraud Request"

    url_risk_ids = {
        "ip_address_url",
        "url_shortener",
        "deceptive_subdomain",
        "lookalike_domain",
        "suspicious_encoding",
        "suspicious_tld",
        "unsafe_url_scheme",
    }
    if indicator_ids & url_risk_ids and (
        "urgency_suspension" in indicator_ids
        or "authority_impersonation" in indicator_ids
        or len(indicator_ids & url_risk_ids) >= 2
    ):
        return "Phishing & Suspicious Link Lure"

    return "Suspicious Multi-Signal Lure"


def _build_recommended_actions(
    indicator_ids: set[str],
    risk_category: RiskCategory,
    channel: str,
    has_urls: bool,
) -> list[str]:
    """Generate actionable, non-presumptuous safety recommendations."""
    if risk_category == "LOW":
        return [
            "No multi-signal scam pattern was triggered by the initial rules, but this does not guarantee the message or any link is safe.",
            "If this message references a financial account or delivery, verify it directly inside the official mobile app or website.",
            "Never share OTPs, PINs, or passwords with anyone, even if they claim to be support staff.",
        ]

    actions: list[str] = [
        "Do not reply, call back phone numbers provided in the message, or click any embedded links.",
    ]

    if "otp_pin_request" in indicator_ids:
        actions.append(
            "Do not share any OTP, ATM PIN, MPIN, or CVV. Legitimate banks never request these codes to cancel or verify transactions."
        )
    if "payment_upi_request" in indicator_ids:
        actions.append(
            "Do not send money, pay upfront fees, scan QR codes, or approve UPI collect requests—UPI PIN entry always debits your account."
        )
    if "kyc_threat" in indicator_ids or "authority_impersonation" in indicator_ids:
        actions.append(
            "Verify account or legal notices independently using official helplines (such as the number on the back of your bank card or official .gov/.bank domains). Indian law enforcement does not conduct 'digital arrests' over video calls."
        )
    if "job_courier_scam" in indicator_ids:
        actions.append(
            "Check shipment tracking only on the courier's official website, and avoid jobs that require registration fees or Telegram prepaid tasks."
        )
    if has_urls or indicator_ids & {
        "ip_address_url",
        "url_shortener",
        "deceptive_subdomain",
        "lookalike_domain",
        "suspicious_encoding",
        "suspicious_tld",
    }:
        actions.append(
            "Avoid opening shortened, IP-based, or lookalike URLs; navigate manually to the official domain instead."
        )

    actions.append(
        f"Block and report the sender within your {channel.upper()} app, and report suspected cyber fraud at cybercrime.gov.in or helpline 1930 (India) / your local authorities."
    )
    return actions


def _build_explanation(
    indicators: list[DetectedIndicator],
    scam_type: str,
    risk_category: RiskCategory,
    single_signal_capped: bool,
    benign_context_hits: int,
    extracted_url_count: int,
) -> str:
    """Create a plain-language summary explaining combined signal reasoning."""
    if not indicators:
        base = (
            "None of the initial rule-based fraud indicators (OTP solicitation, KYC threats, "
            "urgency coercion, payment demands, impersonation, or suspicious URL patterns) matched this content."
        )
        if extracted_url_count > 0:
            base += f" Extracted {extracted_url_count} link(s) and found no structural URL flags."
        if benign_context_hits > 0:
            base += " The wording resembles a routine transaction alert with masked account details or standard security reminders."
        return (
            f"{base} Because this is an initial rule-based engine (not yet Gemini-powered), "
            "a low score does not guarantee safety—always verify unexpected requests via official channels."
        )

    labels = ", ".join(ind.label for ind in indicators)
    if single_signal_capped:
        return (
            f"Only one isolated message indicator was detected ({labels}). Per multi-signal detection rules, "
            "a single keyword or cue is not enough to classify a message as high risk, so the score "
            "remains capped in the LOW band. Review the context carefully before trusting the message."
        )

    return (
        f"This message combines {len(indicators)} independent risk signals ({labels}), "
        f"which strongly aligns with patterns seen in {scam_type}. "
        f"Risk is assessed as {risk_category} by the initial rule-based engine (not yet Gemini-powered); "
        "treat these findings as risk indicators rather than automated certainty and verify independently."
    )


def _build_combined_summary(
    extracted_urls: list[str],
    message_indicators: list[DetectedIndicator],
    url_indicators: list[DetectedIndicator],
    
    url_analyses: list[AnalyzeUrlResponse],
) -> str | None:
    """Summarize how message text and extracted URL analyses were combined without double-counting."""
    if not extracted_urls:
        return None

    highest_url = max((u.risk_score for u in url_analyses), default=0)
    return (
        f"Extracted {len(extracted_urls)} URL(s) and combined {len(message_indicators)} "
        f"message-text signal(s) with {len(url_indicators)} deduplicated URL heuristic(s) "
        f"(highest individual URL score: {highest_url}/100). URL text was masked during message "
        "pattern matching so URL indicators are never double-counted."
    )


def analyze_message(payload: AnalyzeMessageRequest) -> AnalyzeMessageResponse:
    """Run multi-signal message inspection integrated with URL Intelligence analysis."""
    sections = [payload.message]
    if payload.subject:
        sections.append(f"Subject: {payload.subject}")
    if payload.sender:
        sections.append(f"Sender: {payload.sender}")
    combined_text = "\n".join(sections)

    # 1. Extract URLs and mask them before running message-text signal rules.
    extracted_urls = extract_urls_from_text(combined_text)[:MAX_EXTRACTED_URLS]
    masked_text = mask_urls_in_text(combined_text, extracted_urls) if extracted_urls else combined_text

    message_indicators: list[DetectedIndicator] = []
    for spec in SIGNAL_SPECS:
        matched = _match_signal(spec, masked_text)
        if matched is not None:
            message_indicators.append(matched)
    # 2. Run optional Gemini semantic analysis on message text only.
    gemini_indicators: list[DetectedIndicator] = []
    gemini_status = "not_requested"
    gemini_result = None

    if payload.include_gemini:
        if not settings.gemini_configured:
            gemini_status = "not_configured"
        else:
            # Mask URLs before sending text to Gemini.
            message_urls = extract_urls_from_text(payload.message)
            gemini_safe_text = (
                mask_urls_in_text(payload.message, message_urls)
                if message_urls
                else payload.message
            )

            gemini_result = analyze_with_gemini(gemini_safe_text)

            if gemini_result is None:
                gemini_status = "unavailable"
            else:
                gemini_status = "used"
                gemini_indicators = _map_gemini_findings(gemini_result)
    # 2. Analyze extracted URLs with the URL Intelligence Engine and deduplicate across URLs.
    url_analyses: list[AnalyzeUrlResponse] = [
        analyze_url(
            AnalyzeUrlRequest(
                url=url,
                check_redirects=payload.check_redirects,
            )
        )
        for url in extracted_urls
    ]
    url_indicators = _merge_url_heuristics(url_analyses)

    indicators = message_indicators + url_indicators + gemini_indicators

    benign_hits = sum(
        1
        for pattern in BENIGN_BANK_TXN_PATTERNS
        if re.search(pattern, masked_text, re.IGNORECASE)
    )

        # 3. Calculate the original rule-based score first.
    rule_signal_count = len(message_indicators) + len(url_indicators)
    rule_raw_score = sum(
        ind.points for ind in message_indicators + url_indicators
    )

    single_signal_capped = False

    if rule_signal_count == 0:
        rule_score = 0
    elif rule_signal_count == 1 and len(url_indicators) == 0:
        rule_score = min(rule_raw_score, 24)
        single_signal_capped = True
    else:
        synergy_bonus = min((rule_signal_count - 1) * 8, 24)
        rule_score = min(rule_raw_score + synergy_bonus, 98)

    if url_analyses:
        max_url_score = max(u.risk_score for u in url_analyses)
        rule_score = max(rule_score, max_url_score)

    if (
        benign_hits >= 2
        and rule_signal_count <= 1
        and not url_indicators
    ):
        rule_score = max(0, rule_score - 10)

    # 4. Gemini can add limited supporting points, never subtract points.
    gemini_bonus = 0

    if gemini_result is not None and gemini_result.suspicious:
        if gemini_indicators:
            gemini_bonus = min(
                sum(ind.points for ind in gemini_indicators),
                20,
            )

    risk_score = min(100, rule_score + gemini_bonus)

    # Keep the existing single-rule-signal explanation accurate.
    signal_count = len(indicators)
    risk_category = classify_risk_category(risk_score)
    indicator_ids = {ind.id for ind in indicators}
    scam_type = _infer_scam_type(indicator_ids, risk_category, combined_text)

    suspicious_phrases = _dedupe_preserve_order(
        [phrase for ind in indicators for phrase in ind.evidence]
    )

    explanation = _build_explanation(
        indicators=indicators,
        scam_type=scam_type,
        risk_category=risk_category,
        single_signal_capped=single_signal_capped,
        benign_context_hits=benign_hits,
        extracted_url_count=len(extracted_urls),
    )
    recommended_actions = _build_recommended_actions(
        indicator_ids=indicator_ids,
        risk_category=risk_category,
        channel=payload.channel,
        has_urls=bool(extracted_urls),
    )

    return AnalyzeMessageResponse(
        channel=payload.channel,
        risk_score=risk_score,
        risk_category=risk_category,
        scam_type=scam_type,
        signal_count=signal_count,
        detected_indicators=indicators,
        suspicious_phrases=suspicious_phrases,
        extracted_urls=extracted_urls,
        url_analyses=url_analyses,
        combined_summary=_build_combined_summary(
            extracted_urls=extracted_urls,
            message_indicators=message_indicators,
            url_indicators=url_indicators,
            url_analyses=url_analyses,
        ),
        explanation=explanation,
        recommended_safe_actions=recommended_actions,
                engine=EngineMetadata(
            mode="hybrid" if gemini_status == "used" else "rule-based",
            version="0.3.0" if gemini_status == "used" else "0.2.0",
            gemini_powered=gemini_status == "used",
            gemini_status=gemini_status,
            disclosure=(
                "This result combines rule-based fraud indicators with "
                "Gemini semantic analysis. Findings are risk signals, "
                "not proof of fraud."
                if gemini_status == "used"
                else ENGINE_DISCLOSURE
            ),
        ),
    )
