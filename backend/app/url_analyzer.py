"""URL Intelligence Engine for FRAUD SHIELD AI (Milestone 3).

Performs structural parsing, multi-signal heuristic analysis, and optional
SSRF-guarded, timeout-limited redirect inspection. Never executes scripts,
never downloads files, and never claims a URL is safe solely from low heuristics.
"""

from dataclasses import dataclass
import http.client
import ipaddress
import re
import socket
import ssl
from urllib.parse import parse_qs, unquote, urljoin, urlparse

from app.schemas import (
    AnalyzeUrlRequest,
    AnalyzeUrlResponse,
    DetectedIndicator,
    EngineMetadata,
    RedirectAnalysis,
    RedirectHop,
    UrlObservedEvidence,
)
from app.scoring import ENGINE_DISCLOSURE, classify_risk_category

SHORTENER_DOMAINS = {
    "bit.ly",
    "tinyurl.com",
    "t.co",
    "rb.gy",
    "goo.gl",
    "ow.ly",
    "is.gd",
    "cutt.ly",
    "shorturl.at",
    "rebrand.ly",
    "tiny.cc",
    "lnkd.in",
    "buff.ly",
    "v.gd",
    "clck.ru",
    "surl.li",
}

SUSPICIOUS_TLDS = {
    ".xyz",
    ".top",
    ".click",
    ".tk",
    ".ml",
    ".ga",
    ".cf",
    ".gq",
    ".work",
    ".buzz",
    ".loan",
    ".vip",
    ".icu",
    ".rest",
    ".cfd",
    ".sbs",
}

MULTIPART_SUFFIXES = {
    "co.in",
    "gov.in",
    "org.in",
    "nic.in",
    "ac.in",
    "net.in",
    "co.uk",
    "org.uk",
    "gov.uk",
    "com.au",
    "net.au",
    "org.au",
}

OFFICIAL_BRAND_DOMAINS = {
    "sbi.co.in",
    "onlinesbi.sbi",
    "hdfcbank.com",
    "icicibank.com",
    "axisbank.com",
    "kotak.com",
    "rbi.org.in",
    "incometax.gov.in",
    "indiapost.gov.in",
    "uidai.gov.in",
    "irctc.co.in",
    "fedex.com",
    "dhl.com",
    "bluedart.com",
    "paytm.com",
    "phonepe.com",
    "paypal.com",
    "amazon.in",
    "amazon.com",
    "google.com",
    "microsoft.com",
}

PROTECTED_BRAND_TOKENS = (
    "sbi",
    "onlinesbi",
    "hdfcbank",
    "hdfc",
    "icicibank",
    "icici",
    "axisbank",
    "kotak",
    "rbi",
    "indiapost",
    "fedex",
    "dhl",
    "bluedart",
    "paytm",
    "phonepe",
    "paypal",
    "amazon",
    "google",
    "microsoft",
    "incometax",
    "uidai",
    "irctc",
    "cbi",
    "customs",
)

DECEPTIVE_SUBDOMAIN_KEYWORDS = (
    "login",
    "signin",
    "verify",
    "secure",
    "kyc",
    "rekyc",
    "update",
    "account",
    "support",
    "helpdesk",
    "banking",
    "portal",
    "refund",
)

CREDENTIAL_PATH_TOKENS = (
    "/login",
    "/signin",
    "/verify",
    "/kyc",
    "/rekyc",
    "/update-pan",
    "/pan-update",
    "/webscr",
    "/confirm",
    "/billing",
)

DANGEROUS_DOWNLOAD_EXTENSIONS = (
    ".apk",
    ".exe",
    ".bat",
    ".cmd",
    ".scr",
    ".msi",
    ".vbs",
    ".ps1",
    ".zip",
)

OPEN_REDIRECT_PARAM_KEYS = {
    "next",
    "redirect",
    "redirect_uri",
    "redirect_url",
    "url",
    "target",
    "goto",
    "return",
    "return_url",
    "dest",
    "continue",
}

INTERNAL_HOSTNAMES = {
    "localhost",
    "localhost.localdomain",
    "metadata.google.internal",
    "metadata",
}

INTERNAL_HOST_SUFFIXES = (
    ".localhost",
    ".local",
    ".internal",
    ".localdomain",
    ".lan",
    ".home",
    ".corp",
)

# Extract http(s)://..., www...., or bare domain/path URLs without matching emails (user@domain.com)
# or currency/decimal numbers (Rs. 640.00).
EXPLICIT_URL_REGEX = re.compile(
    r"(?<![A-Za-z0-9@._-])(?:https?://[^\s<>\"'()]+|www\.[A-Za-z0-9.-]+\.[A-Za-z]{2,}(?:[^\s<>\"'()]*)?)",
    re.IGNORECASE,
)

BARE_DOMAIN_URL_REGEX = re.compile(
    r"(?<![A-Za-z0-9@._/-])([A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+\.(?:com|in|org|net|co\.in|gov\.in|xyz|top|click|tk|ml|ga|cf|gq|info|ly|gd|cc|icu|vip|work|buzz)(?:/[^\s<>\"'()]*)?)",
    re.IGNORECASE,
)

LEET_TRANS = str.maketrans({
    "0": "o",
    "1": "l",
    "3": "e",
    "4": "a",
    "5": "s",
    "7": "t",
    "@": "a",
})

REDIRECT_STATUS_CODES = {301, 302, 303, 307, 308}
REDIRECT_TIMEOUT_SECONDS = 2.0
MAX_REDIRECT_HOPS = 3


@dataclass(frozen=True)
class SafeTargetCheck:
    """Result of SSRF validation for a candidate URL."""

    allowed: bool
    reason: str
    resolved_ips: tuple[str, ...] = ()


def _dedupe_preserve_order(items: list[str]) -> list[str]:
    seen: set[str] = set()
    result: list[str] = []
    for item in items:
        cleaned = item.strip()
        key = cleaned.lower()
        if cleaned and key not in seen:
            seen.add(key)
            result.append(cleaned)
    return result


def extract_urls_from_text(text: str) -> list[str]:
    """Extract candidate URLs from SMS, WhatsApp, or email message text."""
    found: list[str] = []
    spans: list[tuple[int, int]] = []

    for match in EXPLICIT_URL_REGEX.finditer(text):
        raw = match.group(0).rstrip(".,;:!?)]}>\"'")
        if raw:
            found.append(raw)
            spans.append(match.span())

    for match in BARE_DOMAIN_URL_REGEX.finditer(text):
        start, end = match.span()
        if any(start >= s and end <= e for s, e in spans):
            continue
        raw = match.group(0).rstrip(".,;:!?)]}>\"'")
        if raw:
            found.append(raw)

    return _dedupe_preserve_order(found)


def mask_urls_in_text(text: str, urls: list[str]) -> str:
    """Replace extracted URLs with [URL] so text rules do not double-count URL tokens."""
    masked = text
    for url in sorted(urls, key=len, reverse=True):
        masked = masked.replace(url, " [URL] ")
    return masked


def _normalize_url(raw_url: str) -> tuple[str, str]:
    """Return (submitted_url, normalized_url) ensuring an explicit scheme for parsing."""
    submitted = raw_url.strip()
    if re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", submitted):
        return submitted, submitted
    return submitted, f"http://{submitted}"


def _parse_ip_literal(host: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    """Detect standard IPv4/IPv6 or decimal/hex/octal obfuscated IPv4 hostnames."""
    cleaned = host.strip("[]")
    try:
        return ipaddress.ip_address(cleaned)
    except ValueError:
        pass

    # Detect integer or hex-encoded IPv4 (e.g., 2130706433 or 0x7f000001).
    if re.fullmatch(r"0x[0-9a-f]+", cleaned, re.IGNORECASE):
        try:
            val = int(cleaned, 16)
            if 0 <= val <= 0xFFFFFFFF:
                return ipaddress.IPv4Address(val)
        except ValueError:
            return None
    if re.fullmatch(r"\d{7,10}", cleaned):
        try:
            val = int(cleaned, 10)
            if 0 <= val <= 0xFFFFFFFF:
                return ipaddress.IPv4Address(val)
        except ValueError:
            return None
    return None


def _split_domain(host: str, is_ip: bool) -> tuple[str | None, str, str]:
    """Split a hostname into (subdomain, registrable_domain, tld)."""
    if is_ip or "." not in host:
        return None, host, ""

    parts = [p for p in host.split(".") if p]
    if len(parts) < 2:
        return None, host, ""

    last_two = ".".join(parts[-2:])
    if len(parts) >= 3 and last_two in MULTIPART_SUFFIXES:
        registrable = ".".join(parts[-3:])
        tld = f".{last_two}"
        sub_parts = parts[:-3]
    else:
        registrable = last_two
        tld = f".{parts[-1]}"
        sub_parts = parts[:-2]

    subdomain = ".".join(sub_parts) if sub_parts else None
    return subdomain, registrable, tld


def _edit_distance_one_or_less(a: str, b: str) -> bool:
    """Return True if strings differ by at most 1 insertion, deletion, or substitution."""
    if a == b:
        return True
    if abs(len(a) - len(b)) > 1:
        return False

    if len(a) == len(b):
        diffs = sum(1 for x, y in zip(a, b) if x != y)
        return diffs <= 1

    longer, shorter = (a, b) if len(a) > len(b) else (b, a)
    i = j = diffs = 0
    while i < len(longer) and j < len(shorter):
        if longer[i] != shorter[j]:
            diffs += 1
            if diffs > 1:
                return False
            i += 1
        else:
            i += 1
            j += 1
    return True


def _detect_lookalike_domain(registrable_domain: str, is_official: bool) -> list[str]:
    """Identify brand impersonation, leetspeak, typosquatting, or punycode lookalikes."""
    if is_official or not registrable_domain:
        return []

    findings: list[str] = []
    domain_label = registrable_domain.split(".")[0].lower()
    normalized_leet = domain_label.translate(LEET_TRANS).replace("vv", "w").replace("rn", "m")
    collapsed = re.sub(r"[-_]", "", normalized_leet)

    if "xn--" in registrable_domain:
        findings.append("uses Punycode (xn--) internationalized domain encoding")

    for brand in PROTECTED_BRAND_TOKENS:
        if len(brand) < 3:
            continue
        if brand in domain_label or brand in collapsed:
            findings.append(f"embeds protected brand token '{brand}' inside an unverified domain")
            break
        if len(brand) >= 5 and any(
            _edit_distance_one_or_less(token, brand)
            for token in re.split(r"[-_.]", normalized_leet)
            if len(token) >= 4
        ):
            findings.append(f"closely mimics protected brand '{brand}' (typosquatting/homoglyph pattern)")
            break

    return findings


def _detect_deceptive_subdomain(
    subdomain: str | None,
    registrable_domain: str,
    is_official: bool,
) -> list[str]:
    """Identify misleading brand or security labels placed inside subdomains."""
    if not subdomain or is_official:
        return []

    sub_lower = subdomain.lower()
    findings: list[str] = []
    sub_labels = [lbl for lbl in sub_lower.split(".") if lbl]

    if "xn--" in sub_lower:
        findings.append("uses Punycode encoding in subdomain")

    embedded_brands = [
        brand
        for brand in PROTECTED_BRAND_TOKENS
        if len(brand) >= 3 and brand in sub_lower
    ]
    if embedded_brands:
        findings.append(
            f"places brand name ({', '.join(embedded_brands[:2])}) in subdomain while actual host domain is '{registrable_domain}'"
        )

    embedded_lures = [kw for kw in DECEPTIVE_SUBDOMAIN_KEYWORDS if kw in sub_labels or any(kw in lbl for lbl in sub_labels)]
    if len(embedded_lures) >= 2 or (embedded_brands and embedded_lures):
        findings.append(
            f"combines security/account keywords ({', '.join(embedded_lures[:3])}) in subdomain"
        )

    if any(tld.lstrip(".") in sub_labels for tld in (".com", ".in", ".co", ".gov", ".org")):
        findings.append("mimics a full domain structure inside the subdomain prefix")

    if len(sub_labels) >= 3:
        findings.append(f"uses unusually deep subdomain nesting ({len(sub_labels)} levels)")

    return _dedupe_preserve_order(findings)


def _is_global_public_ip(ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    """Return True only when IP is globally routable and not private/loopback/link-local."""
    return bool(
        ip_obj.is_global
        and not ip_obj.is_private
        and not ip_obj.is_loopback
        and not ip_obj.is_link_local
        and not ip_obj.is_multicast
        and not ip_obj.is_reserved
        and not ip_obj.is_unspecified
    )


def validate_ssrf_safe_target(url: str) -> SafeTargetCheck:
    """Ensure a URL cannot target localhost, private networks, metadata services, or non-HTTP(S)."""
    parsed = urlparse(url)
    scheme = (parsed.scheme or "").lower()
    if scheme not in {"http", "https"}:
        return SafeTargetCheck(
            allowed=False,
            reason=f"Blocked non-HTTP(S) scheme '{scheme or 'unknown'}'.",
        )

    host = (parsed.hostname or "").lower()
    if not host:
        return SafeTargetCheck(allowed=False, reason="Missing target hostname.")

    if host in INTERNAL_HOSTNAMES or any(host.endswith(sfx) for sfx in INTERNAL_HOST_SUFFIXES):
        return SafeTargetCheck(
            allowed=False,
            reason=f"Blocked internal or local hostname '{host}' (SSRF guard).",
        )

    ip_literal = _parse_ip_literal(host)
    if ip_literal is not None:
        if not _is_global_public_ip(ip_literal):
            return SafeTargetCheck(
                allowed=False,
                reason=f"Blocked non-public IP address '{ip_literal}' (SSRF guard).",
            )
        return SafeTargetCheck(allowed=True, reason="ok", resolved_ips=(str(ip_literal),))

    port = parsed.port or (443 if scheme == "https" else 80)
    try:
        addr_info = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except OSError:
        return SafeTargetCheck(
            allowed=False,
            reason="DNS resolution failed or network lookup is unavailable.",
        )

    resolved_ips: list[str] = []
    for entry in addr_info:
        ip_str = entry[4][0]
        try:
            ip_obj = ipaddress.ip_address(ip_str.split("%")[0])
        except ValueError:
            return SafeTargetCheck(allowed=False, reason="Invalid resolved IP address.")
        if not _is_global_public_ip(ip_obj):
            return SafeTargetCheck(
                allowed=False,
                reason=f"Blocked target resolving to non-public IP '{ip_obj}' (SSRF guard).",
            )
        resolved_ips.append(str(ip_obj))

    if not resolved_ips:
        return SafeTargetCheck(allowed=False, reason="No routable IP addresses resolved.")

    return SafeTargetCheck(
        allowed=True,
        reason="ok",
        resolved_ips=tuple(_dedupe_preserve_order(resolved_ips)),
    )


def _single_hop_head(url: str) -> tuple[int, str | None]:
    """Perform a HEAD request pinned to an IP address already checked by the SSRF guard.

    The URL hostname remains the HTTP Host value and, for HTTPS, the TLS
    server_hostname. Only the TCP connection destination is pinned to a
    validated IP, preventing a second DNS lookup from bypassing the guard.
    """
    parsed = urlparse(url)
    scheme = (parsed.scheme or "").lower()
    host = parsed.hostname or ""
    if scheme not in {"http", "https"} or not host:
        raise ValueError("Only HTTP(S) URLs with a hostname can be inspected.")

    port = parsed.port or (443 if scheme == "https" else 80)
    path = parsed.path or "/"
    if parsed.query:
        path = f"{path}?{parsed.query}"

    # Resolve and validate immediately before connecting. The returned IPs
    # are then used directly for TCP, so the connection does not resolve host.
    target_check = validate_ssrf_safe_target(url)
    if not target_check.allowed:
        raise OSError(target_check.reason)
    if not target_check.resolved_ips:
        raise OSError("SSRF guard returned no validated destination IPs.")

    context = ssl.create_default_context() if scheme == "https" else None
    last_error: OSError | None = None

    for validated_ip in target_check.resolved_ips:
        conn: http.client.HTTPConnection
        if scheme == "https":
            conn = http.client.HTTPSConnection(
                host,
                port=port,
                timeout=REDIRECT_TIMEOUT_SECONDS,
                context=context,
            )
        else:
            conn = http.client.HTTPConnection(
                host,
                port=port,
                timeout=REDIRECT_TIMEOUT_SECONDS,
            )

        raw_sock: socket.socket | None = None
        try:
            # This connects to the literal validated IP; no hostname DNS
            # lookup occurs here. HTTPS still verifies the original hostname.
            raw_sock = socket.create_connection(
                (validated_ip, port),
                timeout=REDIRECT_TIMEOUT_SECONDS,
            )
            if scheme == "https":
                assert context is not None
                conn.sock = context.wrap_socket(raw_sock, server_hostname=host)
                raw_sock = None  # Ownership transferred to conn.sock.
            else:
                conn.sock = raw_sock
                raw_sock = None  # Ownership transferred to conn.sock.

            host_header = f"[{host}]" if ":" in host else host
            if parsed.port is not None:
                host_header = f"{host_header}:{port}"

            conn.request(
                "HEAD",
                path,
                headers={
                    "Host": host_header,
                    "User-Agent": "FraudShieldAI-URLInspector/0.1 (no-script-head-only)",
                    "Accept": "*/*",
                    "Connection": "close",
                },
            )
            resp = conn.getresponse()
            location = resp.getheader("Location")
            return resp.status, location
        except (OSError, ssl.SSLError) as exc:
            last_error = exc
        finally:
            if raw_sock is not None:
                raw_sock.close()
            conn.close()

    if last_error is not None:
        raise last_error
    raise OSError("Could not connect to any validated destination IP.")


def inspect_redirects_safely(
    normalized_url: str,
    check_redirects: bool,
) -> RedirectAnalysis:
    """Follow up to MAX_REDIRECT_HOPS using HEAD-only, timeout-limited, SSRF-guarded hops."""
    if not check_redirects:
        return RedirectAnalysis(
            checked=False,
            status="skipped_not_requested",
            note="Controlled redirect probe was not requested for this scan.",
        )

    initial_guard = validate_ssrf_safe_target(normalized_url)
    if not initial_guard.allowed:
        return RedirectAnalysis(
            checked=False,
            status="blocked_ssrf_guard" if "SSRF guard" in initial_guard.reason or "Blocked" in initial_guard.reason else "unreachable_or_blocked",
            note=initial_guard.reason,
        )

    hops: list[RedirectHop] = []
    current_url = normalized_url

    for hop_index in range(1, MAX_REDIRECT_HOPS + 1):
        try:
            status_code, location = _single_hop_head(current_url)
        except Exception:
            return RedirectAnalysis(
                checked=True,
                status="unreachable_or_blocked",
                hop_count=len(hops),
                final_url=current_url if hops else None,
                hops=hops,
                note=(
                    "Controlled HEAD request timed out or could not connect "
                    "(within 2.0s limit; no content downloaded)."
                ),
            )

        if status_code not in REDIRECT_STATUS_CODES or not location:
            return RedirectAnalysis(
                checked=True,
                status="resolved_redirects" if hops else "no_redirects",
                hop_count=len(hops),
                final_url=current_url,
                hops=hops,
                note=(
                    f"Observed {len(hops)} redirect hop(s) ending at HTTP {status_code}."
                    if hops
                    else f"Target responded with HTTP {status_code} and no redirect."
                ),
            )

        next_url = urljoin(current_url, location.strip())
        next_guard = validate_ssrf_safe_target(next_url)
        hops.append(
            RedirectHop(
                hop=hop_index,
                status_code=status_code,
                from_url=current_url,
                to_url=next_url,
            )
        )

        if not next_guard.allowed:
            return RedirectAnalysis(
                checked=True,
                status="blocked_ssrf_redirect",
                hop_count=len(hops),
                final_url=next_url,
                hops=hops,
                note=f"Stopped following redirect chain: {next_guard.reason}",
            )

        current_url = next_url

    return RedirectAnalysis(
        checked=True,
        status="max_hops_reached",
        hop_count=len(hops),
        final_url=current_url,
        hops=hops,
        note=f"Stopped after reaching the maximum limit of {MAX_REDIRECT_HOPS} redirect hops.",
    )


def _evaluate_url_heuristics(
    submitted_url: str,
    normalized_url: str,
    parsed_scheme: str,
    host: str,
    port: int | None,
    subdomain: str | None,
    registrable_domain: str,
    tld: str,
    is_ip: bool,
    ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address | None,
    is_official: bool,
    has_userinfo: bool,
    redirect_analysis: RedirectAnalysis,
) -> list[DetectedIndicator]:
    """Compute non-overlapping heuristic indicators for a parsed URL."""
    indicators: list[DetectedIndicator] = []
    parsed = urlparse(normalized_url)
    path_lower = (parsed.path or "").lower()
    raw_query = parsed.query or ""
    query_params = parse_qs(raw_query, keep_blank_values=True)

    # 1. Non-HTTP(S) scheme
    if parsed_scheme not in {"http", "https"}:
        indicators.append(
            DetectedIndicator(
                id="unsafe_url_scheme",
                label="Unsafe or Non-Web URL Scheme",
                severity="high",
                points=55,
                evidence=[f"{parsed_scheme}://"],
                explanation=(
                    f"Uses '{parsed_scheme}' instead of standard HTTPS, which can trigger "
                    "script execution, local file access, or unexpected app handoffs."
                ),
                source="url",
            )
        )

    # 2. IP-address-based URL
    if is_ip:
        ip_evidence = [host]
        extra = ""
        if ip_obj is not None and not _is_global_public_ip(ip_obj):
            extra = " Additionally, it points to a private, loopback, or link-local IP range."
        indicators.append(
            DetectedIndicator(
                id="ip_address_url",
                label="IP-Address-Based URL",
                severity="high",
                points=45,
                evidence=ip_evidence,
                explanation=(
                    "Uses a raw or obfuscated IP address instead of a registered domain name, "
                    "a common technique to evade domain reputation and impersonate portals." + extra
                ),
                source="url",
            )
        )

    # 3. URL Shortener
    if host in SHORTENER_DOMAINS or registrable_domain in SHORTENER_DOMAINS:
        indicators.append(
            DetectedIndicator(
                id="url_shortener",
                label="URL Shortener Hides Destination",
                severity="medium",
                points=35,
                evidence=[registrable_domain or host],
                explanation=(
                    "Uses a link-shortening service that conceals the true destination host "
                    "until clicked."
                ),
                source="url",
            )
        )

    # 4. Deceptive subdomain patterns
    subdomain_findings = _detect_deceptive_subdomain(subdomain, registrable_domain, is_official)
    if subdomain_findings:
        indicators.append(
            DetectedIndicator(
                id="deceptive_subdomain",
                label="Deceptive Subdomain Structure",
                severity="high",
                points=42,
                evidence=[subdomain or host],
                explanation="; ".join(subdomain_findings).capitalize() + ".",
                source="url",
            )
        )

    # 5. Lookalike / typosquatting / Punycode domain
    lookalike_findings = _detect_lookalike_domain(registrable_domain, is_official)
    if lookalike_findings:
        indicators.append(
            DetectedIndicator(
                id="lookalike_domain",
                label="Lookalike or Impersonated Domain Pattern",
                severity="high",
                points=38,
                evidence=[registrable_domain],
                explanation="; ".join(lookalike_findings).capitalize() + ".",
                source="url",
            )
        )

    # 6. Suspicious encoding, userinfo @ trick, or misleading Unicode
    encoding_evidence: list[str] = []
    encoding_reasons: list[str] = []

    if has_userinfo or "%40" in normalized_url.lower():
        encoding_evidence.append("@ in authority")
        encoding_reasons.append(
            "uses '@' or encoded '%40' in the authority section so the text before '@' looks like a trusted domain while routing to a different host"
        )

    pct_tokens = re.findall(r"%[0-9a-fA-F]{2}", submitted_url)
    decoded_once = unquote(submitted_url)
    if "%25" in submitted_url.lower():
        encoding_evidence.append("%25 double-encoding")
        encoding_reasons.append("contains double percent-encoding (%25), often used to bypass filters")
    elif len(pct_tokens) >= 4:
        encoding_evidence.append(f"{len(pct_tokens)} percent-encoded sequences")
        encoding_reasons.append("contains heavy percent-encoding that obscures readable characters")

    if any(tok.lower() in submitted_url.lower() for tok in ("%2e", "%2f", "%5c", "%00")):
        encoding_evidence.append("encoded path/dot/null sequence")
        encoding_reasons.append("contains encoded slashes, dots, or null bytes in the URL")

    if any(ord(ch) > 127 for ch in host):
        encoding_evidence.append("non-ASCII host characters")
        encoding_reasons.append("contains non-ASCII Unicode characters in the hostname (possible IDN homograph)")

    if any(ch in submitted_url for ch in ("\u200b", "\u200c", "\u200d", "\u202e", "\ufeff")):
        encoding_evidence.append("invisible/bidi control characters")
        encoding_reasons.append("contains invisible zero-width or text-direction override characters")

    # Open-redirect style parameter pointing to an external URL (raw or percent-encoded)
    for key, values in query_params.items():
        if key.lower() in OPEN_REDIRECT_PARAM_KEYS:
            for val in values:
                val_decoded = unquote(val).lower()
                if "http://" in val_decoded or "https://" in val_decoded or val.lower().startswith("//"):
                    encoding_evidence.append(f"{key}=<external URL>")
                    encoding_reasons.append(
                        f"passes an external destination inside the '{key}' query parameter (open-redirect pattern)"
                    )
                    break

    if not encoding_reasons and ("http%3a%2f%2f" in submitted_url.lower() or "https%3a%2f%2f" in submitted_url.lower()):
        encoding_evidence.append("encoded nested URL")
        encoding_reasons.append("embeds a percent-encoded nested URL inside parameters")

    if encoding_reasons:
        indicators.append(
            DetectedIndicator(
                id="suspicious_encoding",
                label="Suspicious URL Encoding or Misleading Characters",
                severity="high" if len(encoding_reasons) >= 2 or has_userinfo or "%25" in submitted_url.lower() else "medium",
                points=34 if len(encoding_reasons) >= 2 or has_userinfo or "%25" in submitted_url.lower() else 28,
                evidence=_dedupe_preserve_order(encoding_evidence),
                explanation=(
                    "URL " + "; ".join(_dedupe_preserve_order(encoding_reasons)) + "."
                ),
                source="url",
            )
        )

    # 7. Unencrypted HTTP
    if parsed_scheme == "http":
        indicators.append(
            DetectedIndicator(
                id="unencrypted_http",
                label="Missing HTTPS Encryption",
                severity="medium",
                points=15,
                evidence=["http://"],
                explanation=(
                    "Uses unencrypted HTTP instead of HTTPS; legitimate banking, payment, "
                    "and government portals require HTTPS."
                ),
                source="url",
            )
        )

    # 8. Suspicious TLD
    if tld in SUSPICIOUS_TLDS:
        indicators.append(
            DetectedIndicator(
                id="suspicious_tld",
                label="High-Abuse Top-Level Domain",
                severity="medium",
                points=22,
                evidence=[tld],
                explanation=(
                    f"Uses the '{tld}' top-level domain, which is disproportionately observed "
                    "in disposable phishing campaigns."
                ),
                source="url",
            )
        )

    # 9. Unusual port or multi-hyphen structure
    struct_evidence: list[str] = []
    struct_reasons: list[str] = []
    if port is not None and port not in {80, 443}:
        struct_evidence.append(f"port :{port}")
        struct_reasons.append(f"uses non-standard web port :{port}")
    if not is_ip and host.count("-") >= 2:
        struct_evidence.append(f"{host.count('-')} hyphens in host")
        struct_reasons.append("uses multiple hyphens in the hostname, typical of lookalike domains")
    if struct_reasons:
        indicators.append(
            DetectedIndicator(
                id="unusual_domain_structure",
                label="Unusual Port or Hostname Structure",
                severity="low",
                points=12,
                evidence=struct_evidence,
                explanation="URL " + "; ".join(struct_reasons) + ".",
                source="url",
            )
        )

    # 10. Credential lure or executable download path
    path_hits = [tok for tok in CREDENTIAL_PATH_TOKENS if tok in path_lower or tok in decoded_once.lower()]
    dl_hits = [ext for ext in DANGEROUS_DOWNLOAD_EXTENSIONS if path_lower.endswith(ext)]
    if dl_hits:
        indicators.append(
            DetectedIndicator(
                id="executable_download_path",
                label="Executable / Archive Download Path",
                severity="high",
                points=35,
                evidence=dl_hits,
                explanation=(
                    "Points to a downloadable installer or archive file rather than a web page; "
                    "fraudsters often distribute malicious APKs or executables via links."
                ),
                source="url",
            )
        )
    elif path_hits and not is_official:
        indicators.append(
            DetectedIndicator(
                id="credential_lure_path",
                label="Credential or KYC Verification Path",
                severity="medium",
                points=12,
                evidence=path_hits[:3],
                explanation=(
                    "Path contains account-verification or login keywords on an unverified domain."
                ),
                source="url",
            )
        )

    # 11. Redirect findings (SSRF-blocked redirect or cross-domain redirect destination)
    if redirect_analysis.status == "blocked_ssrf_redirect":
        indicators.append(
            DetectedIndicator(
                id="ssrf_or_internal_redirect",
                label="Redirect Targets Restricted / Internal Host",
                severity="high",
                points=45,
                evidence=[redirect_analysis.final_url or "internal redirect"],
                explanation=(
                    "Controlled redirect check aborted because a redirect attempted to reach "
                    "a localhost, private IP, or non-HTTP(S) destination."
                ),
                source="url",
            )
        )
    elif redirect_analysis.hops and redirect_analysis.final_url:
        final_parsed = urlparse(redirect_analysis.final_url)
        final_host = (final_parsed.hostname or "").lower()
        if final_host and final_host != host:
            indicators.append(
                DetectedIndicator(
                    id="cross_domain_redirect",
                    label="Redirects to Different Destination Host",
                    severity="medium",
                    points=15,
                    evidence=[f"{host} -> {final_host}"],
                    explanation=(
                        f"Redirects across {redirect_analysis.hop_count} hop(s) to '{final_host}', "
                        "which differs from the initially displayed host."
                    ),
                    source="url",
                )
            )

    return indicators


def _build_url_recommendations(
    heuristics: list[DetectedIndicator],
    risk_category: str,
    is_official: bool,
) -> list[str]:
    """Generate safe, non-presumptuous recommendations for a URL."""
    if risk_category == "LOW" and not heuristics:
        note = (
            "No suspicious structural heuristics were matched, though this does not guarantee the link or destination is safe."
        )
        if is_official:
            note = (
                "The hostname matches a known official domain list in local rules, "
                "but always verify TLS certificate validity and context in your browser."
            )
        return [
            note,
            "Navigate directly by typing the official website address or using an official app instead of trusting unexpected links.",
            "Do not enter passwords, OTPs, or payment details if the page context feels unusual.",
        ]

    ids = {h.id for h in heuristics}
    actions = [
        "Do not open this link directly or enter credentials, OTPs, or payment details on the destination page.",
    ]
    if "url_shortener" in ids:
        actions.append(
            "Treat shortened URLs in financial, courier, or government messages as untrusted unless confirmed via an official portal."
        )
    if "ip_address_url" in ids or "unencrypted_http" in ids:
        actions.append(
            "Legitimate banks and government portals use registered HTTPS domains rather than raw IP addresses or plain HTTP."
        )
    if "deceptive_subdomain" in ids or "lookalike_domain" in ids:
        actions.append(
            "Inspect the registrable root domain immediately before the first '/'—scammers place trusted brand names in subdomains or hyphens to deceive readers."
        )
    if "executable_download_path" in ids:
        actions.append(
            "Never install APK or executable files linked from SMS, WhatsApp, or email messages."
        )
    actions.append(
        "Verify any claimed alert directly through the organization's official mobile app or verified helpline."
    )
    return actions


def analyze_url(payload: AnalyzeUrlRequest) -> AnalyzeUrlResponse:
    """Analyze a single URL structurally and heuristically with optional SSRF-safe redirects."""
    submitted_url, normalized_url = _normalize_url(payload.url)
    parsed = urlparse(normalized_url)
    scheme = (parsed.scheme or "http").lower()
    host = (parsed.hostname or "").lower()
    has_userinfo = "@" in (parsed.netloc or "")

    try:
        port = parsed.port
    except ValueError:
        port = None

    ip_obj = _parse_ip_literal(host) if host else None
    is_ip = ip_obj is not None
    subdomain, registrable_domain, tld = _split_domain(host, is_ip)
    is_punycode = "xn--" in host

    is_official = bool(
        registrable_domain
        and (
            registrable_domain in OFFICIAL_BRAND_DOMAINS
            or host in OFFICIAL_BRAND_DOMAINS
        )
    )

    redirect_analysis = inspect_redirects_safely(
        normalized_url=normalized_url,
        check_redirects=payload.check_redirects,
    )

    heuristics = _evaluate_url_heuristics(
        submitted_url=submitted_url,
        normalized_url=normalized_url,
        parsed_scheme=scheme,
        host=host,
        port=port,
        subdomain=subdomain,
        registrable_domain=registrable_domain,
        tld=tld,
        is_ip=is_ip,
        ip_obj=ip_obj,
        is_official=is_official,
        has_userinfo=has_userinfo,
        redirect_analysis=redirect_analysis,
    )

    # If controlled redirect reached a distinct final URL safely, inspect the final URL
    # and merge any newly uncovered heuristic categories without double-counting.
    if (
        redirect_analysis.final_url
        and redirect_analysis.final_url != normalized_url
        and redirect_analysis.status in {"resolved_redirects", "max_hops_reached"}
    ):
        final_parsed = urlparse(redirect_analysis.final_url)
        final_host = (final_parsed.hostname or "").lower()
        final_ip = _parse_ip_literal(final_host) if final_host else None
        final_sub, final_reg, final_tld = _split_domain(final_host, final_ip is not None)
        final_official = final_reg in OFFICIAL_BRAND_DOMAINS
        final_heuristics = _evaluate_url_heuristics(
            submitted_url=redirect_analysis.final_url,
            normalized_url=redirect_analysis.final_url,
            parsed_scheme=(final_parsed.scheme or "http").lower(),
            host=final_host,
            port=final_parsed.port if final_parsed.port else None,
            subdomain=final_sub,
            registrable_domain=final_reg,
            tld=final_tld,
            is_ip=final_ip is not None,
            ip_obj=final_ip,
            is_official=final_official,
            has_userinfo="@" in (final_parsed.netloc or ""),
            redirect_analysis=RedirectAnalysis(
                checked=False,
                status="final_hop_evaluated",
                note="Evaluated final redirect destination.",
            ),
        )
        existing_ids = {h.id for h in heuristics}
        for item in final_heuristics:
            if item.id not in existing_ids:
                heuristics.append(item)
                existing_ids.add(item.id)

    raw_score = sum(h.points for h in heuristics)
    risk_score = min(raw_score, 98) if heuristics else 0
    risk_category = classify_risk_category(risk_score)

    if risk_category == "HIGH":
        verdict_label = "High-Risk Suspicious URL Pattern"
    elif risk_category == "MEDIUM":
        verdict_label = "Moderate Risk / Obscured Destination"
    elif heuristics:
        verdict_label = "Low Heuristic Risk (Verify Before Trusting)"
    else:
        verdict_label = "No Heuristic Flags Triggered (Not Guaranteed Safe)"

    if not heuristics:
        explanation = (
            "No structural phishing or obfuscation heuristics were triggered on this URL. "
            "However, no external reputation lookup was performed, and a low heuristic score "
            "never guarantees that a destination website is safe."
        )
    else:
        labels = ", ".join(h.label for h in heuristics)
        explanation = (
            f"Detected {len(heuristics)} URL risk indicator(s): {labels}. "
            f"These structural patterns give a heuristic risk score of {risk_score}/100 ({risk_category}). "
            "Treat this as explainable heuristic guidance rather than automated certainty."
        )

    observed = UrlObservedEvidence(
        submitted_url=submitted_url,
        normalized_url=normalized_url,
        scheme=scheme,
        hostname=host,
        port=port,
        subdomain=subdomain,
        registrable_domain=registrable_domain,
        tld=tld,
        path=parsed.path or "/",
        query_keys=sorted(parse_qs(parsed.query or "", keep_blank_values=True).keys()),
        is_https=scheme == "https",
        is_ip_address=is_ip,
        is_punycode=is_punycode,
        has_userinfo=has_userinfo,
        is_official_known_domain=is_official,
        redirect_analysis=redirect_analysis,
    )

    return AnalyzeUrlResponse(
        risk_score=risk_score,
        risk_category=risk_category,
        verdict_label=verdict_label,
        observed_evidence=observed,
        suspicious_heuristics=heuristics,
        explanation=explanation,
        recommended_safe_actions=_build_url_recommendations(
            heuristics=heuristics,
            risk_category=risk_category,
            is_official=is_official,
        ),
        engine=EngineMetadata(
            mode="rule-based",
            version="0.2.0",
            gemini_powered=False,
            disclosure=ENGINE_DISCLOSURE,
        ),
    )