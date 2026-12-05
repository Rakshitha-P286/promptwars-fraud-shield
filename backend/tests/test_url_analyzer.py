"""Backend test suite for FRAUD SHIELD AI URL Intelligence Engine."""

import asyncio
import unittest
from unittest.mock import MagicMock, patch

from pydantic import ValidationError

from app.analyzer import analyze_message
from app.main import analyze_url_endpoint
from app.schemas import AnalyzeMessageRequest, AnalyzeUrlRequest
from app.url_analyzer import (
    SafeTargetCheck,
    _single_hop_head,
    analyze_url,
    extract_urls_from_text,
    validate_ssrf_safe_target,
)


class TestUrlIntelligenceEngine(unittest.TestCase):
    """Verify URL parsing, heuristics, SSRF protection, and message integration."""

    def test_legitimate_https_url(self) -> None:
        res = analyze_url(
            AnalyzeUrlRequest(
                url="https://www.hdfcbank.com/personal/pay",
                check_redirects=False,
            )
        )
        self.assertEqual(res.risk_category, "LOW")
        self.assertEqual(res.risk_score, 0)
        self.assertEqual(len(res.suspicious_heuristics), 0)
        self.assertTrue(res.observed_evidence.is_https)
        self.assertEqual(res.observed_evidence.registrable_domain, "hdfcbank.com")
        self.assertTrue(res.observed_evidence.is_official_known_domain)
        self.assertIn("never guarantees", res.explanation.lower())

    def test_shortened_url(self) -> None:
        res = analyze_url(
            AnalyzeUrlRequest(
                url="https://bit.ly/indpost-track-fee",
                check_redirects=False,
            )
        )
        self.assertEqual(res.risk_category, "MEDIUM")
        self.assertGreaterEqual(res.risk_score, 30)
        self.assertIn("url_shortener", {h.id for h in res.suspicious_heuristics})
        self.assertEqual(res.observed_evidence.registrable_domain, "bit.ly")

    def test_ip_based_url(self) -> None:
        res = analyze_url(
            AnalyzeUrlRequest(
                url="http://198.51.100.42:8080/sbi-login",
                check_redirects=False,
            )
        )
        self.assertEqual(res.risk_category, "HIGH")
        self.assertGreaterEqual(res.risk_score, 60)
        self.assertTrue(res.observed_evidence.is_ip_address)
        ids = {h.id for h in res.suspicious_heuristics}
        self.assertIn("ip_address_url", ids)
        self.assertIn("unencrypted_http", ids)

    def test_lookalike_domain(self) -> None:
        res = analyze_url(
            AnalyzeUrlRequest(
                url="http://sbi-kyc-update.xyz/verify",
                check_redirects=False,
            )
        )
        self.assertEqual(res.risk_category, "HIGH")
        self.assertGreaterEqual(res.risk_score, 60)
        ids = {h.id for h in res.suspicious_heuristics}
        self.assertIn("lookalike_domain", ids)
        self.assertIn("suspicious_tld", ids)
        self.assertIn("unencrypted_http", ids)

    def test_deceptive_subdomain(self) -> None:
        res = analyze_url(
            AnalyzeUrlRequest(
                url="https://sbi.co.in.verify-account.xyz/login",
                check_redirects=False,
            )
        )
        self.assertEqual(res.risk_category, "HIGH")
        self.assertGreaterEqual(res.risk_score, 60)
        self.assertEqual(res.observed_evidence.subdomain, "sbi.co.in")
        self.assertEqual(res.observed_evidence.registrable_domain, "verify-account.xyz")
        self.assertIn("deceptive_subdomain", {h.id for h in res.suspicious_heuristics})

    def test_url_with_suspicious_encoding(self) -> None:
        res = analyze_url(
            AnalyzeUrlRequest(
                url="https://portal.example.com/auth?next=http%3A%2F%2Fevil-login.xyz%2Fsteal&x=%252e%252e%252f",
                check_redirects=False,
            )
        )
        self.assertGreaterEqual(res.risk_score, 30)
        self.assertIn(res.risk_category, ("MEDIUM", "HIGH"))
        self.assertIn("suspicious_encoding", {h.id for h in res.suspicious_heuristics})

    def test_url_with_userinfo_at_trick(self) -> None:
        res = analyze_url(
            AnalyzeUrlRequest(
                url="https://hdfcbank.com@evil-portal.xyz/login",
                check_redirects=False,
            )
        )
        self.assertEqual(res.risk_category, "HIGH")
        self.assertTrue(res.observed_evidence.has_userinfo)
        self.assertEqual(res.observed_evidence.hostname, "evil-portal.xyz")
        self.assertIn("suspicious_encoding", {h.id for h in res.suspicious_heuristics})

    def test_ssrf_guard_blocks_localhost_and_private_ips(self) -> None:
        for dangerous_url in (
            "http://127.0.0.1:8000/api/health",
            "http://localhost/admin",
            "http://169.254.169.254/latest/meta-data/",
            "http://10.0.0.1/internal",
            "file:///etc/passwd",
        ):
            check = validate_ssrf_safe_target(dangerous_url)
            self.assertFalse(check.allowed, msg=f"Expected SSRF block for {dangerous_url}")

        res = analyze_url(
            AnalyzeUrlRequest(
                url="http://127.0.0.1:8000/admin",
                check_redirects=True,
            )
        )
        self.assertEqual(res.observed_evidence.redirect_analysis.status, "blocked_ssrf_guard")
        self.assertFalse(res.observed_evidence.redirect_analysis.checked)
        self.assertEqual(res.risk_category, "HIGH")

    def test_single_hop_head_connects_to_validated_ip(self) -> None:
        """The TCP connection must use the IP returned by the SSRF validation."""
        fake_connection = MagicMock()
        fake_response = MagicMock()
        fake_response.status = 200
        fake_response.getheader.return_value = None
        fake_connection.getresponse.return_value = fake_response

        with (
            patch(
                "app.url_analyzer.validate_ssrf_safe_target",
                return_value=SafeTargetCheck(
                    allowed=True,
                    reason="ok",
                    resolved_ips=("93.184.216.34",),
                ),
            ),
            patch(
                "app.url_analyzer.socket.create_connection",
                return_value=MagicMock(),
            ) as mock_create_connection,
            patch(
                "app.url_analyzer.http.client.HTTPConnection",
                return_value=fake_connection,
            ) as mock_http_connection,
        ):
            status, location = _single_hop_head("http://example.com/check?x=1")

        self.assertEqual(status, 200)
        self.assertIsNone(location)
        mock_create_connection.assert_called_once_with(
            ("93.184.216.34", 80),
            timeout=2.0,
        )
        mock_http_connection.assert_called_once_with(
            "example.com",
            port=80,
            timeout=2.0,
        )
        fake_connection.request.assert_called_once()
        request_args, request_kwargs = fake_connection.request.call_args
        self.assertEqual(request_args[0], "HEAD")
        self.assertEqual(request_args[1], "/check?x=1")
        self.assertEqual(request_kwargs["headers"]["Host"], "example.com")
        fake_connection.close.assert_called_once()

    def test_single_hop_head_refuses_unvalidated_target(self) -> None:
        """No socket connection may be opened when SSRF validation rejects a URL."""
        with (
            patch(
                "app.url_analyzer.validate_ssrf_safe_target",
                return_value=SafeTargetCheck(
                    allowed=False,
                    reason="Blocked private destination (SSRF guard).",
                ),
            ),
            patch("app.url_analyzer.socket.create_connection") as mock_create_connection,
        ):
            with self.assertRaises(OSError):
                _single_hop_head("http://example.com/private")

        mock_create_connection.assert_not_called()

    def test_controlled_redirect_blocks_internal_redirect_target(self) -> None:
        with (
            patch("app.url_analyzer.socket.getaddrinfo") as mock_dns,
            patch("app.url_analyzer._single_hop_head") as mock_head,
        ):
            mock_dns.return_value = [(2, 1, 6, "", ("93.184.216.34", 443))]
            mock_head.return_value = (302, "http://127.0.0.1:8000/secret")

            res = analyze_url(
                AnalyzeUrlRequest(
                    url="https://bit.ly/internal-hop",
                    check_redirects=True,
                )
            )
            self.assertEqual(res.observed_evidence.redirect_analysis.status, "blocked_ssrf_redirect")
            self.assertIn(
                "ssrf_or_internal_redirect",
                {h.id for h in res.suspicious_heuristics},
            )
            self.assertEqual(res.risk_category, "HIGH")

    def test_controlled_redirect_evaluates_external_destination(self) -> None:
        with (
            patch("app.url_analyzer.socket.getaddrinfo") as mock_dns,
            patch("app.url_analyzer._single_hop_head") as mock_head,
        ):
            mock_dns.return_value = [(2, 1, 6, "", ("93.184.216.34", 443))]
            mock_head.side_effect = [
                (301, "http://sbi-kyc-update.xyz/verify"),
                (200, None),
            ]

            res = analyze_url(
                AnalyzeUrlRequest(
                    url="https://bit.ly/short-kyc",
                    check_redirects=True,
                )
            )
            self.assertEqual(res.observed_evidence.redirect_analysis.status, "resolved_redirects")
            self.assertEqual(res.observed_evidence.redirect_analysis.hop_count, 1)
            self.assertEqual(res.observed_evidence.redirect_analysis.final_url, "http://sbi-kyc-update.xyz/verify")
            ids = {h.id for h in res.suspicious_heuristics}
            self.assertIn("url_shortener", ids)
            self.assertIn("cross_domain_redirect", ids)
            self.assertIn("lookalike_domain", ids)
            self.assertEqual(res.risk_category, "HIGH")

    def test_message_extraction_and_no_double_counting(self) -> None:
        urls = extract_urls_from_text(
            "Email alerts@hdfcbank.com or pay Rs. 640.00 or visit http://sbi-kyc-update.xyz/verify and http://sbi-kyc-update.xyz/verify"
        )
        self.assertEqual(urls, ["http://sbi-kyc-update.xyz/verify"])

        msg_res = analyze_message(
            AnalyzeMessageRequest(
                channel="whatsapp",
                message=(
                    "Your account is suspended. Complete update at "
                    "http://sbi-kyc-update.xyz/verify and http://198.51.100.42/login"
                ),
            )
        )
        self.assertEqual(len(msg_res.extracted_urls), 2)
        self.assertEqual(len(msg_res.url_analyses), 2)
        self.assertEqual(msg_res.risk_category, "HIGH")
        self.assertIsNotNone(msg_res.combined_summary)
        # unencrypted_http appears on both URLs but should be merged once without double-counting
        http_indicators = [i for i in msg_res.detected_indicators if i.id == "unencrypted_http"]
        self.assertEqual(len(http_indicators), 1)
        self.assertEqual(len(http_indicators[0].evidence), 1)

    def test_url_endpoint_and_validation(self) -> None:
        with self.assertRaises(ValidationError):
            AnalyzeUrlRequest(url="   ")
        with self.assertRaises(ValidationError):
            AnalyzeUrlRequest(url="https://example.com/a b")

        res = asyncio.run(
            analyze_url_endpoint(
                AnalyzeUrlRequest(
                    url="https://www.indiapost.gov.in/",
                    check_redirects=False,
                )
            )
        )
        self.assertEqual(res.risk_category, "LOW")
        self.assertFalse(res.engine.gemini_powered)


if __name__ == "__main__":
    unittest.main()
