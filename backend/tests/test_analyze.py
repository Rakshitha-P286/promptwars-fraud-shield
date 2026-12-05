"""Backend test suite for FRAUD SHIELD AI multi-signal analyzer and endpoints."""

import asyncio
import unittest

from pydantic import ValidationError

from app.analyzer import analyze_message, classify_risk_category
from app.main import analyze_message_endpoint, health_check
from app.schemas import AnalyzeMessageRequest


class TestMessageAnalyzer(unittest.TestCase):
    """Verify multi-signal detection across required fraud and benign cases."""

    def assert_rule_based_disclosure(self, result) -> None:
        self.assertFalse(result.engine.gemini_powered)
        self.assertEqual(result.engine.mode, "rule-based")
        self.assertIn("not yet Gemini-powered", result.engine.disclosure)

    def test_fake_bank_kyc_suspension_message(self) -> None:
        req = AnalyzeMessageRequest(
            channel="sms",
            message=(
                "Dear customer, your SBI bank account will be suspended today due to "
                "incomplete KYC. Update your PAN immediately at "
                "http://sbi-kyc-update.xyz/verify to avoid permanent block."
            ),
        )
        res = analyze_message(req)
        self.assertEqual(res.risk_category, "HIGH")
        self.assertGreaterEqual(res.risk_score, 60)
        self.assertGreaterEqual(res.signal_count, 3)
        self.assertIn("kyc_threat", {i.id for i in res.detected_indicators})
        self.assertIn("lookalike_domain", {i.id for i in res.detected_indicators})
        self.assertEqual(res.extracted_urls, ["http://sbi-kyc-update.xyz/verify"])
        self.assertEqual(len(res.url_analyses), 1)
        self.assertIsNotNone(res.combined_summary)
        self.assert_rule_based_disclosure(res)

    def test_otp_sharing_scam(self) -> None:
        req = AnalyzeMessageRequest(
            channel="sms",
            message=(
                "URGENT: Your HDFC debit card was charged Rs. 19,500. Our verification "
                "officer is calling to cancel this transaction. Share the 6-digit OTP "
                "and ATM PIN immediately or funds cannot be reversed."
            ),
        )
        res = analyze_message(req)
        self.assertEqual(res.risk_category, "HIGH")
        self.assertGreaterEqual(res.risk_score, 60)
        self.assertIn("otp_pin_request", {i.id for i in res.detected_indicators})
        self.assertGreater(len(res.suspicious_phrases), 0)
        self.assert_rule_based_disclosure(res)

    def test_fake_courier_payment_message(self) -> None:
        req = AnalyzeMessageRequest(
            channel="sms",
            message=(
                "India Post Alert: Your parcel IN88421 is held at customs due to "
                "incomplete address. Pay Rs. 45 redelivery fee within 12 hours via "
                "https://bit.ly/indpost-track-fee or parcel will be returned."
            ),
        )
        res = analyze_message(req)
        self.assertEqual(res.risk_category, "HIGH")
        self.assertGreaterEqual(res.risk_score, 60)
        ids = {i.id for i in res.detected_indicators}
        self.assertIn("job_courier_scam", ids)
        self.assertIn("payment_upi_request", ids)
        self.assertIn("url_shortener", ids)

    def test_fraudulent_job_offer(self) -> None:
        req = AnalyzeMessageRequest(
            channel="whatsapp",
            message=(
                "Congratulations! Part-time work from home job offer: earn Rs. 3,500 "
                "to Rs. 8,000 daily liking YouTube videos. Pay Rs. 499 refundable "
                "registration fee via UPI jobdesk@okaxis and message HR on Telegram immediately."
            ),
        )
        res = analyze_message(req)
        self.assertEqual(res.risk_category, "HIGH")
        self.assertGreaterEqual(res.risk_score, 60)
        ids = {i.id for i in res.detected_indicators}
        self.assertIn("job_courier_scam", ids)
        self.assertIn("payment_upi_request", ids)

    def test_digital_arrest_impersonation_message(self) -> None:
        req = AnalyzeMessageRequest(
            channel="whatsapp",
            message=(
                "FINAL NOTICE from CBI Cyber Crime & Narcotics Dept: An illegal parcel "
                "with your Aadhaar was seized. You are placed under Digital Arrest via "
                "WhatsApp video call. Do not inform family and transfer Rs. 50,000 "
                "verification deposit via UPI to avoid immediate arrest warrant."
            ),
        )
        res = analyze_message(req)
        self.assertEqual(res.risk_category, "HIGH")
        self.assertGreaterEqual(res.risk_score, 80)
        self.assertIn("Digital Arrest", res.scam_type)
        ids = {i.id for i in res.detected_indicators}
        self.assertIn("authority_impersonation", ids)
        self.assertIn("urgency_suspension", ids)
        self.assertIn("payment_upi_request", ids)

    def test_normal_bank_transaction_notification(self) -> None:
        req = AnalyzeMessageRequest(
            channel="sms",
            message=(
                "HDFC Bank: Rs. 640.00 debited from A/c XX4812 on 05-12-26 via UPI "
                "to Swiggy. Avl Bal: Rs. 18,240.50. If not done by you, call "
                "18002026161 or visit official app. Never share OTP or PIN."
            ),
        )
        res = analyze_message(req)
        self.assertEqual(res.risk_category, "LOW")
        self.assertLess(res.risk_score, 30)
        self.assertNotIn("completely safe", res.explanation.lower())
        self.assert_rule_based_disclosure(res)

    def test_ordinary_legitimate_personal_message(self) -> None:
        req = AnalyzeMessageRequest(
            channel="whatsapp",
            message=(
                "Hey! Running 15 mins late because of traffic near MG Road. "
                "Can you grab two coffees? I will GPay you once I reach."
            ),
        )
        res = analyze_message(req)
        self.assertEqual(res.risk_category, "LOW")
        self.assertEqual(res.risk_score, 0)
        self.assertEqual(res.signal_count, 0)
        self.assert_rule_based_disclosure(res)

    def test_single_keyword_or_signal_is_not_classified_high(self) -> None:
        req = AnalyzeMessageRequest(
            channel="email",
            subject="Reminder",
            message="Please review the urgent meeting notes for tomorrow morning.",
        )
        res = analyze_message(req)
        self.assertEqual(res.risk_category, "LOW")
        self.assertLess(res.risk_score, 30)

    def test_blank_message_rejected(self) -> None:
        with self.assertRaises(ValidationError):
            AnalyzeMessageRequest(channel="sms", message="   ")

    def test_risk_category_threshold_boundaries(self) -> None:
        self.assertEqual(classify_risk_category(0), "LOW")
        self.assertEqual(classify_risk_category(29), "LOW")
        self.assertEqual(classify_risk_category(30), "MEDIUM")
        self.assertEqual(classify_risk_category(59), "MEDIUM")
        self.assertEqual(classify_risk_category(60), "HIGH")
        self.assertEqual(classify_risk_category(100), "HIGH")

    def test_medium_risk_classification(self) -> None:
        req = AnalyzeMessageRequest(
            channel="email",
            message=(
                "Reminder: Please confirm your event registration immediately at "
                "http://eventsportal.com/rsvp"
            ),
        )
        res = analyze_message(req)
        self.assertEqual(res.risk_category, "MEDIUM")
        self.assertGreaterEqual(res.risk_score, 30)
        self.assertLess(res.risk_score, 60)

    def test_endpoint_functions(self) -> None:
        health = asyncio.run(health_check())
        self.assertEqual(health["status"], "ok")

        req = AnalyzeMessageRequest(
            channel="email",
            sender="alerts@sbi-kyc-update.xyz",
            subject="Urgent KYC Update",
            message=(
                "Your SBI account will be suspended today due to incomplete KYC. "
                "Verify at http://sbi-kyc-update.xyz/login"
            ),
        )
        res = asyncio.run(analyze_message_endpoint(req))
        self.assertEqual(res.channel, "email")
        self.assertEqual(res.risk_category, "HIGH")


if __name__ == "__main__":
    unittest.main()
