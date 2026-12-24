import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "backend"))
import rules  # noqa: E402


def types(text):
    return {s["type"] for s in rules.analyse(text)["signals"]}


class NegationTests(unittest.TestCase):
    def test_otp_warning_is_not_a_credential_request(self):
        t = "123456 is your OTP for login. Do not share this OTP with anyone. Valid for 10 minutes."
        self.assertNotIn("credential_request", types(t))
        self.assertNotIn("secrecy", types(t))

    def test_never_asks_warning_not_flagged(self):
        t = "SBI never asks for your PIN, OTP or password over call, SMS or email."
        self.assertNotIn("credential_request", types(t))

    def test_real_otp_request_is_flagged(self):
        t = "Please share the OTP you received so we can confirm your refund."
        self.assertIn("credential_request", types(t))
        self.assertGreaterEqual(rules.analyse(t)["rule_score"], 70)  # floor applies

    def test_secrecy_still_flagged(self):
        self.assertIn("secrecy", types("Do not tell anyone about this matter."))


class UrlTests(unittest.TestCase):
    def test_brand_lookalike_flagged(self):
        r = rules.analyse("Update now: http://sbi-kyc-update.xyz/login")
        self.assertIn("brand_impersonation", {s["type"] for s in r["signals"]})

    def test_real_brand_domains_not_flagged(self):
        for url in ["https://www.amazon.in/gp/css/order-history", "https://www.flipkart.com/",
                    "https://www.sbi.co.in/", "https://www.airtel.in/thanks-app"]:
            self.assertNotIn("brand_impersonation", types(f"Visit {url}"), url)

    def test_ip_url_flagged(self):
        self.assertIn("ip_url", types("Login at http://192.168.10.5/bank"))

    def test_shortener_flagged(self):
        self.assertIn("shortener", types("Click bit.ly/abc123 now"))

    def test_email_address_is_not_a_url(self):
        self.assertEqual(rules.extract_urls("write to help@example.com for details"), [])

    def test_registrable_domain(self):
        self.assertEqual(rules.registrable_domain("login.sbi.co.in"), "sbi.co.in")
        self.assertEqual(rules.registrable_domain("a.b.example.com"), "example.com")
        self.assertEqual(rules.registrable_domain("example.com"), "example.com")


class ScoreTests(unittest.TestCase):
    def test_benign_message_scores_zero(self):
        self.assertEqual(rules.analyse("Meeting moved to 3 PM tomorrow.")["rule_score"], 0)

    def test_score_capped_at_100(self):
        t = ("Dear Customer urgent! Your account will be blocked today. Update KYC now. "
             "Share your OTP. You have won a lottery. http://sbi-kyc-win.top/x")
        self.assertLessEqual(rules.analyse(t)["rule_score"], 100)

    def test_empty_and_none(self):
        self.assertEqual(rules.analyse("")["rule_score"], 0)
        self.assertEqual(rules.analyse(None)["rule_score"], 0)

    def test_floor_never_lowers_score(self):
        r = rules.analyse("Share the OTP now")
        self.assertGreaterEqual(r["rule_score"], r["raw_score"])


if __name__ == "__main__":
    unittest.main()
