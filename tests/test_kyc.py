from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from checker import Reply, normalize_restriction
from kyc import (allowed_path, assess_kyc, portal_kyc, portal_path,
                 subscription_kyc, verification_url)


def notice(check="kyc", org="example-org"):
    return {
        "org": {"uuid": org, "display_name": "Example Organization", "kind": "claude_individual"},
        "withheld": [{"capability": "lettuce", "check": check,
                      "clears_by": "verify_identity" if check == "kyc" else "verify_business",
                      "recognised": True}],
        "wording": "verify_now", "remediation_url": "https://portal.anthropic.com/",
        "admin_required": False,
    }


class KycParserTests(unittest.TestCase):
    def test_subscription_not_required_and_only_whitelisted_fields(self):
        parsed = subscription_kyc(Reply(200, {"status": "not_required", "should_poll": False,
                                             "sensitive_extra": "omit", "vendor_inquiry_id": None}))
        self.assertEqual(parsed["status"], "not_required")
        self.assertIs(parsed["shouldPoll"], False)
        self.assertNotIn("sensitive_extra", parsed)

    def test_pending_with_missing_url_does_not_become_clear(self):
        parsed = subscription_kyc(Reply(200, {"status": "created", "vendor_inquiry_id": "inq_example", "vendor_inquiry_url": None}))
        self.assertEqual(parsed["status"], "created")
        self.assertEqual(assess_kyc(parsed, {"state": "not_flagged"}), "required")

    def test_status_unknown_and_http_error_never_become_not_required(self):
        for reply in [Reply(200, {}), Reply(200, {"status": "future_state"}),
                      Reply(200, {"status": None}), Reply(429, reason="rate_limited")]:
            self.assertEqual(subscription_kyc(reply)["status"], "unknown")

    def test_verified_is_a_clear_state(self):
        self.assertEqual(assess_kyc(subscription_kyc(Reply(200, {"status": "verified"})),
                                    {"state": "not_flagged"}), "clear")

    def test_portal_null_requires_organization_binding(self):
        self.assertEqual(portal_kyc(Reply(200, {"hold_notice": None}), "example-org")["state"], "unknown")
        data = {"resolved_org_uuid": "example-org", "hold_notice": None}
        self.assertEqual(portal_kyc(Reply(200, data), "example-org")["state"], "not_flagged")
        data = {"account": {"memberships": [{"organization": {"uuid": "example-org"}}]}, "hold_notice": None}
        self.assertEqual(portal_kyc(Reply(200, data), "example-org")["state"], "not_flagged")

    def test_missing_hold_field_is_unknown(self):
        self.assertEqual(portal_kyc(Reply(200, {"resolved_org_uuid": "example-org"}), "example-org")["reason"], "bad_response")

    def test_identity_and_combined_holds_are_required(self):
        for kind in ["kyc", "both"]:
            parsed = portal_kyc(Reply(200, {"hold_notice": notice(kind)}), "example-org")
            self.assertEqual(parsed["state"], "required")
            self.assertEqual(parsed["verificationUrl"], "https://portal.anthropic.com/")
            self.assertIs(parsed["adminRequired"], False)
            normalized = normalize_restriction({"status": "alive", "kyc": {"status": "not_required"}, "portalKyc": parsed})
            self.assertEqual(normalized["status"], "alive-but-restricted")

    def test_business_only_hold_is_not_called_identity_kyc_or_clear(self):
        parsed = portal_kyc(Reply(200, {"hold_notice": notice("kyb")}), "example-org")
        self.assertEqual(parsed["state"], "unknown")
        self.assertEqual(parsed["reason"], "non_kyc_hold")

    def test_cross_organization_and_account_data_rejected(self):
        for data in [{"resolved_org_uuid": "other", "hold_notice": None},
                     {"hold_notice": notice(org="other")}]:
            self.assertEqual(portal_kyc(Reply(200, data), "example-org")["reason"], "org_mismatch")
        data = {"resolved_org_uuid": "example-org", "hold_notice": None, "account": {"uuid": "other-account"}}
        self.assertEqual(portal_kyc(Reply(200, data), "example-org", account_uuid="expected-account")["reason"], "account_mismatch")

    def test_malformed_hold_never_becomes_clear(self):
        for raw in [{}, False, "required", {"org": {"uuid": "example-org"}, "withheld": []}]:
            parsed = portal_kyc(Reply(200, {"hold_notice": raw}), "example-org")
            self.assertEqual(parsed["state"], "unknown")

    def test_verification_link_hosts_and_schemes(self):
        for url in ["https://portal.anthropic.com/verify", "https://inquiry.withpersona.com/verify?inquiry-id=example"]:
            self.assertEqual(verification_url(url), url)
        for url in ["javascript:alert(1)", "http://portal.anthropic.com/", "https://portal.anthropic.com.evil.example/",
                    "https://portal.anthropic.com@evil.example/", "https://portal.anthropic.com:444/", "https://evil.example/"]:
            self.assertIsNone(verification_url(url))

    def test_transport_accepts_only_specific_api_routes(self):
        self.assertTrue(allowed_path(portal_path("example-org")))
        self.assertTrue(allowed_path("/api/organizations/example-org/kyc_status"))
        for path in ["https://evil.example/api/account", "//evil.example/api/account", "/edge-api/bootstrap",
                     "/api/organizations/example-org/kyc_status?redirect=evil", "/api/logout"]:
            self.assertFalse(allowed_path(path))


if __name__ == "__main__":
    unittest.main()
