import json
from pathlib import Path
import sys
import unittest
from unittest.mock import MagicMock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from checker import (Reply, WebTransport, check_one, normalize_restriction, parse_keys,
                     summarize, validate_items)
from kyc import portal_path

KEY = "sk-ant-sid01-synthetic-test-credential"
ORG = {"uuid": "example-org", "name": "Example Org", "capabilities": ["chat"],
       "rate_limit_tier": "default_claude_ai", "billing_type": "none",
       "created_at": "2024-01-01T00:00:00Z"}


class FakeTransport:
    def __init__(self, replies):
        self.replies, self.paths, self.closed = replies, [], False

    def get(self, path):
        self.paths.append(path)
        return self.replies[path]

    def close(self):
        self.closed = True


def run_check(org_reply=None, account_reply=None, subscription_reply=None, portal_reply=None, **kwargs):
    transport = FakeTransport({
        "/api/organizations": org_reply or Reply(200, [ORG]),
        "/api/account": account_reply or Reply(200, {"email_address": "demo@example.invalid"}),
        "/api/organizations/example-org/usage": Reply(429, reason="rate_limited"),
        "/api/organizations/example-org/kyc_status": subscription_reply or Reply(200, {"status": "not_required"}),
        portal_path("example-org"): portal_reply or Reply(200, {"resolved_org_uuid": "example-org", "hold_notice": None}),
    })
    result = check_one({"index": 0, "sessionKey": KEY}, transport_factory=lambda *_: transport, **kwargs)
    return result, transport


class CheckerTests(unittest.TestCase):
    def test_extract_deduplicate_and_delimiter(self):
        text = f"email----password----{KEY}----end\nCookie: sessionKey={KEY}; more=1"
        self.assertEqual(parse_keys(text), [KEY])

    def test_validate_duplicate_and_boolean_indices(self):
        for items in [[{"index": True, "sessionKey": KEY}],
                      [{"index": 0, "sessionKey": KEY}] * 2, [], "not a list"]:
            with self.assertRaises(ValueError):
                validate_items(items)

    def test_success_checks_both_kyc_sources_and_omits_credentials(self):
        result, transport = run_check()
        self.assertEqual(result["status"], "alive")
        self.assertEqual(result["planTier"], "default_claude_ai")
        self.assertEqual(result["kyc"]["status"], "not_required")
        self.assertEqual(result["portalKyc"]["state"], "not_flagged")
        self.assertEqual(result["kycAssessment"], "clear")
        self.assertNotIn(KEY, json.dumps(result))
        self.assertEqual(transport.paths, ["/api/organizations", "/api/account",
                                         "/api/organizations/example-org/kyc_status", portal_path("example-org")])
        self.assertTrue(transport.closed)

    def test_invalid_format_does_not_send_request(self):
        factory = MagicMock()
        result = check_one({"index": 2, "sessionKey": KEY + "\r\nInjected: yes"}, transport_factory=factory)
        self.assertEqual(result["reason"], "input_format")
        factory.assert_not_called()

    def test_explicit_auth_rejections(self):
        for reply in [Reply(401, {"error": "unauthorized"}),
                      Reply(403, {"error": {"details": {"error_code": "account_session_invalid"}}})]:
            result, _ = run_check(reply)
            self.assertEqual(result["status"], "invalid")

    def test_generic_403_is_not_invalid(self):
        result, _ = run_check(Reply(403, {"error": {"type": "permission_error"}}))
        self.assertEqual(result["status"], "error")
        self.assertEqual(result["reason"], "forbidden_unconfirmed")

    def test_temporary_errors_are_not_invalid(self):
        for reply in [Reply(403, reason="cloudflare_challenge"), Reply(None, reason="timeout"),
                      Reply(429, reason="rate_limited", retry_after="60"), Reply(502, reason="upstream_error")]:
            result, _ = run_check(reply)
            self.assertEqual(result["status"], "error")
            self.assertEqual(result["reason"], reply.reason)

    def test_unknown_organization_response_is_not_alive(self):
        for body in [[], {}, [{"not_uuid": "x"}], [None]]:
            result, _ = run_check(Reply(200, body))
            self.assertEqual(result["status"], "error")

    def test_optional_failures_preserve_confirmed_session(self):
        result, _ = run_check(account_reply=Reply(502, reason="upstream_error"), include_usage=True)
        self.assertEqual(result["status"], "alive")
        self.assertIn("usage_unavailable:rate_limited", result["warnings"])
        self.assertIn("account_details_unavailable:upstream_error", result["warnings"])

    def test_changed_auth_is_not_reported_alive(self):
        result, _ = run_check(account_reply=Reply(401, {"error": "unauthorized"}))
        self.assertEqual(result["status"], "error")
        self.assertEqual(result["reason"], "session_changed_during_check")

    def test_kyc_failures_preserve_session_and_never_become_clear(self):
        result, _ = run_check(subscription_reply=Reply(403, reason="cloudflare_challenge"),
                              portal_reply=Reply(200, {"account": {}}))
        self.assertEqual(result["status"], "alive")
        self.assertEqual(result["kycAssessment"], "unknown")
        self.assertEqual(result["kyc"]["reason"], "cloudflare_challenge")
        self.assertEqual(result["portalKyc"]["reason"], "bad_response")

    def test_subscription_kyc_requires_restriction_even_if_portal_fails(self):
        result, _ = run_check(subscription_reply=Reply(200, {"status": "created"}),
                              portal_reply=Reply(503, reason="upstream_error"))
        self.assertEqual(result["status"], "alive-but-restricted")
        self.assertEqual(result["kycAssessment"], "required")

    def test_kyc_auth_change_and_skip_option(self):
        changed, transport = run_check(subscription_reply=Reply(401, {"error": "unauthorized"}))
        self.assertEqual(changed["status"], "error")
        self.assertNotIn(portal_path("example-org"), transport.paths)
        skipped, transport = run_check(include_kyc=False)
        self.assertEqual(skipped["kycAssessment"], "not_checked")
        self.assertEqual(len(transport.paths), 2)

    def test_choose_chat_org_and_matching_membership(self):
        account = {"memberships": [
            {"organization": {"uuid": "other"}, "user_rate_limit_tier": "wrong-tier"},
            {"organization": {"uuid": "example-org"}, "user_rate_limit_tier": "default_claude_max_5x", "seat_tier": "premium"},
        ]}
        result, _ = run_check(Reply(200, [{"uuid": "other", "capabilities": []}, ORG]), Reply(200, account))
        self.assertEqual(result["orgUuid"], "example-org")
        self.assertEqual(result["planTier"], "default_claude_max_5x")
        self.assertEqual(result["organizationCount"], 2)

    def test_frontend_kyc_normalization_and_statistics(self):
        clear = normalize_restriction({"status": "alive", "kyc": {"status": "unknown"}})
        restricted = normalize_restriction({"status": "alive", "portalKyc": {"state": "required"}})
        self.assertEqual(clear["status"], "alive")
        self.assertEqual(restricted["status"], "alive-but-restricted")
        self.assertEqual(summarize([clear, restricted, {"status": "error"}]),
                         {"total": 3, "alive": 1, "restricted": 1, "invalid": 0, "error": 1})


class TransportTests(unittest.TestCase):
    def reply(self, code, body, headers=None):
        response = MagicMock()
        response.__enter__.return_value = response
        response.status_code, response.headers = code, headers or {}
        response.iter_content.return_value = [body]
        return response

    def test_cloudflare_html_not_classified_as_auth(self):
        transport = WebTransport(KEY)
        with patch.object(transport.session, "get", return_value=self.reply(403, b"<html>Just a moment</html>")) as get:
            reply = transport.get("/api/organizations")
            self.assertEqual(reply.reason, "cloudflare_challenge")
            self.assertFalse(get.call_args.kwargs["allow_redirects"])
            self.assertEqual(get.call_args.args[0], "https://claude.ai/api/organizations")
        transport.close()

    def test_redirect_nonjson_and_size_limit(self):
        for response, expected in [(self.reply(302, b""), "redirect"),
                                   (self.reply(401, b"<html>login</html>"), "non_json_response"),
                                   (self.reply(200, b"x" * (512 * 1024 + 1)), "response_too_large")]:
            transport = WebTransport(KEY)
            with patch.object(transport.session, "get", return_value=response):
                self.assertEqual(transport.get("/api/organizations").reason, expected)
            transport.close()

    def test_large_bootstrap_has_its_own_bounded_limit(self):
        body = json.dumps({"resolved_org_uuid": "example-org", "hold_notice": None,
                           "unrelated_feature_data": "x" * (600 * 1024)}).encode()
        transport = WebTransport(KEY)
        with patch.object(transport.session, "get", return_value=self.reply(200, body)):
            reply = transport.get(portal_path("example-org"))
            self.assertIsNone(reply.reason)
            self.assertEqual(reply.size_bytes, len(body))
        with patch.object(transport.session, "get", return_value=self.reply(200, b"x" * (8 * 1024 * 1024 + 1))):
            self.assertEqual(transport.get(portal_path("example-org")).reason, "response_too_large")
        transport.close()


if __name__ == "__main__":
    unittest.main()
