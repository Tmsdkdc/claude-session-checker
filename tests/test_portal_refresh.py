from collections import deque
from copy import deepcopy
from pathlib import Path
import sys
import threading
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from checker import Reply
from portal_refresh import (PORTAL_ORIGIN, SERVICE, PortalTransport, cookie_header,
                            parse_hold_checks, refresh_portal_one)

KEY = "sk-ant-sid01-isolated-portal-test-key"
COOKIE = "sessionKey=isolated-portal-cookie; device=isolated"
URL = "https://inquiry.withpersona.com/verify?inquiry-id=inq_isolated"
BASE = {"index": 0, "status": "alive-but-restricted", "statusCode": 200, "orgUuid": "org-example",
        "reason": None, "kyc": {"status": "not_required"}, "portalKyc": {"state": "required",
        "verificationUrl": "https://portal.anthropic.com/verify?org=org-example"}, "checks": {}, "warnings": []}
CHECK = {"verificationId": "verification-example", "kind": "HOLD_CHECK_KIND_KYC",
         "subState": "HOLD_CHECK_SUB_STATE_EXPIRED_RESUMABLE", "actions": ["HOLD_CHECK_ACTION_CONTINUE"]}
PASSPORT = {"passport": {"id": "passport-example"}, "links": [
    {"passportId": "passport-example", "olid": {"orgId": "org-example"}}]}


def holds(check=None):
    return {"openHolds": [{"holdId": "hold-example", "liftMethod": "HOLD_LIFT_METHOD_VERIFY",
                           "checks": [deepcopy(CHECK if check is None else check)]}]}


def started(flow=None):
    return {"check": deepcopy(CHECK), "providerRef": {"type": "PROVIDER_PERSONA", "referenceId": "inq_isolated"},
            "providerFlow": {"hostedUrl": URL, "sessionToken": "sensitive-isolated-token"} if flow is None else flow}


class Backend:
    def __init__(self, replies=None):
        self.replies = deque(replies or [Reply(200, PASSPORT), Reply(200, holds()), Reply(200, started())])
        self.calls, self.closed, self.cookies = [], False, []

    def factory(self, key, timeout, *, portal_cookie):
        self.cookies.append(portal_cookie)
        owner = self

        class Transport:
            def call(self, method, payload, org):
                owner.calls.append((method, deepcopy(payload), org))
                return owner.replies.popleft()

            def close(self):
                owner.closed = True

        return Transport()

    def run(self, **kwargs):
        with patch("portal_refresh.check_one", return_value=deepcopy(BASE)):
            return refresh_portal_one({"index": 0, "sessionKey": KEY}, transport_factory=self.factory, **kwargs)


class PortalRefreshTests(unittest.TestCase):
    def test_independent_flow_exact_payload_and_only_real_hosted_url(self):
        backend = Backend()
        result = backend.run()
        self.assertEqual([c[0] for c in backend.calls], ["GetPortalPassport", "ListOpenHolds", "StartHoldCheck"])
        self.assertEqual(backend.calls[0][1], {"olid": {"orgId": "org-example"}})
        self.assertEqual(backend.calls[2][1], {"passportId": "passport-example", "holdId": "hold-example", "verificationId": "verification-example"})
        self.assertEqual(result["refreshOutcome"], "portal_refreshed")
        self.assertEqual(result["links"], [{"kind": "portal", "url": URL, "source": "portal-rpc", "stale": False}])
        self.assertNotIn("sensitive-isolated-token", str(result))
        self.assertNotIn(KEY, str(result))
        self.assertTrue(backend.closed)

    def test_proto3_empty_holds_means_no_pending_identity_checks(self):
        for data in [{}, {"openHolds": []}]:
            backend = Backend([Reply(200, PASSPORT), Reply(200, data)])
            self.assertEqual(backend.run()["refreshOutcome"], "portal_not_needed")
            self.assertEqual(len(backend.calls), 2)

    def test_portal_auth_failure_preserves_claude_session_and_old_entry_is_stale(self):
        backend = Backend([Reply(401, reason="portal_auth_required")])
        result = backend.run()
        self.assertEqual(result["status"], "error")
        self.assertEqual(result["detectionStatus"], "alive-but-restricted")
        self.assertEqual(result["sessionStatusCode"], 200)
        self.assertEqual(result["statusCode"], 401)
        self.assertEqual(result["refreshOutcome"], "portal_auth_required")
        self.assertTrue(result["links"][0]["stale"])
        self.assertEqual(len(backend.calls), 1)

    def test_mismatched_passport_org_stops_before_holds_and_mutation(self):
        data = deepcopy(PASSPORT)
        data["links"][0]["olid"]["orgId"] = "other-org"
        backend = Backend([Reply(200, data)])
        self.assertEqual(backend.run()["reason"], "org_mismatch")
        self.assertEqual(len(backend.calls), 1)

    def test_business_checks_are_not_started_by_identity_tool(self):
        check = {**CHECK, "kind": "HOLD_CHECK_KIND_KYB"}
        backend = Backend([Reply(200, PASSPORT), Reply(200, holds(check))])
        self.assertEqual(backend.run()["refreshOutcome"], "portal_not_needed")
        self.assertEqual(len(backend.calls), 2)

    def test_waiting_final_denial_restart_caps_and_other_operator_never_start(self):
        for change, outcome in [
            ({"subState": "HOLD_CHECK_SUB_STATE_IN_REVIEW", "actions": ["HOLD_CHECK_ACTION_WAIT"]}, "portal_waiting"),
            ({"subState": "HOLD_CHECK_SUB_STATE_DENIED_FINAL", "actions": ["HOLD_CHECK_ACTION_START_AGAIN"]}, "portal_manual_action_required"),
            ({"actions": ["HOLD_CHECK_ACTION_START_AGAIN"]}, "portal_manual_action_required"),
            ({"attemptsCapped": True}, "portal_manual_action_required"),
            ({"startedBySomeoneElse": True}, "portal_manual_action_required"),
            ({"nextAllowedAt": "2099-01-01T00:00:00Z"}, "portal_manual_action_required"),
        ]:
            backend = Backend([Reply(200, PASSPORT), Reply(200, holds({**CHECK, **change}))])
            self.assertEqual(backend.run()["refreshOutcome"], outcome)
            self.assertEqual(len(backend.calls), 2)

    def test_start_action_is_supported_once_and_numeric_enums_parse(self):
        check = {**CHECK, "kind": 1, "subState": 1, "actions": [1]}
        backend = Backend([Reply(200, PASSPORT), Reply(200, holds(check)), Reply(200, started())])
        self.assertEqual(backend.run()["refreshAttempts"], 1)
        self.assertEqual(len(backend.calls), 3)

    def test_id_and_token_only_responses_do_not_invent_url_or_retry_mutation(self):
        backend = Backend([Reply(200, PASSPORT), Reply(200, holds()), Reply(200, started({"sessionToken": "secret"}))])
        result = backend.run()
        self.assertEqual(result["refreshOutcome"], "portal_missing_link")
        self.assertEqual(len(backend.calls), 3)
        self.assertFalse(any(not link["stale"] for link in result["links"]))
        self.assertNotIn('"sessionToken":', str(result))

    def test_wrong_check_and_untrusted_hosted_url_are_not_published(self):
        for flow in [{"hostedUrl": "https://evil.invalid/verify"}, {"hostedUrl": "https://evil.withpersona.com/verify"}]:
            backend = Backend([Reply(200, PASSPORT), Reply(200, holds()), Reply(200, started(flow))])
            self.assertEqual(backend.run()["refreshOutcome"], "portal_missing_link")
        data = started()
        data["check"]["verificationId"] = "other-verification"
        backend = Backend([Reply(200, PASSPORT), Reply(200, holds()), Reply(200, data)])
        self.assertEqual(backend.run()["reason"], "bad_response")

    def test_timeout_or_rate_limit_does_not_retry_start(self):
        for reply in [Reply(None, reason="timeout"), Reply(429, reason="rate_limited")]:
            backend = Backend([Reply(200, PASSPORT), Reply(200, holds()), reply])
            result = backend.run()
            self.assertEqual(result["status"], "error")
            self.assertEqual(result["refreshAttempts"], 1)
            self.assertEqual(len(backend.calls), 3)

    def test_cancellation_before_any_request(self):
        stop = threading.Event()
        stop.set()
        backend = Backend()
        self.assertEqual(backend.run(stop_event=stop)["status"], "cancelled")
        self.assertFalse(backend.calls)

    def test_cookie_is_passed_only_to_transport_and_never_output(self):
        backend = Backend()
        result = backend.run(portal_cookie=COOKIE)
        self.assertEqual(backend.cookies, [COOKIE])
        self.assertNotIn(COOKIE, str(result))

    def test_unknown_or_malformed_hold_is_not_reported_clear(self):
        for data in [{"future": []}, {"openHolds": None}, holds({**CHECK, "actions": ["HOLD_CHECK_ACTION_NEW"]})]:
            with self.assertRaises(ValueError):
                parse_hold_checks(data)

    def test_contact_only_hold_never_looks_like_no_kyc(self):
        data = {"openHolds": [{"holdId": "hold-example", "liftMethod": "HOLD_LIFT_METHOD_CONTACT_SUPPORT"}]}
        backend = Backend([Reply(200, PASSPORT), Reply(200, data)])
        self.assertEqual(backend.run()["refreshOutcome"], "portal_manual_action_required")
        self.assertEqual(len(backend.calls), 2)

    def test_status_changes_after_start_do_not_publish_old_provider_url(self):
        for sub_state, outcome in [("VERIFIED", "portal_not_needed"), ("IN_REVIEW", "portal_waiting")]:
            data = started()
            data["check"]["subState"] = "HOLD_CHECK_SUB_STATE_" + sub_state
            backend = Backend([Reply(200, PASSPORT), Reply(200, holds()), Reply(200, data)])
            result = backend.run()
            self.assertEqual(result["refreshOutcome"], outcome)
            self.assertFalse(any(link["source"] == "portal-rpc" for link in result["links"]))

    def test_cancellation_between_queries_prevents_start(self):
        stop = threading.Event()
        backend = Backend()
        factory = backend.factory

        def cancelling_factory(*args, **kwargs):
            transport = factory(*args, **kwargs)
            call = transport.call

            def cancelling_call(method, payload, org):
                reply = call(method, payload, org)
                if method == "ListOpenHolds":
                    stop.set()
                return reply

            transport.call = cancelling_call
            return transport

        with patch("portal_refresh.check_one", return_value=deepcopy(BASE)):
            result = refresh_portal_one({"index": 0, "sessionKey": KEY}, stop_event=stop,
                                        transport_factory=cancelling_factory)
        self.assertEqual(result["status"], "cancelled")
        self.assertEqual(len(backend.calls), 2)

    def test_transport_pins_origin_method_payload_no_redirect_and_tls(self):
        with patch("portal_refresh.requests.Session") as factory:
            response = factory.return_value.post.return_value.__enter__.return_value
            response.status_code = 200
            response.iter_content.return_value = [b'{}']
            response.headers = {}
            transport = PortalTransport(KEY)
            transport.call("ListOpenHolds", {"passportId": "passport-example"}, "org-example")
            args, kwargs = factory.return_value.post.call_args
            self.assertEqual(args[0], PORTAL_ORIGIN + "/" + SERVICE + "/ListOpenHolds")
            self.assertFalse(kwargs["allow_redirects"])
            self.assertNotIn("verify", kwargs)
            self.assertEqual(kwargs["headers"], {"X-Organization-Uuid": "org-example"})
            for method, payload in [("SubmitVerification", {}), ("https://evil.invalid/", {}), ("StartHoldCheck", {"passportId": "p", "holdId": "h", "verificationId": "v", "attemptRetry": True})]:
                with self.assertRaises(ValueError):
                    transport.call(method, payload, "org-example")
            transport.close()

    def test_cookie_rejects_headers_control_characters_and_duplicate_names(self):
        self.assertEqual(cookie_header("Cookie: a=b; c=d", KEY), "a=b; c=d")
        for value in ["a=b\r\nX-Host: evil", "a=b\na=c", "a=b; a=c", "not-a-cookie", 3, "a=" + "b"*16384]:
            with self.assertRaises(ValueError):
                cookie_header(value, KEY)


if __name__ == "__main__":
    unittest.main()
