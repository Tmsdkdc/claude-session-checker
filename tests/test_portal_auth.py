from copy import deepcopy
import json
from pathlib import Path
import sys
import threading
import unittest
from unittest.mock import patch

import requests

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from portal_refresh import PORTAL_ORIGIN, SERVICE, PortalTransport, refresh_portal_one

KEY = "sk-ant-sid01-isolated-auth-key"
ORG = "org-example"
ACCOUNT = {"uuid": "account-example", "memberships": [{"organization": {"uuid": ORG}}]}
BOOTSTRAP = {"account": deepcopy(ACCOUNT), "hold_notice": None}
BASE = {"index": 0, "status": "alive", "statusCode": 200, "accountUuid": ACCOUNT["uuid"],
        "orgUuid": ORG, "kyc": {"status": "not_required"}, "portalKyc": {"state": "not_flagged"},
        "checks": {}, "warnings": [], "reason": None}


class Response:
    def __init__(self, data, code=200, *, cookies=None, headers=None):
        self.status_code, self.data = code, data
        self.cookies = cookies or requests.cookies.RequestsCookieJar()
        self.headers = headers or {}

    def __enter__(self):
        return self

    def __exit__(self, *_):
        pass

    def iter_content(self, size):
        body = json.dumps(self.data).encode()
        for i in range(0, len(body), size):
            yield body[i:i+size]


class Session:
    def __init__(self, replies, *, after_get=None):
        self.replies = list(replies)
        self.calls = []
        self.cookies = requests.cookies.RequestsCookieJar()
        self.headers = {}
        self.closed = False
        self.after_get = after_get

    def get(self, url, **kwargs):
        self.calls.append(("GET", url, kwargs))
        response = self.replies.pop(0)
        if isinstance(response, Exception):
            raise response
        self.cookies.update(response.cookies)  # Match requests.Session's cookie extraction.
        if self.after_get:
            self.after_get()
        return response

    def post(self, url, **kwargs):
        self.calls.append(("POST", url, kwargs))
        response = self.replies.pop(0)
        self.cookies.update(response.cookies)
        return response

    def close(self):
        self.closed = True


class PortalAuthTests(unittest.TestCase):
    def create(self, replies, **kwargs):
        session = Session(replies, **kwargs)
        with patch("portal_refresh.requests.Session", return_value=session):
            transport = PortalTransport(KEY)
        return transport, session

    def test_session_key_only_initializes_official_context_and_learns_routing_cookie(self):
        cookies = requests.cookies.RequestsCookieJar()
        cookies.set("routingHint", "isolated-routing", domain="portal.anthropic.com", path="/")
        transport, session = self.create([Response(ACCOUNT), Response(BOOTSTRAP, cookies=cookies)])
        reply = transport.initialize_context(ORG, account_uuid=ACCOUNT["uuid"])
        self.assertEqual(reply.code, 200)
        self.assertIsNone(reply.reason)
        self.assertNotIn("Cookie", session.headers)
        self.assertEqual(transport.authentication["cookieNames"], ["routingHint", "sessionKey", "trustPortalLastActiveOrg"])
        self.assertTrue(transport.authentication["restAuthenticated"])
        self.assertTrue(transport.authentication["accountMatched"])
        self.assertTrue(transport.authentication["organizationConfirmed"])
        self.assertEqual(session.calls[0][1], PORTAL_ORIGIN + "/api/account")
        self.assertEqual(session.calls[1][1], PORTAL_ORIGIN + "/api/bootstrap/" + ORG + "/app_start?statsig_hashing_algorithm=djb2&growthbook_format=sdk&include_system_prompts=false")
        self.assertTrue(all(not call[2]["allow_redirects"] for call in session.calls))
        self.assertNotIn(KEY, json.dumps(transport.authentication))
        self.assertNotIn("isolated-routing", json.dumps(transport.authentication))

    def test_server_rotated_session_replaces_seed_without_shadow_cookie_header(self):
        cookies = requests.cookies.RequestsCookieJar()
        cookies.set("sessionKey", "rotated-isolated-key", domain=".anthropic.com", path="/", secure=True)
        transport, session = self.create([Response(ACCOUNT, cookies=cookies), Response(BOOTSTRAP)])
        self.assertIsNone(transport.initialize_context(ORG, account_uuid=ACCOUNT["uuid"]).reason)
        self.assertEqual([(c.name, c.value) for c in session.cookies if c.name == "sessionKey"], [("sessionKey", "rotated-isolated-key")])
        self.assertNotIn("Cookie", session.headers)
        self.assertNotIn("rotated-isolated-key", json.dumps(transport.authentication))

    def test_rpc_401_after_valid_rest_context_is_distinguished(self):
        context_headers = {"anthropic-organization-id": ORG, "anthropic-workspace-id": "workspace-isolated"}
        transport, session = self.create([Response(ACCOUNT), Response(BOOTSTRAP),
                                         Response({"code": "unauthenticated", "message": "authentication failed"}, 401, headers=context_headers)])
        transport.initialize_context(ORG, account_uuid=ACCOUNT["uuid"])
        reply = transport.call("GetPortalPassport", {"olid": {"orgId": ORG}}, ORG)
        self.assertEqual(reply.reason, "portal_rpc_auth_rejected")
        self.assertTrue(transport.authentication["restAuthenticated"])
        self.assertFalse(transport.authentication["rpcAuthenticated"])
        self.assertTrue(transport.rpc_context["organizationMatchesSelected"])
        self.assertTrue(transport.rpc_context["workspaceHeaderPresent"])
        self.assertEqual(len(session.calls), 3)

    def test_rest_401_stops_before_bootstrap_and_rpc(self):
        transport, session = self.create([Response({"error": {"type": "permission_error"}}, 401)])
        with patch("portal_refresh.check_one", return_value=deepcopy(BASE)):
            result = refresh_portal_one({"index": 0, "sessionKey": KEY}, transport_factory=lambda *a, **k: transport)
        self.assertEqual(result["refreshOutcome"], "portal_auth_required")
        self.assertEqual(result["statusCode"], 401)
        self.assertEqual(result["sessionStatusCode"], 200)
        self.assertEqual(result["detectionStatus"], "alive")
        self.assertEqual(len(session.calls), 1)
        self.assertFalse(result["portalRefresh"]["authentication"]["restAuthenticated"])
        self.assertTrue(session.closed)

    def test_account_mismatch_stops_before_bootstrap(self):
        transport, session = self.create([Response({**ACCOUNT, "uuid": "other-account"})])
        self.assertEqual(transport.initialize_context(ORG, account_uuid=ACCOUNT["uuid"]).reason, "account_mismatch")
        self.assertEqual(len(session.calls), 1)

    def test_bootstrap_wrong_account_or_organization_stops_before_rpc(self):
        for change, reason in [({"account": {**ACCOUNT, "uuid": "other-account"}}, "account_mismatch"),
                               ({"resolved_org_uuid": "other-org"}, "org_mismatch")]:
            transport, session = self.create([Response(ACCOUNT), Response({**BOOTSTRAP, **change})])
            self.assertEqual(transport.initialize_context(ORG, account_uuid=ACCOUNT["uuid"]).reason, reason)
            self.assertEqual(len(session.calls), 2)

    def test_no_redirects_or_off_origin_context_paths(self):
        transport, session = self.create([Response({}, 302, headers={"Location": "https://evil.invalid/"})])
        self.assertEqual(transport.initialize_context(ORG).reason, "redirect")
        self.assertEqual(len(session.calls), 1)
        with self.assertRaises(ValueError):
            transport._read_context("https://evil.invalid/", ORG)
        with self.assertRaises(ValueError):
            transport._read_context("/api/auth/verify_magic_link", ORG)

    def test_cancellation_between_read_only_initialization_requests(self):
        stop = threading.Event()
        transport, session = self.create([Response(ACCOUNT)], after_get=stop.set)
        self.assertEqual(transport.initialize_context(ORG, stop_event=stop).reason, "cancelled")
        self.assertEqual(len(session.calls), 1)

    def test_bootstrap_uses_larger_limit_than_rpc(self):
        transport, _ = self.create([Response(ACCOUNT), Response({**BOOTSTRAP, "localizations": "x"*(600*1024)})])
        self.assertIsNone(transport.initialize_context(ORG, account_uuid=ACCOUNT["uuid"]).reason)

    def test_successful_rpc_after_initialization_does_not_require_extra_cookie(self):
        passport = {"passport": {"id": "passport-example"}, "links": [{"olid": {"orgId": ORG}}]}
        transport, session = self.create([Response(ACCOUNT), Response(BOOTSTRAP), Response(passport)])
        transport.initialize_context(ORG, account_uuid=ACCOUNT["uuid"])
        reply = transport.call("GetPortalPassport", {"olid": {"orgId": ORG}}, ORG)
        self.assertEqual(reply.data, passport)
        self.assertTrue(transport.authentication["rpcAuthenticated"])
        self.assertEqual(session.calls[-1][1], PORTAL_ORIGIN + "/" + SERVICE + "/GetPortalPassport")
        self.assertEqual(transport.authentication["credentialSource"], "session-key")

    def test_initialization_timeout_does_not_reuse_prior_200_status(self):
        transport, session = self.create([Response(ACCOUNT), requests.Timeout()])
        with patch("portal_refresh.check_one", return_value=deepcopy(BASE)):
            result = refresh_portal_one({"index": 0, "sessionKey": KEY}, transport_factory=lambda *a, **k: transport)
        self.assertEqual(result["reason"], "timeout")
        self.assertIsNone(result["statusCode"])
        self.assertEqual(result["sessionStatusCode"], 200)
        self.assertEqual(len(session.calls), 2)
        self.assertFalse(result["portalRefresh"]["requests"])

    def test_malformed_bootstrap_never_allows_rpc_or_mutation(self):
        transport, session = self.create([Response(ACCOUNT), Response({"unrecognized": True})])
        self.assertEqual(transport.initialize_context(ORG, account_uuid=ACCOUNT["uuid"]).reason, "bad_response")
        self.assertEqual(len(session.calls), 2)


if __name__ == "__main__":
    unittest.main()
