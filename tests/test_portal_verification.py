from copy import deepcopy
from datetime import datetime, timezone
from pathlib import Path
import sys
import threading
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from checker import Reply, check_one
from portal_verification import evaluate_records, inspect_portal_verification

NOW = datetime(2026, 11, 19, tzinfo=timezone.utc)
PASSPORT = {"passport": {"id": "passport-example"}, "links": [{"olid": {"orgId": "org-example"}}]}
VERIFIED = {"verificationId": "verification-example", "verificationType": "VERIFICATION_TYPE_KYC",
            "state": "PORTAL_VERIFICATION_STATE_VERIFIED", "completedAt": "2026-11-18T00:00:00Z",
            "validUntil": "2027-11-18T00:00:00Z"}


def evaluate(records=(), *, passport=None, holds=None):
    return evaluate_records(passport or deepcopy(PASSPORT), {"verifications": list(records)},
                            holds or {"openHolds": []}, now=NOW)


class VerificationTests(unittest.TestCase):
    def test_regular_checker_flag_adds_evidence_without_changing_hold(self):
        class Web:
            def get(self, path):
                if path == "/api/organizations":
                    return Reply(200, [{"uuid": "org-example", "capabilities": ["chat"]}])
                if path == "/api/account":
                    return Reply(200, {"uuid": "account-example"})
                if path.endswith("/kyc_status"):
                    return Reply(200, {"status": "not_required"})
                return Reply(200, {"resolved_org_uuid": "org-example", "hold_notice": None})

            def close(self):
                pass

        for include_kyc, deep in [(True, True), (True, False), (False, True)]:
            with patch("portal_verification.inspect_portal_verification", return_value={"status": "verified", "currentVerified": True, "statusCode": 200, "reason": None}) as inspect:
                result = check_one({"index": 0, "sessionKey": "sk-ant-sid01-isolated-key-example"},
                    include_kyc=include_kyc, include_portal_verification=deep, transport_factory=lambda *a: Web())
            self.assertEqual(inspect.call_count, int(include_kyc and deep))
            if include_kyc and deep:
                self.assertEqual(result["portalKyc"]["state"], "not_flagged")
                self.assertEqual(result["portalVerification"]["status"], "verified")
                self.assertEqual(result["status"], "alive")

    def test_no_hold_and_generic_account_verified_flags_do_not_prove_kyc(self):
        result = evaluate(passport={**PASSPORT, "account": {"is_verified": True, "completed_verification_at": "2026-11-18T00:00:00Z"}})
        self.assertEqual(result["status"], "no_record")
        self.assertIsNone(result["currentVerified"])

        self.assertIsNone(result["everVerified"])

    def test_explicit_identity_verified_with_validity_is_passed(self):
        result = evaluate([VERIFIED])
        self.assertEqual(result["status"], "verified")
        self.assertTrue(result["currentVerified"])
        self.assertTrue(result["everVerified"])
        self.assertNotIn("providerFlow", str(result))

    def test_kyb_and_application_approval_are_not_identity_verification(self):
        for kind in ["VERIFICATION_TYPE_KYB", "VERIFICATION_TYPE_USECASE_FORM_CYBER"]:
            self.assertEqual(evaluate([{**VERIFIED, "verificationType": kind}])["status"], "no_record")

    def test_unknown_type_is_not_inferred_from_persona_provider(self):
        result = evaluate([{**VERIFIED, "verificationType": "opaque-server-type", "providerRef": {"type": "PROVIDER_PERSONA"}}])
        self.assertEqual(result["status"], "unknown")
        self.assertIsNone(result["currentVerified"])

    def test_official_hold_kind_binds_opaque_identity_type(self):
        row = {**VERIFIED, "verificationType": "opaque-server-type"}
        hold = {"openHolds": [{"checks": [{"verificationId": row["verificationId"], "verificationType": row["verificationType"],
            "kind": "HOLD_CHECK_KIND_KYC", "state": 3, "subState": "HOLD_CHECK_SUB_STATE_VERIFIED"}]}]}
        self.assertEqual(evaluate([row], holds=hold)["status"], "verified")

    def test_expired_verified_record_preserves_past_pass_without_current_pass(self):
        result = evaluate([{**VERIFIED, "validUntil": "2026-11-18T00:00:00Z"}])
        self.assertEqual(result["status"], "expired")
        self.assertIs(result["currentVerified"], False)
        self.assertTrue(result["everVerified"])
        hold = {"openHolds": [{"checks": [{"verificationId": VERIFIED["verificationId"],
            "kind": 1, "state": 3, "subState": 10}]}]}
        result = evaluate([{**VERIFIED, "validUntil": "2026-11-18T00:00:00Z"}], holds=hold)
        self.assertEqual(result["status"], "expired")

    def test_future_completion_or_malformed_validity_never_passes(self):
        self.assertEqual(evaluate([{**VERIFIED, "completedAt": "2027-01-01T00:00:00Z"}])["status"], "unknown")
        for value in ["not-a-date", "2027-01-01", 123]:
            with self.assertRaises((ValueError, TypeError)):
                evaluate([{**VERIFIED, "validUntil": value}])

    def test_current_review_overrides_older_verified_record_and_keeps_history(self):
        passport = {**PASSPORT, "verifications": [{"id": VERIFIED["verificationId"], "verificationType": "VERIFICATION_TYPE_KYC",
            "status": "VERIFICATION_STATUS_VERIFIED", "verifiedAt": "2026-11-17T00:00:00Z"}]}
        result = evaluate([{**VERIFIED, "state": "PORTAL_VERIFICATION_STATE_UNDER_REVIEW"}], passport=passport)
        self.assertEqual(result["status"], "in_review")
        self.assertTrue(result["everVerified"])
        self.assertIs(result["currentVerified"], False)

    def test_conflicting_duplicate_and_foreign_passport_are_rejected(self):
        with self.assertRaises(ValueError):
            evaluate([VERIFIED, {**VERIFIED, "state": 4}])
        with self.assertRaises(ValueError):
            evaluate(passport={**PASSPORT, "verifications": [{"id": "v", "passportId": "other", "verificationType": "kyc", "status": 2}]})
        with self.assertRaises(ValueError):
            evaluate([{**VERIFIED, "passportId": "other"}])

    def test_multiple_current_states_do_not_become_global_verified(self):
        result = evaluate([VERIFIED, {**VERIFIED, "verificationId": "other-verification", "state": 1}])
        self.assertEqual(result["status"], "unknown")
        self.assertTrue(result["everVerified"])
        self.assertIsNone(result["currentVerified"])

    def test_numeric_states_and_proto3_empty_list(self):
        self.assertEqual(evaluate([{**VERIFIED, "state": 3}])["status"], "verified")
        self.assertEqual(evaluate_records(PASSPORT, {}, {}, now=NOW)["status"], "no_record")

    def test_read_only_rpc_flow_and_auth_failure_preserve_unknown(self):
        calls = []

        class Transport:
            authentication = {"restAuthenticated": True, "rpcAuthenticated": True}

            def __init__(self, *a, **k):
                pass

            def initialize_context(self, *a, **k):
                return Reply(200)

            def call(self, method, payload, org):
                calls.append(method)
                return Reply(200, {"GetPortalPassport": PASSPORT, "ListVerifications": {"verifications": [VERIFIED]}, "ListOpenHolds": {}}[method])

            def close(self):
                pass

        base = {"status": "alive", "orgUuid": "org-example", "accountUuid": "account-example", "portalKyc": {"state": "not_flagged"}}
        result = inspect_portal_verification(base, {"sessionKey": "isolated-key"}, transport_factory=Transport)
        self.assertEqual(calls, ["GetPortalPassport", "ListVerifications", "ListOpenHolds"])
        self.assertEqual(result["status"], "verified")
        self.assertTrue(result["readOnly"])
        self.assertEqual(base["portalKyc"]["state"], "not_flagged")

        class Rejected(Transport):
            def call(self, *a):
                return Reply(401, reason="portal_rpc_auth_rejected")

        result = inspect_portal_verification(base, {"sessionKey": "isolated-key"}, transport_factory=Rejected)
        self.assertEqual(result["status"], "unknown")
        self.assertEqual(result["reason"], "portal_rpc_auth_rejected")
        self.assertIsNone(result["currentVerified"])
        with patch.object(Transport, "call") as call:
            result = inspect_portal_verification({**base, "accountUuid": None}, {"sessionKey": "isolated-key"}, transport_factory=Transport)
        self.assertEqual(result["reason"], "account_unconfirmed")
        self.assertFalse(call.called)


if __name__ == "__main__":
    unittest.main()
