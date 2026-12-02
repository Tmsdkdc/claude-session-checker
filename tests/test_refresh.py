from collections import deque
from pathlib import Path
import sys
import threading
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from checker import Reply
from kyc import allowed_path, inquiry_link, portal_path, subscription_path
from kyc_refresh import refresh_one, summarize_refresh

KEY = "sk-ant-sid01-synthetic-refresh-credential"
ORG = "example-org"
REFRESH_PATH = subscription_path(ORG, refresh=True)
FRESH_URL = "https://inquiry.withpersona.com/verify?inquiry-id=inq_example_fresh"
OLD_URL = "https://withpersona.com/verify?inquiry-id=inq_example_old"


class Backend:
    def __init__(self, replies=(), initial=None):
        self.paths, self.closed = [], 0
        self.replies = deque(replies)
        self.initial = initial or {"status": "created", "should_poll": True}

    def factory(self, *_):
        owner = self

        class Transport:
            def get(self, path):
                owner.paths.append(path)
                if path == "/api/organizations":
                    return Reply(200, [{"uuid": ORG, "capabilities": ["chat"]}])
                if path == "/api/account":
                    return Reply(200, {"uuid": "example-account", "email_address": "demo@example.invalid"})
                if path == subscription_path(ORG):
                    return Reply(200, owner.initial)
                if path == portal_path(ORG):
                    return Reply(200, {"resolved_org_uuid": ORG, "hold_notice": None})
                if path == REFRESH_PATH:
                    return owner.replies.popleft()
                raise AssertionError("Unexpected path")

            def close(self):
                owner.closed += 1

        return Transport()

    def run(self, **kwargs):
        return refresh_one({"index": 0, "sessionKey": KEY}, transport_factory=self.factory,
                           jitter_fn=lambda: 0, **kwargs)


class RefreshTests(unittest.TestCase):
    def test_getter_uses_only_upstream_urls(self):
        self.assertEqual(inquiry_link({"vendorInquiryUrl": FRESH_URL, "vendorInquiryId": "inq_example"}), (FRESH_URL, "upstream"))
        url, source = inquiry_link({"vendorInquiryId": "inq_example"})
        self.assertIsNone(url)
        self.assertIsNone(source)
        self.assertEqual(inquiry_link({"vendorInquiryId": "evil?redirect=https://evil.example"}), (None, None))

    def test_only_plain_refresh_endpoint_is_allowed(self):
        self.assertTrue(allowed_path(REFRESH_PATH))
        self.assertFalse(allowed_path(REFRESH_PATH + "&attempt_retry=true"))
        self.assertFalse(allowed_path(REFRESH_PATH + "&redirect=https://evil.example"))

    def test_direct_session_link_stops_retrying(self):
        backend = Backend([Reply(200, {"status": "created", "vendor_inquiry_url": FRESH_URL})])
        row = backend.run()
        self.assertEqual(row["status"], "ok")
        self.assertEqual(row["refreshOutcome"], "refreshed")
        self.assertEqual(row["links"][0]["url"], FRESH_URL)
        self.assertEqual(backend.paths.count(REFRESH_PATH), 1)
        self.assertEqual(backend.closed, 2)
        self.assertNotIn(KEY, str(row))

    def test_id_only_response_retries_until_upstream_returns_a_url(self):
        backend = Backend([Reply(200, {"status": "created", "vendor_inquiry_id": "inq_example"}),
                           Reply(200, {"status": "created", "vendor_inquiry_url": FRESH_URL})])
        row = backend.run(wait_fn=lambda _: False)
        self.assertEqual(row["links"][0]["url"], FRESH_URL)
        self.assertEqual(row["links"][0]["source"], "upstream")
        self.assertEqual(row["retries"], 1)

    def test_exactly_four_extra_rounds_and_backoff(self):
        backend = Backend([Reply(200, {"status": "created"})] * 5)
        delays = []
        row = backend.run(wait_fn=lambda delay: delays.append(delay) or False)
        self.assertEqual(row["refreshAttempts"], 5)
        self.assertEqual(row["retries"], 4)
        self.assertEqual(delays, [.4, .8, 1.6, 3.2])
        self.assertEqual(row["refreshOutcome"], "missing_link")

    def test_late_link_success(self):
        backend = Backend([Reply(200, {"status": "created"}), Reply(200, {"status": "created", "vendor_inquiry_url": FRESH_URL})])
        row = backend.run(wait_fn=lambda _: False)
        self.assertEqual(row["retries"], 1)
        self.assertEqual(row["refreshOutcome"], "refreshed")

    def test_clear_status_never_requests_refresh(self):
        for status in ["not_required", "verified", "approved", "completed"]:
            backend = Backend(initial={"status": status})
            row = backend.run()
            self.assertEqual(row["refreshOutcome"], "not_needed")
            self.assertNotIn(REFRESH_PATH, backend.paths)

    def test_new_clear_status_ends_refresh_loop(self):
        backend = Backend([Reply(200, {"status": "verified"})])
        row = backend.run()
        self.assertEqual(row["kyc"]["status"], "verified")
        self.assertEqual(row["refreshOutcome"], "not_needed")

    def test_rate_limit_is_not_automatically_retried_and_old_link_remains(self):
        backend = Backend([Reply(429, reason="rate_limited")], initial={"status": "created", "vendor_inquiry_url": OLD_URL})
        row = backend.run()
        self.assertEqual(row["status"], "error")
        self.assertEqual(row["reason"], "rate_limited")
        self.assertEqual(row["statusCode"], 429)
        self.assertEqual(row["sessionStatusCode"], 200)
        self.assertEqual(row["links"][0]["url"], OLD_URL)
        self.assertIs(row["links"][0]["stale"], True)
        self.assertEqual(backend.paths.count(REFRESH_PATH), 1)

    def test_retry_error_preserves_successful_kyc_and_marks_previous_link_stale(self):
        backend = Backend([Reply(200, {"status": "created"}), Reply(None, reason="timeout")],
                          initial={"status": "created", "vendor_inquiry_url": OLD_URL})
        row = backend.run(wait_fn=lambda _: False)
        self.assertEqual(row["status"], "ok")
        self.assertEqual(row["refreshOutcome"], "retained_after_retry_error")
        self.assertEqual(row["lastRefreshError"], "timeout")
        self.assertIsNone(row["statusCode"])
        self.assertEqual(row["kyc"]["status"], "created")
        self.assertIs(row["links"][0]["stale"], True)

    def test_unknown_initial_status_does_not_refresh(self):
        backend = Backend(initial={"status": "unrecognized_future_state"})
        row = backend.run()
        self.assertEqual(row["status"], "error")
        self.assertNotIn(REFRESH_PATH, backend.paths)

    def test_auth_rejection_during_refresh(self):
        backend = Backend([Reply(401, {"error": "unauthorized"})])
        row = backend.run()
        self.assertEqual(row["status"], "invalid")
        self.assertEqual(row["detectionStatus"], "invalid")
        self.assertEqual(row["statusCode"], 401)

    def test_cancel_before_refresh_and_during_backoff(self):
        stopped = threading.Event(); stopped.set()
        backend = Backend()
        self.assertEqual(backend.run(stop_event=stopped)["status"], "cancelled")
        self.assertEqual(backend.paths, [])
        backend = Backend([Reply(200, {"status": "created"})])
        row = backend.run(wait_fn=lambda _: True)
        self.assertEqual(row["status"], "cancelled")
        self.assertEqual(backend.paths.count(REFRESH_PATH), 1)

    def test_refresh_summary(self):
        summary = summarize_refresh([{"status": "ok", "links": [{"url": FRESH_URL}]},
                                     {"status": "ok", "refreshOutcome": "missing_link"}, {"status": "error"}])
        self.assertEqual((summary["ok"], summary["linked"], summary["missing"], summary["error"]), (2, 1, 1, 1))

    def test_retained_link_is_not_counted_as_currently_returned(self):
        summary = summarize_refresh([{"status": "error", "links": [{"url": OLD_URL, "stale": True}]}])
        self.assertEqual(summary["linked"], 0)
        self.assertEqual(summary["retained"], 1)


if __name__ == "__main__":
    unittest.main()
