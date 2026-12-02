import json
from pathlib import Path
import sys
import threading
import unittest

import requests

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from server import LocalServer


class ServerTests(unittest.TestCase):
    def setUp(self):
        self.release = threading.Event()
        self.portal_arguments = []

        def fake_check(item, **kwargs):
            if item["index"] == 1:
                self.release.wait(3)
            return {"index": item["index"], "status": "alive", "source": "test", "kyc": {"status": "unknown"}}

        def fake_refresh(item, *, stop_event, **kwargs):
            if item["index"] == 1 and stop_event.wait(3):
                return {"index": 1, "status": "cancelled", "refreshOutcome": "cancelled", "links": []}
            return {"index": item["index"], "status": "ok", "refreshOutcome": "not_needed", "links": []}

        def fake_portal(item, *, stop_event, portal_cookie, **kwargs):
            self.portal_arguments.append((item["index"], portal_cookie, stop_event))
            return {"index": item["index"], "status": "ok", "refreshOutcome": "portal_not_needed", "links": []}

        def fake_verification(item, **kwargs):
            return {"index": item["index"], "status": "alive", "portalKyc": {"state": "not_flagged"},
                    "portalVerification": {"status": "verified", "currentVerified": True, "readOnly": True}}

        self.server = LocalServer(("127.0.0.1", 0), workers=2, check=fake_check, refresh=fake_refresh,
                                  portal_refresh=fake_portal, portal_verification=fake_verification)
        self.thread = threading.Thread(target=self.server.serve_forever, kwargs={"poll_interval": .05}, daemon=True)
        self.thread.start()
        self.url = f"http://127.0.0.1:{self.server.server_port}"
        self.headers = {"X-Local-Token": self.server.token}

    def tearDown(self):
        self.release.set()
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(3)

    def test_local_page_and_headers(self):
        response = requests.get(self.url, timeout=3)
        self.assertEqual(response.status_code, 200)
        self.assertIn(self.server.token, response.text)
        self.assertIn("frame-ancestors 'none'", response.headers["Content-Security-Policy"])
        self.assertEqual(response.headers["Cache-Control"], "no-store")

    def test_token_host_and_origin_guards(self):
        for headers in [{}, {**self.headers, "Origin": "https://foreign.example"},
                        {**self.headers, "Host": "foreign.example"},
                        {**self.headers, "Sec-Fetch-Site": "cross-site"}]:
            response = requests.get(self.url + "/api/session", headers=headers, timeout=3)
            self.assertEqual(response.status_code, 403)
        self.assertEqual(requests.get(self.url + "/api/session", headers=self.headers, timeout=3).status_code, 200)
        self.assertIs(requests.get(self.url + "/api/session", headers=self.headers, timeout=3).json()["kycSupported"], True)

    def test_demo_endpoints_are_removed(self):
        for path in ["/api/demo", "/api/refresh-demo"]:
            response = requests.get(self.url + path, headers=self.headers, timeout=3)
            self.assertEqual(response.status_code, 404)
        for path in ["/", "/kycrefresh"]:
            page = requests.get(self.url + path, timeout=3).text
            self.assertNotIn('id="demo"', page)
            self.assertNotIn("查看合成演示", page)

    def test_request_validation(self):
        for payload in [{"items": []}, {"items": [{"index": True, "sessionKey": "x"}]},
                        {"items": [{"index": 0, "sessionKey": "x"}], "includeUsage": "yes"},
                        {"items": [{"index": 0, "sessionKey": "x"}], "includeKyc": "yes"}]:
            response = requests.post(self.url + "/api/test", headers=self.headers, json=payload, timeout=3)
            self.assertEqual(response.status_code, 400)

    def test_refresh_page_and_validation(self):
        page = requests.get(self.url + "/kycrefresh", timeout=3)
        self.assertEqual(page.status_code, 200)
        self.assertNotIn("__LOCAL_TOKEN__", page.text)
        self.assertIn('data-mode="refresh"', page.text)
        for value in [5, -1, True]:
            response = requests.post(self.url + "/api/refresh-kyc", headers=self.headers,
                json={"items": [{"index": 0, "sessionKey": "synthetic"}], "extraRounds": value}, timeout=3)
            self.assertEqual(response.status_code, 400)

    def test_portal_refresh_stream_and_cookie_scope(self):
        payload = {"items": [{"index": 0, "sessionKey": "synthetic"}], "portalCookie": "sessionKey=isolated-cookie"}
        response = requests.post(self.url + "/api/refresh-portal-kyc", headers=self.headers, json=payload, timeout=3)
        self.assertEqual(response.status_code, 200)
        events = [json.loads(line) for line in response.text.splitlines()]
        self.assertEqual(events[0]["data"]["refreshOutcome"], "portal_not_needed")
        self.assertEqual(events[-1]["summary"]["ok"], 1)
        self.assertEqual(self.portal_arguments[0][:2], (0, "sessionKey=isolated-cookie"))
        self.assertNotIn("isolated-cookie", response.text)
        for route, body in [
            ("/api/refresh-portal-kyc", {**payload, "items": payload["items"] + [{"index": 1, "sessionKey": "synthetic"}]}),
            ("/api/refresh-portal-kyc", {**payload, "portalCookie": "a=b\r\nX-Host: evil"}),
            ("/api/refresh-portal-kyc", {**payload, "portalCookie": 2}),
            ("/api/test", payload), ("/api/refresh-kyc", payload),
        ]:
            self.assertEqual(requests.post(self.url + route, headers=self.headers, json=body, timeout=3).status_code, 400)

    def test_read_only_portal_verification_keeps_hold_and_approval_separate(self):
        response = requests.post(self.url + "/api/check-portal-verification", headers=self.headers,
            json={"items": [{"index": 0, "sessionKey": "synthetic"}], "portalCookie": "sessionKey=isolated"}, timeout=3)
        self.assertEqual(response.status_code, 200)
        events = [json.loads(line) for line in response.text.splitlines()]
        self.assertEqual(events[0]["data"]["portalKyc"]["state"], "not_flagged")
        self.assertEqual(events[0]["data"]["portalVerification"]["status"], "verified")
        self.assertEqual(events[-1]["summary"]["alive"], 1)
        response = requests.post(self.url + "/api/test", headers=self.headers,
            json={"items": [{"index": 0, "sessionKey": "synthetic"}], "includePortalVerification": "yes"}, timeout=3)
        self.assertEqual(response.status_code, 400)

    def test_dashboard_modules_are_served_without_demo_routes(self):
        for path in ["/dashboard.js", "/core.mjs", "/zip.mjs"]:
            response = requests.get(self.url + path, timeout=3)
            self.assertEqual(response.status_code, 200)
            self.assertIn("javascript", response.headers["Content-Type"])
        self.assertEqual(requests.get(self.url + "/tests/test_core.mjs", timeout=3).status_code, 404)

    def test_refresh_ndjson_and_scoped_stop(self):
        payload = {"items": [{"index": i, "sessionKey": "synthetic"} for i in range(2)], "batchId": "test-refresh-batch"}
        with requests.post(self.url + "/api/refresh-kyc", headers=self.headers, json=payload, stream=True, timeout=5) as response:
            events = response.iter_lines(chunk_size=1)
            first = json.loads(next(events))
            self.assertEqual(first["data"]["status"], "ok")
            wrong = requests.post(self.url + "/api/stop", headers=self.headers, json={"batchId": "different-batch"}, timeout=3)
            self.assertFalse(wrong.json()["stopped"])
            stop = requests.post(self.url + "/api/stop", headers=self.headers, json={"batchId": "test-refresh-batch"}, timeout=3)
            self.assertTrue(stop.json()["stopped"])
            remaining = [json.loads(line) for line in events if line]
        self.assertTrue(remaining[-1]["stopped"])
        self.assertEqual(remaining[-1]["summary"]["cancelled"], 1)

    def test_ndjson_is_delivered_before_batch_completes(self):
        items = [{"index": i, "sessionKey": "sk-ant-sid01-test-value"} for i in range(2)]
        with requests.post(self.url + "/api/test", headers=self.headers, json={"items": items}, stream=True, timeout=5) as response:
            self.assertEqual(response.status_code, 200)
            self.assertIn("application/x-ndjson", response.headers["Content-Type"])
            events = response.iter_lines(chunk_size=1)
            first = json.loads(next(events))
            self.assertEqual(first["type"], "result")
            self.assertEqual(first["data"]["index"], 0)
            # Item 1 is still waiting, so this also verifies streaming and the busy guard.
            second_batch = requests.post(self.url + "/api/test", headers=self.headers, json={"items": items}, timeout=3)
            self.assertEqual(second_batch.status_code, 409)
            self.release.set()
            remaining = [json.loads(line) for line in events if line]
        self.assertEqual(remaining[-1]["type"], "done")
        self.assertEqual(remaining[-1]["summary"]["alive"], 2)


if __name__ == "__main__":
    unittest.main()
