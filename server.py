"""Loopback-only UI and streaming API for the local checker."""
from __future__ import annotations

import argparse
from concurrent.futures import FIRST_COMPLETED, ThreadPoolExecutor, wait
import json
from pathlib import Path
import secrets
import re
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit

from checker import MAX_BATCH, check_one, summarize, validate_items
from kyc_refresh import refresh_one, summarize_refresh
from portal_refresh import cookie_header, refresh_portal_one
from portal_verification import check_portal_verification_one

ROOT = Path(__file__).resolve().parent
MAX_BODY = 2 * 1024 * 1024


class LocalServer(ThreadingHTTPServer):
    daemon_threads = True
    block_on_close = False

    def __init__(self, address, *, workers=3, timeout=15, check=check_one, refresh=refresh_one,
                 portal_refresh=refresh_portal_one, portal_verification=check_portal_verification_one):
        super().__init__(address, Handler)
        self.token = secrets.token_urlsafe(32)
        self.workers, self.timeout, self.check = workers, timeout, check
        self.refresh = refresh
        self.portal_refresh = portal_refresh
        self.portal_verification = portal_verification
        self.active_batch_id = None
        self.cancel_event = None
        self.batch_lock = threading.Lock()
        self.allowed_hosts = {f"127.0.0.1:{self.server_port}", f"localhost:{self.server_port}"}


class Handler(BaseHTTPRequestHandler):
    server_version = "LocalSessionChecker/2.3"

    def log_message(self, *_):
        pass  # Do not log URLs, request bodies, credentials, or account data.

    def security_headers(self):
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Content-Security-Policy", "default-src 'self'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'")

    def send_bytes(self, code, data, mime):
        self.send_response(code)
        self.security_headers()
        self.send_header("Content-Type", mime)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def send_json(self, code, data):
        self.send_bytes(code, json.dumps(data, ensure_ascii=False).encode(), "application/json; charset=utf-8")

    def guard(self, api=False):
        host = self.headers.get("Host", "")
        origin = self.headers.get("Origin")
        if host not in self.server.allowed_hosts:
            self.send_json(403, {"error": "host_rejected"})
            return False
        if origin and origin not in {"http://" + h for h in self.server.allowed_hosts}:
            self.send_json(403, {"error": "origin_rejected"})
            return False
        if self.headers.get("Sec-Fetch-Site") == "cross-site":
            self.send_json(403, {"error": "cross_site_rejected"})
            return False
        if api and not secrets.compare_digest(self.headers.get("X-Local-Token", ""), self.server.token):
            self.send_json(403, {"error": "local_token_required"})
            return False
        return True

    def do_GET(self):
        path = urlsplit(self.path).path
        if not self.guard(api=path.startswith("/api/")):
            return
        if path == "/api/session":
            return self.send_json(200, {"authenticated": True, "mode": "local", "limits": {
                "maxBatch": MAX_BATCH, "concurrency": self.server.workers,
            }, "kycSupported": True, "kycRefreshSupported": True, "portalKycRefreshSupported": True, "portalVerificationSupported": True})
        files = {"/": ("index.html", "text/html; charset=utf-8"),
                 "/kycrefresh": ("refresh.html", "text/html; charset=utf-8"),
                 "/dashboard.js": ("dashboard.js", "text/javascript; charset=utf-8"),
                 "/core.mjs": ("core.mjs", "text/javascript; charset=utf-8"),
                 "/zip.mjs": ("zip.mjs", "text/javascript; charset=utf-8"),
                 "/style.css": ("style.css", "text/css; charset=utf-8")}
        if path not in files:
            return self.send_json(404, {"error": "not_found"})
        name, mime = files[path]
        data = (ROOT / "web" / name).read_bytes()
        if name in {"index.html", "refresh.html"}:
            data = data.replace(b"__LOCAL_TOKEN__", self.server.token.encode())
        self.send_bytes(200, data, mime)

    def do_POST(self):
        if not self.guard(api=True):
            return
        route = urlsplit(self.path).path
        if route not in {"/api/test", "/api/refresh-kyc", "/api/refresh-portal-kyc", "/api/check-portal-verification", "/api/stop"}:
            return self.send_json(404, {"error": "not_found"})
        if self.headers.get("Content-Type", "").split(";")[0].strip().lower() != "application/json":
            return self.send_json(415, {"error": "json_required"})
        try:
            if self.headers.get("Transfer-Encoding"):
                raise ValueError("Transfer-Encoding is unsupported")
            length = int(self.headers.get("Content-Length", "0"))
            if not 0 < length <= MAX_BODY:
                return self.send_json(413, {"error": "body_too_large_or_empty"})
            self.connection.settimeout(15)
            payload = json.loads(self.rfile.read(length))
            if not isinstance(payload, dict):
                raise ValueError("Expected an object")
            if route == "/api/stop":
                batch_id = payload.get("batchId")
                matched = isinstance(batch_id, str) and batch_id == self.server.active_batch_id
                if matched and self.server.cancel_event is not None:
                    self.server.cancel_event.set()
                return self.send_json(200, {"stopped": matched})
            items = validate_items(payload.get("items"))
            portal_cookie = payload.get("portalCookie")
            if portal_cookie is not None:
                if route not in {"/api/refresh-portal-kyc", "/api/check-portal-verification"} or len(items) != 1:
                    raise ValueError("A Portal Cookie is scoped to one Portal refresh record")
                cookie_header(portal_cookie, "")
            batch_id = payload.get("batchId", secrets.token_urlsafe(16))
            if not isinstance(batch_id, str) or not re.fullmatch(r"[A-Za-z0-9_-]{1,64}", batch_id):
                raise ValueError("Invalid batch identifier")
            extra_rounds = payload.get("extraRounds", 4)
            if type(extra_rounds) is not int or not 0 <= extra_rounds <= 4:
                raise ValueError("extraRounds must be between 0 and 4")
            usage = payload.get("includeUsage", False)
            kyc = payload.get("includeKyc", True)
            portal_verification = payload.get("includePortalVerification", False)
            if type(usage) is not bool or type(kyc) is not bool or type(portal_verification) is not bool:
                raise ValueError("includeUsage and includeKyc must be boolean")
        except (ValueError, UnicodeError, OSError):
            return self.send_json(400, {"error": "invalid_request"})
        if not self.server.batch_lock.acquire(blocking=False):
            return self.send_json(409, {"error": "batch_already_running"})
        cancelled = threading.Event()
        self.server.active_batch_id = batch_id
        self.server.cancel_event = cancelled
        pool = ThreadPoolExecutor(max_workers=self.server.workers)
        try:
            self.send_response(200)
            self.security_headers()
            self.send_header("Content-Type", "application/x-ndjson; charset=utf-8")
            self.send_header("X-Accel-Buffering", "no")
            self.send_header("Connection", "close")
            self.end_headers()
            self.close_connection = True

            def emit(data):
                self.wfile.write((json.dumps(data, ensure_ascii=False) + "\n").encode())
                self.wfile.flush()

            iterator = iter(items)
            pending, results = {}, []

            def submit():
                if cancelled.is_set():
                    return
                item = next(iterator, None)
                if item is not None:
                    if route == "/api/check-portal-verification":
                        future = pool.submit(self.server.portal_verification, item, timeout=self.server.timeout,
                                             stop_event=cancelled, portal_cookie=portal_cookie)
                    elif route == "/api/refresh-portal-kyc":
                        future = pool.submit(self.server.portal_refresh, item, timeout=self.server.timeout,
                                             stop_event=cancelled, portal_cookie=portal_cookie)
                    elif route == "/api/refresh-kyc":
                        future = pool.submit(self.server.refresh, item, timeout=self.server.timeout,
                                             extra_rounds=extra_rounds, stop_event=cancelled)
                    else:
                        future = pool.submit(self.server.check, item, timeout=self.server.timeout,
                                             include_usage=usage, include_kyc=kyc,
                                             include_portal_verification=portal_verification, stop_event=cancelled)
                    pending[future] = item["index"]

            for _ in range(min(len(items), self.server.workers)):
                submit()
            while pending:
                completed, _ = wait(pending, return_when=FIRST_COMPLETED)
                for future in completed:
                    index = pending.pop(future)
                    try:
                        result = future.result()
                    except Exception:
                        result = {"index": index, "status": "error", "reason": "internal_error", "source": "live-web"}
                    results.append(result)
                    emit({"type": "result", "data": result})
                    emit({"type": "progress", "tested": len(results), "total": len(items)})
                    submit()
            summary = summarize_refresh(results) if route in {"/api/refresh-kyc", "/api/refresh-portal-kyc"} else summarize(results)
            emit({"type": "done", "summary": summary, "stopped": cancelled.is_set()})
        except (BrokenPipeError, ConnectionResetError, ConnectionAbortedError, TimeoutError):
            pass
        finally:
            # Stop queued work after disconnect; in-flight requests finish under timeout.
            cancelled.set()
            pool.shutdown(wait=True, cancel_futures=True)
            self.server.active_batch_id = None
            self.server.cancel_event = None
            self.server.batch_lock.release()


def main():
    parser = argparse.ArgumentParser(description="Local Claude Session Key checker (loopback only)")
    parser.add_argument("--port", type=int, default=8765)
    parser.add_argument("--workers", type=int, default=3, choices=range(1, 9))
    parser.add_argument("--timeout", type=int, default=15, choices=range(3, 61))
    args = parser.parse_args()
    if not 1 <= args.port <= 65535:
        parser.error("port must be between 1 and 65535")
    try:
        server = LocalServer(("127.0.0.1", args.port), workers=args.workers, timeout=args.timeout)
    except OSError:
        parser.exit(1, "Port unavailable. Try: python server.py --port 8766\n")
    print(f"Local: http://127.0.0.1:{server.server_port}", flush=True)
    print("Ctrl+C to stop. Keys stay in memory; fixed upstreams: claude.ai and portal.anthropic.com.", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
