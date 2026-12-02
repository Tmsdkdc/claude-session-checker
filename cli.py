"""JSON/NDJSON CLI. Feed session keys through stdin, never command-line arguments."""
import argparse
from concurrent.futures import ThreadPoolExecutor, as_completed
import json
import sys
import threading

from checker import MAX_BATCH, check_one, parse_keys, summarize
from kyc_refresh import refresh_one, summarize_refresh
from portal_refresh import cookie_header, refresh_portal_one
from portal_verification import check_portal_verification_one


def emit(value):
    print(json.dumps(value, ensure_ascii=False), flush=True)


def main():
    sys.stdout.reconfigure(encoding="utf-8")
    parser = argparse.ArgumentParser(description="Local Claude session checks and explicit KYC link refresh; input via stdin")
    parser.add_argument("--workers", type=int, default=3, choices=range(1, 9))
    parser.add_argument("--timeout", type=int, default=15, choices=range(3, 61))
    parser.add_argument("--usage", action="store_true", help="Also read usage for the selected organization")
    parser.add_argument("--skip-kyc", action="store_true", help="Skip subscription and Portal KYC reads")
    parser.add_argument("--refresh-kyc", action="store_true", help="Acquire KYC links and refresh an existing subscription session when required")
    parser.add_argument("--refresh-portal-kyc", action="store_true", help="Acquire Portal links with its independent StartHoldCheck RPC")
    parser.add_argument("--portal-verification", action="store_true", help="Read Portal identity verification records without starting or refreshing KYC")
    parser.add_argument("--portal-json", action="store_true", help="With --refresh-portal-kyc or --portal-verification, read one JSON object containing sessionKey and optional portalCookie from stdin")
    parser.add_argument("--extra-rounds", type=int, default=4, choices=range(5), help="Extra missing-link refresh rounds (default: 4)")
    args = parser.parse_args()
    refresh_mode = args.refresh_kyc or args.refresh_portal_kyc
    if args.portal_verification and (refresh_mode or args.skip_kyc or args.usage):
        parser.error("--portal-verification is a separate read-only mode")
    if refresh_mode and (args.skip_kyc or args.usage) or args.refresh_kyc and args.refresh_portal_kyc:
        parser.error("Choose one refresh mode; refresh cannot be combined with --skip-kyc or --usage")
    if args.portal_json and not (args.refresh_portal_kyc or args.portal_verification):
        parser.error("--portal-json requires --refresh-portal-kyc or --portal-verification")
    if sys.stdin.isatty():
        print("Paste keys, one per line; on Windows finish with Ctrl+Z then Enter.", file=sys.stderr)
    raw = sys.stdin.read(2 * 1024 * 1024 + 1)
    if len(raw) > 2 * 1024 * 1024:
        parser.exit(1, "Input too large.\n")
    portal_cookie = None
    if args.portal_json:
        try:
            payload = json.loads(raw)
            key = payload["sessionKey"]
            if not isinstance(key, str):
                raise ValueError()
            keys = [key]
            portal_cookie = payload.get("portalCookie")
            cookie_header(portal_cookie, key)
        except (ValueError, TypeError, KeyError):
            parser.exit(1, "Expected a JSON object with sessionKey and an optional valid portalCookie.\n")
    else:
        keys = parse_keys(raw)
    if not 1 <= len(keys) <= MAX_BATCH:
        parser.exit(1, f"Expected between 1 and {MAX_BATCH} unique session keys.\n")
    results = []
    stopped = threading.Event()
    pool = ThreadPoolExecutor(max_workers=args.workers)
    try:
        if args.portal_verification:
            futures = {pool.submit(check_portal_verification_one, {"index": i, "sessionKey": key}, timeout=args.timeout,
                                   stop_event=stopped, portal_cookie=portal_cookie): i for i, key in enumerate(keys)}
        elif args.refresh_portal_kyc:
            futures = {pool.submit(refresh_portal_one, {"index": i, "sessionKey": key}, timeout=args.timeout,
                                   stop_event=stopped, portal_cookie=portal_cookie): i for i, key in enumerate(keys)}
        elif args.refresh_kyc:
            futures = {pool.submit(refresh_one, {"index": i, "sessionKey": key}, timeout=args.timeout,
                                   extra_rounds=args.extra_rounds, stop_event=stopped): i for i, key in enumerate(keys)}
        else:
            futures = {pool.submit(check_one, {"index": i, "sessionKey": key},
                                   timeout=args.timeout, include_usage=args.usage,
                                   include_kyc=not args.skip_kyc): i for i, key in enumerate(keys)}
        for future in as_completed(futures):
            try:
                result = future.result()
            except Exception:
                result = {"index": futures[future], "status": "error", "reason": "internal_error"}
            results.append(result)
            emit({"type": "result", "data": result})
    except KeyboardInterrupt:
        stopped.set()
    finally:
        pool.shutdown(wait=True, cancel_futures=True)
    emit({"type": "done", "summary": summarize_refresh(results) if refresh_mode else summarize(results),
          "stopped": stopped.is_set()})


if __name__ == "__main__":
    main()
