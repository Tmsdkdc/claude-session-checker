"""Acquire current KYC links and explicitly refresh existing subscription sessions."""
from __future__ import annotations

import random
import threading
import time
from datetime import datetime, timezone

from checker import WebTransport, check_one, is_auth_rejection, normalize_restriction
from kyc import BLOCKED_KYC, CLEAR_KYC, inquiry_link, subscription_kyc, subscription_path, verification_url

MAX_EXTRA_ROUNDS = 4


def current_links(record: dict, *, subscription_stale=False) -> list[dict]:
    links = []
    url, source = inquiry_link(record.get("kyc") or {})
    if url:
        links.append({"kind": "subscription", "url": url, "source": source,
                      "stale": subscription_stale})
    url = verification_url((record.get("portalKyc") or {}).get("verificationUrl"))
    if url:
        links.append({"kind": "portal", "url": url, "source": "bootstrap", "stale": False})
    return links


def summarize_refresh(results: list[dict]) -> dict:
    summary = {"total": len(results), "ok": 0, "invalid": 0, "error": 0,
               "cancelled": 0, "linked": 0, "retained": 0, "missing": 0}
    for row in results:
        status = row.get("status")
        if status in {"ok", "invalid", "error", "cancelled"}:
            summary[status] += 1
        if any(not link.get("stale", False) for link in row.get("links", [])):
            summary["linked"] += 1
        if any(link.get("stale", False) for link in row.get("links", [])):
            summary["retained"] += 1
        if row.get("refreshOutcome") == "missing_link":
            summary["missing"] += 1
    return summary


def refresh_one(item: dict, *, timeout=15, extra_rounds=4, stop_event=None,
                transport_factory=WebTransport, wait_fn=None, jitter_fn=None) -> dict:
    """Only ?refresh_session=true is used; verification attempt restart is separate."""
    if type(extra_rounds) is not int or not 0 <= extra_rounds <= MAX_EXTRA_ROUNDS:
        raise ValueError("extra_rounds must be between 0 and 4")
    start = time.monotonic()
    stopped = stop_event if stop_event is not None else threading.Event()
    if stopped.is_set():
        return {"index": item["index"], "status": "cancelled", "source": "live-refresh",
                "reason": "cancelled", "refreshOutcome": "cancelled", "links": [],
                "refreshAttempts": 0, "retries": 0, "latencyMs": 0}
    wait_for = wait_fn if wait_fn is not None else stopped.wait
    jitter = jitter_fn if jitter_fn is not None else lambda: random.random() * .2
    base = check_one(item, timeout=timeout, include_usage=False, include_kyc=True,
                     transport_factory=transport_factory)
    result = {**base, "source": "live-refresh", "detectionStatus": base["status"],
              "sessionStatusCode": base.get("statusCode"),
              "refreshAttempts": 0, "retries": 0, "refreshOutcome": None,
              "lastRefreshError": None, "links": current_links(base)}
    previous_subscription = next((link for link in result["links"] if link["kind"] == "subscription"), None)

    def finish(status, outcome, reason=None, *, stale=False):
        normalized = normalize_restriction({**base, "status": "alive", "kyc": result["kyc"]})
        result.update(status=status, reason=reason, refreshOutcome=outcome,
                      kycAssessment=normalized["kycAssessment"],
                      links=current_links(result, subscription_stale=stale),
                      observedAt=datetime.now(timezone.utc).isoformat(),
                      latencyMs=round((time.monotonic() - start) * 1000))
        if (previous_subscription and result["kyc"].get("status") in BLOCKED_KYC
                and not any(link["kind"] == "subscription" for link in result["links"])):
            result["links"].insert(0, {**previous_subscription, "stale": True})
        if status == "invalid":
            result["detectionStatus"] = "invalid"
        elif base["status"] in {"alive", "alive-but-restricted"}:
            result["detectionStatus"] = normalized["status"]
        return result

    if base["status"] not in {"alive", "alive-but-restricted"}:
        return finish("invalid" if base["status"] == "invalid" else "error", "not_started", base["reason"])
    if stopped.is_set():
        return finish("cancelled", "cancelled", "cancelled")
    state = result["kyc"].get("status")
    if state in CLEAR_KYC:
        return finish("ok", "not_needed")
    if state not in BLOCKED_KYC:
        return finish("error", "not_started", result["kyc"].get("reason") or "kyc_status_unknown")
    path = subscription_path(base["orgUuid"], refresh=True)
    transport = transport_factory(item["sessionKey"], timeout)
    successful_refresh = False
    try:
        for attempt in range(extra_rounds + 1):
            if stopped.is_set():
                return finish("cancelled", "cancelled", "cancelled", stale=True)
            if attempt:
                delay = .4 * 2 ** (attempt - 1) + jitter()
                if wait_for(delay) or stopped.is_set():
                    return finish("cancelled", "cancelled", "cancelled", stale=True)
            result["refreshAttempts"] += 1
            result["retries"] = attempt
            reply = transport.get(path)
            result["statusCode"] = reply.code
            parsed = subscription_kyc(reply)
            result["checks"]["kycRefresh"] = {"endpoint": path, "statusCode": reply.code,
                                               "reason": parsed.get("reason")}
            if is_auth_rejection(reply):
                return finish("invalid", "failed", "auth_rejected", stale=True)
            if parsed["status"] == "unknown":
                error = parsed.get("reason") or "bad_response"
                result["lastRefreshError"] = error
                # Like the source site's retry merge: keep earlier successful data.
                return finish("ok" if successful_refresh else "error",
                              "retained_after_retry_error" if successful_refresh else "failed",
                              None if successful_refresh else error, stale=not successful_refresh)
            result["kyc"] = parsed
            successful_refresh = True
            if parsed["status"] in CLEAR_KYC:
                return finish("ok", "not_needed")
            if inquiry_link(parsed)[0]:
                return finish("ok", "refreshed")
        return finish("ok", "missing_link")
    finally:
        transport.close()
