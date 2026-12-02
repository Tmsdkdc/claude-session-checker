"""Read-only Claude web-session checks. No credentials are persisted or logged."""
from __future__ import annotations

import json
import re
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any
from urllib.parse import quote

import requests

from kyc import (BLOCKED_KYC, allowed_path, assess_kyc, portal_kyc, portal_path,
                 subscription_kyc)

BASE_URL = "https://claude.ai"
KEY_PATTERN = re.compile(r"sk-ant-sid(?:(?!----)[A-Za-z0-9._-])+")
FULL_KEY_PATTERN = re.compile(r"sk-ant-sid[A-Za-z0-9._-]{6,1014}\Z")
MAX_RESPONSE_BYTES = 512 * 1024
MAX_BOOTSTRAP_BYTES = 8 * 1024 * 1024
MAX_BATCH = 1000
ORG_FIELDS = {
    "id": "id", "uuid": "uuid", "name": "name", "email": "email",
    "rate_limit_tier": "rateLimitTier", "billing_type": "billingType",
    "merchant_of_record": "merchantOfRecord", "free_credits_status": "freeCreditsStatus",
    "raven_type": "ravenType", "capabilities": "capabilities",
    "api_disabled_reason": "apiDisabledReason", "api_disabled_until": "apiDisabledUntil",
    "billable_usage_paused_until": "billableUsagePausedUntil",
    "data_retention": "dataRetention", "created_at": "createdAt",
    "updated_at": "updatedAt", "active_flags": "activeFlags",
}


@dataclass
class Reply:
    code: int | None
    data: Any = None
    reason: str | None = None
    retry_after: str | None = None
    size_bytes: int | None = None


class WebTransport:
    """A fresh session per key; credentials go only to the fixed Claude origin."""

    def __init__(self, key: str, timeout: float = 15):
        self.session = requests.Session()
        self.session.headers.update({
            "Accept": "application/json",
            "User-Agent": "LocalClaudeSessionChecker/1.0",
            "Cookie": "sessionKey=" + key,
        })
        self.timeout = timeout

    def get(self, path: str) -> Reply:
        if not allowed_path(path):
            raise ValueError("Only fixed API paths are supported")
        try:
            # Do not follow redirects with the manually supplied Cookie header.
            with self.session.get(BASE_URL + path, timeout=self.timeout,
                                  allow_redirects=False, stream=True) as response:
                code = response.status_code
                chunks, size = [], 0
                limit = MAX_BOOTSTRAP_BYTES if path.startswith("/edge-api/bootstrap/") else MAX_RESPONSE_BYTES
                for chunk in response.iter_content(16384):
                    size += len(chunk)
                    if size > limit:
                        return Reply(code, reason="response_too_large", size_bytes=size)
                    chunks.append(chunk)
                body = b"".join(chunks)
                sample = body[:12000].lower()
                if (response.headers.get("cf-mitigated", "").lower() == "challenge"
                        or b"cf-chl-" in sample or b"challenge-platform" in sample
                        or b"just a moment" in sample):
                    return Reply(code, reason="cloudflare_challenge")
                retry = response.headers.get("Retry-After")
                retry = retry if retry and re.fullmatch(r"[0-9]{1,6}", retry) else None
                if code == 429:
                    return Reply(code, reason="rate_limited", retry_after=retry)
                if code >= 500:
                    return Reply(code, reason="upstream_error")
                if 300 <= code < 400:
                    return Reply(code, reason="redirect")
                try:
                    data = json.loads(body)
                except (ValueError, UnicodeError):
                    return Reply(code, reason="non_json_response")
                return Reply(code, data=data, size_bytes=size)
        except requests.Timeout:
            return Reply(None, reason="timeout")
        except requests.exceptions.SSLError:
            return Reply(None, reason="tls_error")
        except requests.RequestException:
            # Exception messages can include headers, URLs, or proxy credentials.
            return Reply(None, reason="network_error")

    def close(self):
        self.session.close()


def parse_keys(text: str) -> list[str]:
    return list(dict.fromkeys(m.group() for m in KEY_PATTERN.finditer(text)))


def validate_items(items: Any) -> list[dict]:
    if not isinstance(items, list) or not 1 <= len(items) <= MAX_BATCH:
        raise ValueError(f"items must contain between 1 and {MAX_BATCH} entries")
    seen, result = set(), []
    for item in items:
        if not isinstance(item, dict):
            raise ValueError("Every item must be an object")
        index, key = item.get("index"), item.get("sessionKey")
        if (type(index) is not int or not 0 <= index <= 1_000_000
                or index in seen or not isinstance(key, str) or len(key) > 1024):
            raise ValueError("Items require unique integer indices and bounded sessionKey strings")
        seen.add(index)
        result.append({"index": index, "sessionKey": key})
    return result


def is_auth_rejection(reply: Reply) -> bool:
    if reply.reason or not isinstance(reply.data, dict):
        return False
    if reply.code == 401:
        return True
    if reply.code != 403:
        return False
    # A generic 403 can be a firewall or permissions error. Require explicit evidence.
    markers = {"account_session_invalid", "invalid_session", "session_expired", "session_revoked"}

    def has_marker(value):
        if isinstance(value, dict):
            return any(has_marker(v) for k, v in value.items()
                       if k in {"error", "details", "error_code", "code", "type"})
        return isinstance(value, str) and value in markers

    return has_marker(reply.data)


def failure_reason(reply: Reply) -> str:
    if reply.reason:
        return reply.reason
    if reply.code == 403:
        return "forbidden_unconfirmed"
    return "http_error" if reply.code != 200 else "unexpected_schema"


def normalize_restriction(result: dict) -> dict:
    kyc = result.get("kyc") or {}
    portal = result.get("portalKyc") or {}
    assessment = assess_kyc(kyc, portal)
    result = {**result, "kycAssessment": assessment}
    if result.get("status") == "alive" and assessment == "required":
        reasons = []
        if kyc.get("status") in BLOCKED_KYC:
            reasons.append("subscription_kyc:" + kyc["status"])
        if portal.get("state") == "required":
            reasons.append("portal_kyc")
        result.update(status="alive-but-restricted", restrictionReasons=reasons)
    return result


def summarize(results: list[dict], total: int | None = None) -> dict:
    summary = {"total": len(results) if total is None else total,
               "alive": 0, "restricted": 0, "invalid": 0, "error": 0}
    for result in results:
        status = result.get("status")
        bucket = "restricted" if status == "alive-but-restricted" else status
        if bucket in {"alive", "restricted", "invalid", "error"}:
            summary[bucket] += 1
    return summary


def check_one(item: dict, *, timeout: float = 15, include_usage: bool = False, include_kyc: bool = True,
              include_portal_verification: bool = False, stop_event=None, transport_factory=WebTransport) -> dict:
    start = time.monotonic()
    result = {
        "index": item["index"], "status": "error", "statusCode": None,
        "source": "live-web", "email": None, "planTier": None, "billingType": None,
        "merchantOfRecord": None, "createdAt": None, "accountAgeDays": None,
        "capabilities": [], "orgUuid": None, "orgName": None, "org": None, "accountUuid": None,
        "kyc": {"status": "not_checked", "reason": "not_reached" if include_kyc else "disabled"},
        "portalKyc": {"state": "not_checked", "reason": "not_reached" if include_kyc else "disabled"},
        "portalVerification": {"status": "not_checked", "currentVerified": None, "everVerified": None,
                               "reason": "not_reached" if include_kyc and include_portal_verification else "disabled"},
        "checks": {}, "warnings": [], "reason": None,
    }

    def finish():
        result["latencyMs"] = round((time.monotonic() - start) * 1000)
        return normalize_restriction(result)

    key = item.get("sessionKey", "")
    if not FULL_KEY_PATTERN.fullmatch(key):
        result["reason"] = "input_format"
        return finish()
    transport = transport_factory(key, timeout)
    try:
        reply = transport.get("/api/organizations")
        result["statusCode"] = reply.code
        result["checks"]["organizations"] = {"statusCode": reply.code, "reason": reply.reason}
        if is_auth_rejection(reply):
            result.update(status="invalid", reason="auth_rejected")
            return finish()
        if reply.reason or reply.code != 200:
            result["reason"] = failure_reason(reply)
            if reply.retry_after:
                result["retryAfterSeconds"] = int(reply.retry_after)
            return finish()
        orgs = reply.data
        if not isinstance(orgs, list) or not orgs or not all(isinstance(o, dict) for o in orgs):
            result["reason"] = "empty_organizations" if orgs == [] else "unexpected_schema"
            return finish()
        eligible = [o for o in orgs if isinstance(o.get("uuid"), str)
                    and re.fullmatch(r"[A-Za-z0-9_-]{1,128}", o["uuid"])]
        if not eligible:
            result["reason"] = "unexpected_schema"
            return finish()
        org = next((o for o in eligible if "chat" in (o.get("capabilities") or [])), eligible[0])
        result.update(status="alive", orgUuid=org["uuid"], orgName=org.get("name"),
                      organizationCount=len(orgs), organizationSelection="first_chat_organization",
                      org={target: org.get(source) for source, target in ORG_FIELDS.items()},
                      planTier=org.get("rate_limit_tier"), billingType=org.get("billing_type"),
                      merchantOfRecord=org.get("merchant_of_record"),
                      createdAt=org.get("created_at"), capabilities=org.get("capabilities") or [])
        if len(orgs) > 1:
            result["warnings"].append("multiple_organizations_first_chat_selected")
        # Match the HAR: accountAgeDays is calculated from organization creation time.
        if result["createdAt"]:
            try:
                created = datetime.fromisoformat(result["createdAt"].replace("Z", "+00:00"))
                if created.tzinfo:
                    result["accountAgeDays"] = max(0, (datetime.now(timezone.utc) - created).days)
            except (ValueError, TypeError):
                result["warnings"].append("unrecognized_creation_date")
        account = transport.get("/api/account")
        result["checks"]["account"] = {"statusCode": account.code, "reason": account.reason}
        if is_auth_rejection(account):
            result.update(status="error", reason="session_changed_during_check")
            return finish()
        account_uuid = None
        if account.code == 200 and not account.reason and isinstance(account.data, dict):
            profile = account.data
            account_uuid = profile.get("uuid") if isinstance(profile.get("uuid"), str) else None
            result["accountUuid"] = account_uuid
            result["email"] = profile.get("email_address") or profile.get("email") or org.get("email")
            memberships = profile.get("memberships")
            if isinstance(memberships, list):
                membership = next((m for m in memberships if isinstance(m, dict)
                                   and isinstance(m.get("organization"), dict)
                                   and m["organization"].get("uuid") == org["uuid"]), {})
                result["seatTier"] = membership.get("seat_tier")
                if membership.get("user_rate_limit_tier"):
                    result["planTier"] = membership["user_rate_limit_tier"]
        else:
            result["warnings"].append("account_details_unavailable:" + failure_reason(account))
            result["email"] = org.get("email")
        if include_kyc:
            subscription_endpoint = "/api/organizations/" + quote(org["uuid"], safe="") + "/kyc_status"
            subscription = transport.get(subscription_endpoint)
            result["kyc"] = subscription_kyc(subscription)
            result["checks"]["subscriptionKyc"] = {
                "endpoint": subscription_endpoint, "statusCode": subscription.code,
                "reason": result["kyc"]["reason"],
            }
            if is_auth_rejection(subscription):
                result.update(status="error", reason="session_changed_during_check")
                return finish()
            portal_endpoint = portal_path(org["uuid"])
            portal = transport.get(portal_endpoint)
            result["portalKyc"] = portal_kyc(portal, org["uuid"], account_uuid=account_uuid)
            result["checks"]["portalKyc"] = {
                "endpoint": portal_endpoint, "statusCode": portal.code,
                "reason": result["portalKyc"]["reason"],
            }
            if is_auth_rejection(portal):
                result.update(status="error", reason="session_changed_during_check")
                return finish()
            if result["kyc"]["status"] == "unknown":
                result["warnings"].append("subscription_kyc_unavailable:" + result["kyc"]["reason"])
            if result["portalKyc"]["state"] == "unknown":
                result["warnings"].append("portal_kyc_unavailable:" + result["portalKyc"]["reason"])
            if include_portal_verification:
                from portal_verification import inspect_portal_verification
                result["portalVerification"] = inspect_portal_verification(result, item, timeout=timeout,
                                                                           stop_event=stop_event)
                result["checks"]["portalVerification"] = {"statusCode": result["portalVerification"]["statusCode"],
                                                           "reason": result["portalVerification"]["reason"]}
        if include_usage:
            usage = transport.get("/api/organizations/" + quote(org["uuid"], safe="") + "/usage")
            result["checks"]["usage"] = {"statusCode": usage.code, "reason": usage.reason}
            if usage.code == 200 and not usage.reason and isinstance(usage.data, dict):
                result["usage"] = {k: usage.data[k] for k in
                                   ("five_hour", "seven_day", "seven_day_opus", "seven_day_sonnet", "extra_usage")
                                   if k in usage.data}
            else:
                result["warnings"].append("usage_unavailable:" + failure_reason(usage))
        return finish()
    finally:
        transport.close()
