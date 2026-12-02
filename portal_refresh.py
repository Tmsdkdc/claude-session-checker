"""Portal's independent Connect RPC flow, derived from its official verify page."""
from __future__ import annotations

from datetime import datetime, timezone
import json
import re
import threading
import time

import requests

from checker import Reply, check_one
from kyc import portal_kyc, verification_url

PORTAL_ORIGIN = "https://portal.anthropic.com"
SERVICE = "anthropic.passport.api.v1alpha.PassportVerificationPortalService"
METHODS = frozenset({"GetPortalPassport", "ListOpenHolds", "ListVerifications", "StartHoldCheck"})
MAX_COOKIE_BYTES = 16384
MAX_REPLY_BYTES = 512 * 1024
MAX_CHECKS = 128
KINDS = {0: "UNSPECIFIED", 1: "KYC", 2: "KYB"}
LIFT_METHODS = {0: "UNSPECIFIED", 1: "VERIFY", 2: "CONTACT_SUPPORT"}
ACTIONS = {0: "UNSPECIFIED", 1: "START", 2: "CONTINUE", 3: "START_AGAIN",
           4: "WAIT", 5: "CONTACT", 6: "RETURN"}
SUB_STATES = dict(enumerate([
    "UNSPECIFIED", "NOT_STARTED", "IN_PROGRESS", "EXPIRED_RESUMABLE", "IN_REVIEW",
    "EVIDENCE_REJECTED", "ERRORED", "CANCELED", "DENIED_RETRYABLE", "DENIED_FINAL",
    "VERIFIED", "REVOKED", "COULD_NOT_LOAD",
]))
PROVIDERS = {1, 5, "PROVIDER_PERSONA", "PROVIDER_PERSONA_SECURE"}
HOSTS = {"withpersona.com", "inquiry.withpersona.com", "verify.withpersona.com", "miniapp.withpersona.com"}


def cookie_header(value: str | None, key: str) -> str:
    if value is None or value == "":
        return "sessionKey=" + key
    if not isinstance(value, str) or len(value) > MAX_COOKIE_BYTES:
        raise ValueError("Invalid Portal Cookie")
    # Never accept a copied HTTP request, new headers, or control characters.
    if any(ord(c) < 32 or ord(c) > 126 for c in value):
        raise ValueError("Invalid Portal Cookie")
    value = re.sub(r"^Cookie:\s*", "", value.strip(), flags=re.I)
    seen = set()
    for part in value.split(";"):
        name, sep, content = part.strip().partition("=")
        if (not sep or not re.fullmatch(r"[!#$%&'*+.^_`|~0-9A-Za-z-]+", name)
                or name in seen or not content):
            raise ValueError("Invalid Portal Cookie")
        seen.add(name)
    if not seen:
        raise ValueError("Invalid Portal Cookie")
    return value


def enum_value(value, prefix, values):
    if type(value) is int:
        return values.get(value)
    if isinstance(value, str) and value.startswith(prefix):
        value = value[len(prefix):]
        return value if value in values.values() else None
    return None


def opaque_id(value):
    return value if isinstance(value, str) and re.fullmatch(r"[A-Za-z0-9_-]{1,256}", value) else None


def portal_url(value):
    url = verification_url(value)
    if url:
        from urllib.parse import urlsplit
        return url if urlsplit(url).hostname in HOSTS else None
    return None


class PortalTransport:
    """Credentials go only to the fixed Portal origin and four exact RPC methods."""

    def __init__(self, key, timeout=15, *, portal_cookie=None):
        self.session = requests.Session()
        for part in cookie_header(portal_cookie, key).split(";"):
            name, _, value = part.strip().partition("=")
            self.session.cookies.set(name, value, domain="portal.anthropic.com", path="/", secure=True)
        self.session.headers.update({
            "Content-Type": "application/json", "Accept": "application/json",
            "Connect-Protocol-Version": "1", "Origin": PORTAL_ORIGIN,
            "User-Agent": "LocalClaudeSessionChecker/2.2",
        })
        self.timeout = timeout
        self.authentication = {"credentialSource": "portal-cookie" if portal_cookie else "session-key",
            "restAuthenticated": None, "rpcAuthenticated": None, "accountMatched": None,
            "organizationConfirmed": None, "requests": [], "cookieNames": [], "lastStatusCode": None}
        self.rpc_context = None

    def _learn_cookies(self, response):
        # Keep normal Set-Cookie updates in memory; an explicit Cookie header would
        # otherwise shadow the jar. Prefer a server-rotated session over our seed.
        for received in response.cookies:
            if received.name not in {"sessionKey", "consoleSessionKey"} or received.path != "/":
                continue
            if received.domain.lstrip(".") not in {"anthropic.com", "portal.anthropic.com"}:
                continue
            for stored in list(self.session.cookies):
                if stored.name == received.name and (stored.domain, stored.path) != (received.domain, received.path):
                    self.session.cookies.clear(stored.domain, stored.path, stored.name)
            self.session.cookies.set_cookie(received)
        self.authentication["cookieNames"] = sorted({cookie.name for cookie in self.session.cookies})

    def _decode(self, response, *, rpc, max_bytes=MAX_REPLY_BYTES):
        code, chunks, size = response.status_code, [], 0
        self.authentication["lastStatusCode"] = code
        self._learn_cookies(response)
        for chunk in response.iter_content(16384):
            size += len(chunk)
            if size > max_bytes:
                return Reply(code, reason="response_too_large")
            chunks.append(chunk)
        body = b"".join(chunks)
        sample = body[:12000].lower()
        if (response.headers.get("cf-mitigated", "").lower() == "challenge"
                or b"cf-chl-" in sample or b"challenge-platform" in sample or b"just a moment" in sample):
            return Reply(code, reason="cloudflare_challenge")
        if code == 429:
            return Reply(code, reason="rate_limited")
        if code >= 500:
            return Reply(code, reason="upstream_error")
        if 300 <= code < 400:
            return Reply(code, reason="redirect")
        try:
            data = json.loads(body)
        except (ValueError, UnicodeError):
            return Reply(code, reason="non_json_response")
        rpc_code = data.get("code") if rpc and isinstance(data, dict) else None
        if rpc_code is not None and not isinstance(rpc_code, str):
            return Reply(code, reason="bad_response")
        reason = {"unauthenticated": "portal_auth_required", "permission_denied": "portal_permission_denied",
                  "failed_precondition": "portal_precondition", "not_found": "portal_not_found",
                  "resource_exhausted": "rate_limited", "unimplemented": "portal_unimplemented"}.get(rpc_code)
        if reason or code != 200 or rpc_code:
            return Reply(code, reason=reason or ("portal_auth_required" if code == 401 else
                         "portal_permission_denied" if code == 403 else "portal_rpc_error"))
        return Reply(code, data=data)

    def _read_context(self, path, org_uuid):
        if not opaque_id(org_uuid):
            raise ValueError("Invalid Portal organization")
        allowed = {"/api/account", "/api/bootstrap/" + org_uuid + "/app_start?statsig_hashing_algorithm=djb2&growthbook_format=sdk&include_system_prompts=false"}
        if path not in allowed:
            raise ValueError("Unsupported Portal context path")
        self.authentication["lastStatusCode"] = None
        try:
            with self.session.get(PORTAL_ORIGIN + path, headers={"X-Organization-Uuid": org_uuid},
                    timeout=self.timeout, allow_redirects=False, stream=True) as response:
                return self._decode(response, rpc=False, max_bytes=8*1024*1024 if path.startswith("/api/bootstrap/") else MAX_REPLY_BYTES)
        except requests.Timeout:
            return Reply(None, reason="timeout")
        except requests.exceptions.SSLError:
            return Reply(None, reason="tls_error")
        except requests.RequestException:
            return Reply(None, reason="network_error")

    def initialize_context(self, org_uuid, *, account_uuid=None, stop_event=None):
        """Normal account/bootstrap reads; no login, token guessing or legal acceptance."""
        if not opaque_id(org_uuid):
            raise ValueError("Invalid Portal organization")
        stopped = stop_event if stop_event is not None else threading.Event()
        self.session.cookies.set("trustPortalLastActiveOrg", org_uuid,
                                 domain="portal.anthropic.com", path="/", secure=True)
        if stopped.is_set():
            return Reply(None, reason="cancelled")
        account = self._read_context("/api/account", org_uuid)
        self.authentication["requests"].append({"stage": "account", "statusCode": account.code, "reason": account.reason})
        if account.reason or account.code != 200:
            self.authentication["restAuthenticated"] = False if account.code == 401 else None
            return account
        profile = account.data
        identity = opaque_id(profile.get("uuid")) if isinstance(profile, dict) else None
        if not identity:
            return Reply(account.code, reason="bad_response")
        self.authentication["restAuthenticated"] = True
        if account_uuid:
            self.authentication["accountMatched"] = identity == account_uuid
            if identity != account_uuid:
                return Reply(account.code, reason="account_mismatch")
        if stopped.is_set():
            return Reply(None, reason="cancelled")
        bootstrap = self._read_context("/api/bootstrap/" + org_uuid + "/app_start?statsig_hashing_algorithm=djb2&growthbook_format=sdk&include_system_prompts=false", org_uuid)
        self.authentication["requests"].append({"stage": "bootstrap", "statusCode": bootstrap.code, "reason": bootstrap.reason})
        if bootstrap.reason or bootstrap.code != 200:
            return bootstrap
        data = bootstrap.data
        if (not isinstance(data, dict) or not isinstance(data.get("account"), dict)
                or not opaque_id(data["account"].get("uuid"))):
            return Reply(bootstrap.code, reason="bad_response")
        scoped = portal_kyc(bootstrap, org_uuid, account_uuid=identity)
        if scoped.get("reason") in {"account_mismatch", "org_mismatch", "org_unconfirmed"}:
            if scoped["reason"] == "account_mismatch":
                self.authentication["accountMatched"] = False
            self.authentication["organizationConfirmed"] = False
            return Reply(bootstrap.code, reason=scoped["reason"])
        memberships = profile.get("memberships", [])
        confirmed = isinstance(data, dict) and data.get("resolved_org_uuid") == org_uuid
        confirmed = confirmed or (isinstance(memberships, list) and any(
            isinstance(m, dict) and isinstance(m.get("organization"), dict)
            and m["organization"].get("uuid") == org_uuid for m in memberships))
        self.authentication["organizationConfirmed"] = bool(confirmed)
        if not confirmed:
            return Reply(bootstrap.code, reason="org_unconfirmed")
        return Reply(200)

    def call(self, method, payload, org_uuid):
        if method not in METHODS or not opaque_id(org_uuid):
            raise ValueError("Unsupported Portal RPC")
        expected = {"GetPortalPassport": {"olid"}, "ListOpenHolds": {"passportId"}, "ListVerifications": {"passportId"},
                    "StartHoldCheck": {"passportId", "holdId", "verificationId"}}[method]
        if not isinstance(payload, dict) or set(payload) != expected:
            raise ValueError("Unsupported Portal RPC payload")
        if method == "GetPortalPassport":
            if payload["olid"] != {"orgId": org_uuid}:
                raise ValueError("Portal organization mismatch")
        elif not all(opaque_id(value) for value in payload.values()):
            raise ValueError("Invalid Portal RPC identifier")
        self.authentication["lastStatusCode"] = None
        self.rpc_context = None
        try:
            with self.session.post(PORTAL_ORIGIN + "/" + SERVICE + "/" + method,
                    json=payload, headers={"X-Organization-Uuid": org_uuid},
                    timeout=self.timeout, allow_redirects=False, stream=True) as response:
                self.rpc_context = {
                    "organizationHeaderPresent": bool(response.headers.get("anthropic-organization-id")),
                    "organizationMatchesSelected": response.headers.get("anthropic-organization-id") == org_uuid,
                    "workspaceHeaderPresent": bool(response.headers.get("anthropic-workspace-id")),
                }
                reply = self._decode(response, rpc=True)
                if reply.reason == "portal_auth_required":
                    self.authentication["rpcAuthenticated"] = False
                    if self.authentication["restAuthenticated"]:
                        reply.reason = "portal_rpc_auth_rejected"
                elif reply.code == 200 and not reply.reason:
                    self.authentication["rpcAuthenticated"] = True
                return reply
        except requests.Timeout:
            return Reply(None, reason="timeout")
        except requests.exceptions.SSLError:
            return Reply(None, reason="tls_error")
        except requests.RequestException:
            return Reply(None, reason="network_error")

    def close(self):
        self.session.close()


def parse_hold_checks(data):
    if not isinstance(data, dict) or ("openHolds" not in data and data):
        raise ValueError("Malformed Portal holds")
    holds = data.get("openHolds", [])  # Proto3 omits empty repeated fields.
    if not isinstance(holds, list) or len(holds) > MAX_CHECKS:
        raise ValueError("Malformed Portal holds")
    candidates, seen, contact_only = [], set(), False
    for hold in holds:
        if (not isinstance(hold, dict) or not opaque_id(hold.get("holdId"))
                or not isinstance(hold.get("checks", []), list) or len(hold.get("checks", [])) > MAX_CHECKS):
            raise ValueError("Malformed Portal hold")
        lift = enum_value(hold.get("liftMethod", 0), "HOLD_LIFT_METHOD_", LIFT_METHODS)
        if lift == "CONTACT_SUPPORT" or lift == "VERIFY" and not hold.get("checks"):
            contact_only = True
            continue
        if lift != "VERIFY":
            raise ValueError("Portal hold cannot be refreshed as an identity flow")
        for check in hold.get("checks", []):
            if not isinstance(check, dict):
                raise ValueError("Malformed Portal check")
            kind = enum_value(check.get("kind", 0), "HOLD_CHECK_KIND_", KINDS)
            if kind == "KYB":
                continue
            if kind != "KYC" or not opaque_id(check.get("verificationId")):
                raise ValueError("Unsupported Portal check")
            identity = check["verificationId"]
            if identity in seen:
                continue
            seen.add(identity)
            actions = check.get("actions", [])
            if not isinstance(actions, list) or len(actions) > 8:
                raise ValueError("Malformed Portal actions")
            actions = [enum_value(a, "HOLD_CHECK_ACTION_", ACTIONS) for a in actions]
            sub_state = enum_value(check.get("subState", 0), "HOLD_CHECK_SUB_STATE_", SUB_STATES)
            if not actions or None in actions or sub_state in {None, "UNSPECIFIED"}:
                raise ValueError("Unsupported Portal actions")
            if len(candidates) >= MAX_CHECKS:
                raise ValueError("Too many Portal checks")
            candidates.append({"holdId": hold["holdId"], "verificationId": identity,
                "subState": sub_state, "actions": actions,
                "attemptsCapped": check.get("attemptsCapped", False) is not False,
                "startedBySomeoneElse": check.get("startedBySomeoneElse", False) is not False,
                "nextAllowedAt": check.get("nextAllowedAt")})
    return candidates, contact_only


def refresh_portal_one(item, *, timeout=15, stop_event=None, portal_cookie=None,
                       transport_factory=None, web_transport_factory=None):
    start = time.monotonic()
    stopped = stop_event if stop_event is not None else threading.Event()
    metadata = {"outcome": "not_started", "attempts": 0, "checks": [], "requests": [], "reason": None}
    base = {"index": item["index"], "status": "cancelled", "reason": "cancelled",
            "kyc": {}, "portalKyc": {}, "checks": {}, "warnings": []}
    result = {}
    transport = None

    def finish(outcome, reason=None, *, status="ok"):
        metadata.update(outcome=outcome, reason=reason)
        authentication = getattr(transport, "authentication", None)
        if isinstance(authentication, dict):
            metadata["authentication"] = authentication
        from kyc_refresh import current_links
        links = [{**link, "stale": True} if link["kind"] == "portal" else link
                 for link in current_links(base)]
        links += [{"kind": "portal", "url": row["verificationUrl"], "source": "portal-rpc", "stale": False}
                  for row in metadata["checks"] if row.get("verificationUrl")]
        if any(link["source"] == "portal-rpc" for link in links):
            links = [link for link in links if not (link["kind"] == "portal" and link["stale"])]
        result.update({**base, "source": "live-portal-refresh", "status": status,
            "detectionStatus": base["status"], "reason": reason,
            "sessionStatusCode": base.get("statusCode"),
            "statusCode": metadata["requests"][-1]["statusCode"] if metadata["requests"] else (authentication.get("lastStatusCode") if authentication else base.get("statusCode")),
            "refreshOutcome": "portal_" + outcome, "refreshAttempts": metadata["attempts"], "retries": 0,
            "portalRefresh": metadata, "links": links,
            "observedAt": datetime.now(timezone.utc).isoformat(),
            "latencyMs": round((time.monotonic()-start)*1000)})
        return result

    if stopped.is_set():
        return finish("cancelled", "cancelled", status="cancelled")
    options = {"transport_factory": web_transport_factory} if web_transport_factory else {}
    base = check_one(item, timeout=timeout, include_kyc=True, **options)
    if base["status"] not in {"alive", "alive-but-restricted"}:
        return finish("not_started", base.get("reason"), status=base["status"])
    if stopped.is_set():
        return finish("cancelled", "cancelled", status="cancelled")
    factory = transport_factory or PortalTransport
    transport = factory(item["sessionKey"], timeout, portal_cookie=portal_cookie)

    def call(method, payload):
        reply = transport.call(method, payload, base["orgUuid"])
        metadata["requests"].append({"method": method, "statusCode": reply.code, "reason": reply.reason})
        context = getattr(transport, "rpc_context", None)
        if isinstance(context, dict):
            metadata["requests"][-1]["context"] = context
        return reply

    def failed(reply):
        reason = reply.reason or "bad_response"
        return finish("auth_required" if reason in {"portal_auth_required", "portal_rpc_auth_rejected"} else "failed", reason, status="error")

    try:
        initialize = getattr(transport, "initialize_context", None)
        if initialize:
            prepared = initialize(base["orgUuid"], account_uuid=base.get("accountUuid"), stop_event=stopped)
            if prepared.reason == "cancelled" or stopped.is_set():
                return finish("cancelled", "cancelled", status="cancelled")
            if prepared.reason or prepared.code != 200:
                return failed(prepared)
        passport_reply = call("GetPortalPassport", {"olid": {"orgId": base["orgUuid"]}})
        if passport_reply.reason or passport_reply.code != 200:
            return failed(passport_reply)
        data = passport_reply.data
        passport = data.get("passport") if isinstance(data, dict) else None
        passport_id = opaque_id(passport.get("id")) if isinstance(passport, dict) else None
        links = data.get("links") if isinstance(data, dict) else None
        if not passport_id or not isinstance(links, list):
            return finish("failed", "bad_response", status="error")
        if not any(isinstance(link, dict) and isinstance(link.get("olid"), dict)
                   and link["olid"].get("orgId") == base["orgUuid"]
                   and link.get("passportId", passport_id) == passport_id for link in links):
            return finish("failed", "org_mismatch", status="error")
        if stopped.is_set():
            return finish("cancelled", "cancelled", status="cancelled")
        holds_reply = call("ListOpenHolds", {"passportId": passport_id})
        if holds_reply.reason or holds_reply.code != 200:
            return failed(holds_reply)
        try:
            checks, contact_only = parse_hold_checks(holds_reply.data)
        except ValueError:
            return finish("failed", "unsupported_notice", status="error")
        metadata["checks"] = [{**check, "outcome": "not_started"} for check in checks]
        metadata["contactOnlyHolds"] = contact_only
        for check in metadata["checks"]:
            if stopped.is_set():
                return finish("cancelled", "cancelled", status="cancelled")
            if check["subState"] == "VERIFIED":
                check["outcome"] = "not_needed"
                continue
            if "WAIT" in check["actions"] or check["subState"] == "IN_REVIEW":
                check["outcome"] = "waiting"
                continue
            # START_AGAIN is a new attempt, not an ordinary link/session refresh.
            if (check["attemptsCapped"] or check["startedBySomeoneElse"]
                    or not {"START", "CONTINUE"}.intersection(check["actions"])
                    or check["subState"] in {"DENIED_RETRYABLE", "DENIED_FINAL", "REVOKED", "COULD_NOT_LOAD"}):
                check["outcome"] = "manual_action_required"
                continue
            if check["nextAllowedAt"]:
                try:
                    allowed = datetime.fromisoformat(check["nextAllowedAt"].replace("Z", "+00:00"))
                    if allowed.tzinfo is None or allowed > datetime.now(timezone.utc):
                        check["outcome"] = "manual_action_required"
                        continue
                except (ValueError, TypeError, AttributeError):
                    check["outcome"] = "manual_action_required"
                    continue
            metadata["attempts"] += 1
            reply = call("StartHoldCheck", {"passportId": passport_id,
                         "holdId": check["holdId"], "verificationId": check["verificationId"]})
            if reply.reason or reply.code != 200:
                check.update(outcome="failed", reason=reply.reason or "portal_rpc_error")
                if any(c.get("verificationUrl") for c in metadata["checks"]):
                    return finish("partial", check["reason"], status="error")
                return failed(reply)
            data = reply.data
            current = data.get("check") if isinstance(data, dict) else None
            if (not isinstance(current, dict) or current.get("verificationId") != check["verificationId"]
                    or enum_value(current.get("kind", 0), "HOLD_CHECK_KIND_", KINDS) != "KYC"):
                check.update(outcome="failed", reason="bad_response")
                return finish("partial" if any(c.get("verificationUrl") for c in metadata["checks"]) else "failed",
                              "bad_response", status="error")
            sub_state = enum_value(current.get("subState", 0), "HOLD_CHECK_SUB_STATE_", SUB_STATES)
            if sub_state in {None, "UNSPECIFIED"}:
                check.update(outcome="failed", reason="unsupported_notice")
                return finish("failed", "unsupported_notice", status="error")
            check["subState"] = sub_state
            if sub_state in {"VERIFIED", "IN_REVIEW"}:
                check["outcome"] = "not_needed" if sub_state == "VERIFIED" else "waiting"
                continue
            if sub_state in {"DENIED_RETRYABLE", "DENIED_FINAL", "REVOKED", "COULD_NOT_LOAD"}:
                check["outcome"] = "manual_action_required"
                continue
            provider = data.get("providerRef")
            if provider is not None and (not isinstance(provider, dict) or provider.get("type") not in PROVIDERS):
                check.update(outcome="failed", reason="portal_provider_unsupported")
                return finish("failed", "portal_provider_unsupported", status="error")
            flow = data.get("providerFlow")
            url = portal_url(flow.get("hostedUrl")) if isinstance(flow, dict) else None
            # Tokens and inquiry IDs are never materialized into a URL or returned.
            check.update(outcome="refreshed" if url else "missing_link", verificationUrl=url,
                         sessionTokenAvailable=isinstance(flow, dict) and bool(flow.get("sessionToken")))
        outcomes = {check["outcome"] for check in metadata["checks"]}
        if contact_only:
            outcomes.add("manual_action_required")
        if "refreshed" in outcomes:
            outcome = "refreshed" if outcomes <= {"refreshed", "not_needed"} else "partial"
        elif "missing_link" in outcomes:
            outcome = "missing_link"
        elif "manual_action_required" in outcomes:
            outcome = "manual_action_required"
        elif "waiting" in outcomes:
            outcome = "waiting"
        else:
            outcome = "not_needed"
        return finish(outcome)
    finally:
        transport.close()
