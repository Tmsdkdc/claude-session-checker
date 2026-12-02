"""Read-only evidence of Portal identity verification, separate from hold notices."""
from __future__ import annotations

from datetime import datetime, timezone
import threading
import time

from portal_refresh import PortalTransport, opaque_id

LIMIT = 256
STATES = {1: "action_required", 2: "in_review", 3: "verified", 4: "denied", 5: "action_required"}
HISTORICAL = {1: "action_required", 2: "verified", 3: "denied", 4: "expired"}
SUB_STATES = {1: "action_required", 2: "action_required", 3: "expired", 4: "in_review",
              5: "denied", 6: "unknown", 7: "action_required", 8: "denied", 9: "denied",
              10: "verified", 11: "revoked", 12: "unknown"}
EXPLICIT_KYC_TYPES = {"VERIFICATION_TYPE_KYC", "kyc"}
OTHER_TYPES = {"VERIFICATION_TYPE_KYB", "kyb", "VERIFICATION_TYPE_USECASE_FORM_CYBER"}


def state_value(value, names, prefix):
    if type(value) is int:
        return names.get(value, "unknown")
    if isinstance(value, str) and value.startswith(prefix):
        token = value[len(prefix):]
        aliases = {"ACTION_REQUIRED": "action_required", "PENDING": "action_required",
            "UNDER_REVIEW": "in_review", "IN_REVIEW": "in_review", "IN_PROGRESS": "action_required",
            "VERIFIED": "verified", "DENIED": "denied", "EXPIRED": "expired", "EXPIRED_RESUMABLE": "expired",
            "CHANGES_REQUESTED": "action_required", "NOT_STARTED": "action_required", "REVOKED": "revoked",
            "DENIED_FINAL": "denied", "DENIED_RETRYABLE": "denied", "EVIDENCE_REJECTED": "denied",
            "CANCELED": "action_required"}
        return aliases.get(token, "unknown")
    return "unknown"


def timestamp(value):
    if not isinstance(value, str) or not 1 <= len(value) <= 80:
        raise ValueError("Invalid verification timestamp")
    parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    if parsed.tzinfo is None:
        raise ValueError("Unscoped verification timestamp")
    return parsed


def array_field(data, field):
    if not isinstance(data, dict) or (field not in data and data):
        raise ValueError("Malformed verification response")
    values = data.get(field, [])
    if not isinstance(values, list) or len(values) > LIMIT or not all(isinstance(v, dict) for v in values):
        raise ValueError("Malformed verification records")
    return values


def bound_passport(data, org_uuid):
    if not isinstance(data, dict) or not isinstance(data.get("passport"), dict):
        return None, "bad_response"
    identity, links = opaque_id(data["passport"].get("id")), data.get("links")
    if not identity or not isinstance(links, list):
        return None, "bad_response"
    if not any(isinstance(link, dict) and isinstance(link.get("olid"), dict)
               and link["olid"].get("orgId") == org_uuid and link.get("passportId", identity) == identity for link in links):
        return None, "org_mismatch"
    return identity, None


def evaluate_records(passport_data, listed_data, holds_data, *, now=None):
    """Accept explicit KYC typing or KYC kind/ID links; never infer it from provider or account flags."""
    now = now or datetime.now(timezone.utc)
    listed = array_field(listed_data, "verifications")
    historical = passport_data.get("verifications", [])
    if not isinstance(historical, list) or len(historical) > LIMIT or not all(isinstance(r, dict) for r in historical):
        raise ValueError("Malformed Passport verification records")
    holds = array_field(holds_data, "openHolds")
    kyc_ids, kyc_types, other_ids, hold_rows = set(), set(), set(), []
    for hold in holds:
        checks = hold.get("checks", [])
        if not isinstance(checks, list) or len(checks) > LIMIT:
            raise ValueError("Malformed hold checks")
        for check in checks:
            if not isinstance(check, dict) or not opaque_id(check.get("verificationId")):
                raise ValueError("Malformed hold verification")
            identity, kind = check["verificationId"], check.get("kind")
            if kind in (1, "HOLD_CHECK_KIND_KYC") and type(kind) is not bool:
                kyc_ids.add(identity)
                if isinstance(check.get("verificationType"), str) and check["verificationType"]:
                    kyc_types.add(check["verificationType"])
                hold_rows.append(check)
            elif kind in (2, "HOLD_CHECK_KIND_KYB") and type(kind) is not bool:
                other_ids.add(identity)
            else:
                raise ValueError("Unclassified hold kind")
    if kyc_ids & other_ids:
        raise ValueError("Contradictory identity/business typing")
    records, history, unclassified = {}, [], 0

    def add(row, source, identity_key, state_key, states, prefix):
        nonlocal unclassified
        identity, verification_type = row.get(identity_key), row.get("verificationType", "")
        if not opaque_id(identity) or not isinstance(verification_type, str) or len(verification_type) > 256:
            raise ValueError("Malformed verification identity")
        classified = identity in kyc_ids or verification_type in EXPLICIT_KYC_TYPES or verification_type in kyc_types
        if identity in other_ids or verification_type in OTHER_TYPES:
            if classified:
                raise ValueError("Conflicting verification type")
            return
        if not classified:
            unclassified += 1
            return
        status = state_value(row.get(state_key, 0), states, prefix)
        if row.get("inReview") is True:
            status = "in_review"
        expires, completed = [], None
        for field in ("expiresAt", "validUntil"):
            if row.get(field) is not None:
                expires.append(timestamp(row[field]))
        previous = records.get(identity)
        # A later response with omitted validity must not erase a known expiry.
        if not expires and previous and previous.get("expiresAt"):
            expires.append(timestamp(previous["expiresAt"]))
        if row.get("verifiedAt") is not None or row.get("completedAt") is not None:
            completed = timestamp(row.get("verifiedAt") or row.get("completedAt"))
            if completed > now:
                status = "unknown"
        elif previous and previous.get("completedAt"):
            completed = timestamp(previous["completedAt"])
        reported_verified = status == "verified"
        if status == "verified" and any(value <= now for value in expires):
            status = "expired"
        evidence = {"verificationUuid": identity, "verificationType": verification_type,
            "identityEvidence": "hold_check_kind_kyc" if identity in kyc_ids else "hold_check_type_kyc" if verification_type in kyc_types else "explicit_kyc_type",
            "status": status, "source": source, "reportedVerified": reported_verified,
            "expiresAt": min(expires).isoformat() if expires else None,
            "completedAt": completed.isoformat() if completed else None}
        history.append(evidence)
        if identity in records and records[identity]["source"] == source and records[identity] != evidence:
            raise ValueError("Conflicting duplicate verification")
        records[identity] = evidence

    for row in historical:
        if row.get("passportId", passport_data["passport"]["id"]) != passport_data["passport"]["id"]:
            raise ValueError("Verification Passport mismatch")
        add(row, "GetPortalPassport", "id", "status", HISTORICAL, "VERIFICATION_STATUS_")
    for row in listed:
        if row.get("passportId", passport_data["passport"]["id"]) != passport_data["passport"]["id"]:
            raise ValueError("Listed verification Passport mismatch")
        add(row, "ListVerifications", "verificationId", "state", STATES, "PORTAL_VERIFICATION_STATE_")
    for row in hold_rows:
        sub = state_value(row.get("subState", 0), SUB_STATES, "HOLD_CHECK_SUB_STATE_")
        current = state_value(row.get("state", 0), STATES, "PORTAL_VERIFICATION_STATE_")
        if sub == "verified" and current not in {"verified", "unknown"}:
            raise ValueError("Contradictory hold verification state")
        # A current open hold takes precedence over an older on-file record.
        normalized = {**row, "state": next((k for k,v in STATES.items() if v == sub), 0)}
        if sub in {"expired", "revoked"}:
            normalized["state"] = 0
        add(normalized, "ListOpenHolds", "verificationId", "state", STATES, "PORTAL_VERIFICATION_STATE_")
        if sub in {"expired", "revoked"}:
            records[row["verificationId"]]["status"] = sub
    # ListVerifications is the current view; older Passport records are history.
    current_rows = [r for r in records.values() if r["source"] in {"ListVerifications", "ListOpenHolds"}]
    current_rows = current_rows or list(records.values())
    statuses = {r["status"] for r in current_rows}
    passed_before = any(r["reportedVerified"] for r in history)
    if not current_rows:
        status, reason = ("unknown", "unclassified_verification_records") if unclassified else ("no_record", "no_identity_verification_record")
    elif statuses == {"verified"} and not unclassified:
        status, reason = "verified", None
    elif "verified" in statuses or "unknown" in statuses or unclassified:
        status, reason = "unknown", "conflicting_or_unclassified_verifications"
    else:
        status = next(s for s in ("revoked", "denied", "expired", "in_review", "action_required") if s in statuses)
        reason = None
    return {"status": status, "currentVerified": True if status == "verified" else None if status in {"unknown", "no_record"} else False,
            "everVerified": True if passed_before else None, "reason": reason,
            "records": list(records.values()), "unclassifiedRecordCount": unclassified}


def inspect_portal_verification(base, item, *, timeout=15, stop_event=None, portal_cookie=None, transport_factory=None):
    stopped = stop_event if stop_event is not None else threading.Event()
    result = {"status": "unknown", "currentVerified": None, "everVerified": None, "readOnly": True,
              "reason": None, "statusCode": None, "source": "portal-verification-rpc", "records": [], "requests": [],
              "observedAt": datetime.now(timezone.utc).isoformat()}
    if base.get("status") not in {"alive", "alive-but-restricted"}:
        return {**result, "reason": "not_reached"}
    if not opaque_id(base.get("accountUuid")):
        return {**result, "reason": "account_unconfirmed"}
    transport = (transport_factory or PortalTransport)(item["sessionKey"], timeout, portal_cookie=portal_cookie)

    def call(method, payload):
        if stopped.is_set():
            return None
        reply = transport.call(method, payload, base["orgUuid"])
        result["statusCode"] = reply.code
        result["requests"].append({"method": method, "statusCode": reply.code, "reason": reply.reason})
        return reply

    try:
        prepared = transport.initialize_context(base["orgUuid"], account_uuid=base.get("accountUuid"), stop_event=stopped)
        result["authentication"] = transport.authentication
        result["statusCode"] = prepared.code
        if prepared.reason or prepared.code != 200:
            result["reason"] = prepared.reason or "portal_rpc_error"
            return result
        data = []
        for method, payload in [("GetPortalPassport", {"olid": {"orgId": base["orgUuid"]}}),
                                ("ListVerifications", None), ("ListOpenHolds", None)]:
            reply = call(method, payload if payload is not None else {"passportId": passport_id})
            if reply is None:
                result["reason"] = "cancelled"
                return result
            if reply.reason or reply.code != 200:
                result["reason"] = reply.reason or "portal_rpc_error"
                return result
            if method == "GetPortalPassport":
                passport_id, reason = bound_passport(reply.data, base["orgUuid"])
                if reason:
                    result["reason"] = reason
                    return result
            data.append(reply.data)
        try:
            result.update(evaluate_records(*data))
        except (ValueError, TypeError, KeyError):
            result["reason"] = "unsupported_verification_records"
        return result
    finally:
        result["observedAt"] = datetime.now(timezone.utc).isoformat()
        transport.close()


def check_portal_verification_one(item, *, timeout=15, stop_event=None, portal_cookie=None):
    from checker import check_one
    started = time.monotonic()
    base = check_one(item, timeout=timeout, include_kyc=True)
    base["source"] = "live-portal-verification"
    base["portalVerification"] = inspect_portal_verification(base, item, timeout=timeout,
        stop_event=stop_event, portal_cookie=portal_cookie)
    base["observedAt"] = base["portalVerification"]["observedAt"]
    base["latencyMs"] = round((time.monotonic()-started)*1000)
    return base
