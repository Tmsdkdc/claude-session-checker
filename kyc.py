"""Read-only KYC endpoints and conservative, allowlisted response parsers.

Endpoint and response interpretation notes are documented in docs/API.md.
"""
from __future__ import annotations

import re
from urllib.parse import quote, urlsplit

BOOTSTRAP_QUERY = "statsig_hashing_algorithm=djb2&growthbook_format=sdk&include_system_prompts=false"
CLEAR_KYC = {"not_required", "approved", "completed", "verified"}
BLOCKED_KYC = {
    "created", "pending", "needs_review", "marked_for_review", "expired",
    "denied", "declined", "failed", "in_progress",
}
KNOWN_KYC = CLEAR_KYC | BLOCKED_KYC
CHECKS = {"kyc", "kyb", "both", "none"}
CLEARS_BY = {"verify_identity", "verify_business", "verify_identity_and_business", "contact_support"}


def portal_path(org_uuid: str) -> str:
    if not re.fullmatch(r"[A-Za-z0-9_-]{1,128}", org_uuid):
        raise ValueError("Invalid organization identifier")
    return "/edge-api/bootstrap/" + quote(org_uuid, safe="") + "/app_start?" + BOOTSTRAP_QUERY


def allowed_path(path: str) -> bool:
    if path in {"/api/organizations", "/api/account"}:
        return True
    if re.fullmatch(r"/api/organizations/[A-Za-z0-9_-]{1,128}/(?:usage|kyc_status(?:\?refresh_session=true)?)", path):
        return True
    return bool(re.fullmatch(r"/edge-api/bootstrap/[A-Za-z0-9_-]{1,128}/app_start\?"
                             + re.escape(BOOTSTRAP_QUERY), path))


def subscription_path(org_uuid: str, *, refresh=False) -> str:
    if not re.fullmatch(r"[A-Za-z0-9_-]{1,128}", org_uuid):
        raise ValueError("Invalid organization identifier")
    return "/api/organizations/" + org_uuid + "/kyc_status" + ("?refresh_session=true" if refresh else "")


def short_string(value, limit=512):
    return value if isinstance(value, str) and 0 < len(value) <= limit else None


def verification_url(value):
    """Keep only HTTPS links to the actual verification providers, never open them."""
    if not isinstance(value, str) or not value or len(value) > 4096:
        return None
    try:
        parsed = urlsplit(value)
        host = (parsed.hostname or "").lower()
        if (parsed.scheme != "https" or parsed.username or parsed.password
                or parsed.port not in (None, 443)):
            return None
        if host in {"portal.anthropic.com", "withpersona.com"} or host.endswith(".withpersona.com"):
            return value
    except ValueError:
        pass
    return None


def inquiry_link(kyc: dict) -> tuple[str | None, str | None]:
    direct = verification_url(kyc.get("vendorInquiryUrl"))
    if direct:
        return direct, "upstream"
    return None, None


def reply_error(reply):
    if reply.reason:
        return reply.reason
    if reply.code in {401, 403}:
        return "auth_or_permission_error"
    return "http_error" if reply.code != 200 else None


def subscription_kyc(reply) -> dict:
    result = {
        "status": "unknown", "statusCode": reply.code, "reason": reply_error(reply),
        "vendorInquiryId": None, "vendorInquiryUrl": None, "shouldPoll": None,
        "createdAt": None, "checkKind": None,
    }
    if result["reason"]:
        return result
    data = reply.data
    if not isinstance(data, dict) or not isinstance(data.get("status"), str):
        result["reason"] = "bad_response"
        return result
    raw_status = data["status"]
    if raw_status not in KNOWN_KYC:
        result.update(reason="unsupported_status", rawStatus=short_string(raw_status, 128))
        return result
    result.update(
        status=raw_status,
        vendorInquiryId=short_string(data.get("vendor_inquiry_id")),
        vendorInquiryUrl=verification_url(data.get("vendor_inquiry_url")),
        shouldPoll=data.get("should_poll") if type(data.get("should_poll")) is bool else None,
        createdAt=short_string(data.get("created_at"), 128),
        checkKind=short_string(data.get("check_kind"), 128),
    )
    if data.get("vendor_inquiry_url") and not result["vendorInquiryUrl"]:
        result["linkReason"] = "untrusted_or_malformed_url"
    result["verificationUrl"], result["linkSource"] = inquiry_link(result)
    # Absence of a URL does not mean no KYC: the API may return only an inquiry ID.
    return result


def portal_kyc(reply, org_uuid: str, *, account_uuid: str | None = None) -> dict:
    result = {
        "state": "unknown", "statusCode": reply.code, "reason": reply_error(reply),
        "orgUuid": org_uuid, "verificationUrl": None, "adminRequired": None,
    }
    if result["reason"]:
        return result
    data = reply.data
    if not isinstance(data, dict) or "hold_notice" not in data:
        result["reason"] = "bad_response"
        return result
    resolved = data.get("resolved_org_uuid")
    if resolved is not None and resolved != org_uuid:
        result["reason"] = "org_mismatch"
        return result
    account = data.get("account")
    if (account_uuid and isinstance(account, dict) and account.get("uuid")
            and account["uuid"] != account_uuid):
        result["reason"] = "account_mismatch"
        return result
    notice = data["hold_notice"]
    if notice is None:
        # Do not call an arbitrary {hold_notice:null} response a scoped clear result.
        memberships = account.get("memberships") if isinstance(account, dict) else None
        org_confirmed = resolved == org_uuid or (isinstance(memberships, list) and any(
            isinstance(m, dict) and isinstance(m.get("organization"), dict)
            and m["organization"].get("uuid") == org_uuid for m in memberships))
        if not org_confirmed:
            result["reason"] = "org_unconfirmed"
            return result
        result.update(state="not_flagged", reason=None)
        return result
    if not isinstance(notice, dict) or not isinstance(notice.get("org"), dict):
        result["reason"] = "unsupported_notice"
        return result
    notice_org = notice["org"]
    if notice_org.get("uuid") != org_uuid:
        result["reason"] = "org_mismatch"
        return result
    withheld = notice.get("withheld")
    if (not isinstance(notice_org.get("display_name"), str)
            or not isinstance(notice.get("remediation_url"), str)
            or not isinstance(withheld, list) or not 1 <= len(withheld) <= 128
            or not all(isinstance(v, dict) for v in withheld)):
        result["reason"] = "unsupported_notice"
        return result
    result.update(
        verificationUrl=verification_url(notice["remediation_url"]),
        adminRequired=notice.get("admin_required") if type(notice.get("admin_required")) is bool else None,
        wording=short_string(notice.get("wording"), 64),
        withheld=[{key: value[key] for key in ("capability", "check", "clears_by", "recognised", "status")
                   if key in value and isinstance(value[key], (str, bool))} for value in withheld],
    )
    if notice["remediation_url"] and not result["verificationUrl"]:
        result["linkReason"] = "untrusted_or_malformed_url"
    if any(v.get("check") in {"kyc", "both"} for v in withheld):
        result.update(state="required", reason=None)
    else:
        # A business-only hold or new schema is not evidence that identity KYC cleared.
        supported = all(v.get("check") in CHECKS and v.get("clears_by") in CLEARS_BY for v in withheld)
        result["reason"] = "non_kyc_hold" if supported else "unsupported_notice"
    return result


def assess_kyc(kyc: dict, portal: dict) -> str:
    if kyc.get("status") in BLOCKED_KYC or portal.get("state") == "required":
        return "required"
    if kyc.get("status") in CLEAR_KYC and portal.get("state") == "not_flagged":
        return "clear"
    if kyc.get("status") == "not_checked" and portal.get("state") == "not_checked":
        return "not_checked"
    return "unknown"
