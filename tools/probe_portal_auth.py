"""Read one Session Key from stdin. Emit sanitized, read-only Portal auth evidence."""
from datetime import datetime, timezone
import argparse
import json
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from checker import FULL_KEY_PATTERN, check_one
from portal_refresh import PortalTransport


def probe(key, *, timeout=15):
    if not FULL_KEY_PATTERN.fullmatch(key):
        raise ValueError("Invalid Session Key format")
    base = check_one({"index": 0, "sessionKey": key}, timeout=timeout, include_kyc=False)
    evidence = {"observedAt": datetime.now(timezone.utc).isoformat(),
                "claudeSessionStatus": base["status"], "claudeHttpStatus": base["statusCode"],
                "startHoldCheckAttempts": 0, "readOnly": True}
    if base["status"] not in {"alive", "alive-but-restricted"}:
        return {**evidence, "reason": base["reason"]}
    transport = PortalTransport(key, timeout)
    try:
        prepared = transport.initialize_context(base["orgUuid"], account_uuid=base.get("accountUuid"))
        evidence.update(authentication=transport.authentication, initializationReason=prepared.reason)
        if prepared.reason or prepared.code != 200:
            return evidence
        reply = transport.call("GetPortalPassport", {"olid": {"orgId": base["orgUuid"]}}, base["orgUuid"])
        evidence.update(rpc={"method": "GetPortalPassport", "statusCode": reply.code,
                             "reason": reply.reason, "context": transport.rpc_context},
                        passportReturned=isinstance(reply.data, dict) and isinstance(reply.data.get("passport"), dict))
        return evidence
    finally:
        transport.close()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--timeout", type=int, default=15, choices=range(3, 61))
    args = parser.parse_args()
    sys.stdout.reconfigure(encoding="utf-8")
    try:
        key = sys.stdin.read(2048).strip()
        result = probe(key, timeout=args.timeout)
    except ValueError:
        parser.exit(1, "Expected one Session Key through stdin.\n")
    print(json.dumps(result, ensure_ascii=False, indent=2))
