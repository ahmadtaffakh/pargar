"""Strict, signed JSON protocol shared by both executables."""

from __future__ import annotations

import hashlib
import hmac
import json
import re
import uuid
from datetime import datetime, timezone


SCHEMA_VERSION = "1.0"
COMMANDS = {
    "health_check",
    "list_inbox",
    "get_message",
    "list_attachments",
    "prepare_reply",
    "send_reply",
    "get_request_status",
}
STATUSES = {"pending", "processing", "succeeded", "rejected", "failed", "ambiguous", "expired"}
ROLES = {"reader", "replier", "admin"}
REQUEST_FIELDS = {
    "schema_version", "request_id", "correlation_id", "sequence", "command",
    "created_at", "expires_at", "actor", "payload", "payload_sha256",
    "producer", "key_id", "signature",
}
RESPONSE_FIELDS = {
    "schema_version", "request_id", "correlation_id", "status", "created_at",
    "completed_at", "result", "error_code", "error_message", "result_sha256",
    "producer", "key_id", "signature",
}
PRODUCER_FIELDS = {"app", "version", "instance_id"}
ACTOR_FIELDS = {"actor_ref", "role"}
HEX_64 = re.compile(r"^[0-9a-f]{64}$")
SIGNATURE = re.compile(r"^hmac-sha256:([0-9a-f]{64})$")
KEY_ID = re.compile(r"^[A-Za-z0-9._-]{1,64}$")


class ProtocolError(ValueError):
    """A controlled protocol rejection with a stable error code."""

    def __init__(self, code: str, message: str):
        super().__init__(message)
        self.code = code


def _reject(code: str, message: str):
    raise ProtocolError(code, message)


def _validate_json_value(value, path="$"):
    if value is None or isinstance(value, (str, bool)):
        return
    if isinstance(value, int) and not isinstance(value, bool):
        return
    if isinstance(value, list):
        for index, item in enumerate(value):
            _validate_json_value(item, f"{path}[{index}]")
        return
    if isinstance(value, dict):
        for key, item in value.items():
            if not isinstance(key, str):
                _reject("INVALID_SCHEMA", f"JSON object key at {path} is not a string")
            _validate_json_value(item, f"{path}.{key}")
        return
    _reject("INVALID_SCHEMA", f"Unsupported JSON value at {path}")


def canonical_json(value) -> bytes:
    _validate_json_value(value)
    return json.dumps(
        value, ensure_ascii=False, allow_nan=False, sort_keys=True, separators=(",", ":")
    ).encode("utf-8")


def content_sha256(value) -> str:
    return hashlib.sha256(canonical_json(value)).hexdigest()


def file_sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _signed_bytes(envelope: dict) -> bytes:
    unsigned = dict(envelope)
    unsigned.pop("signature", None)
    return canonical_json(unsigned)


def signature_for(envelope: dict, key: bytes) -> str:
    if not isinstance(key, bytes) or len(key) < 32:
        raise ValueError("HMAC key must contain at least 32 bytes")
    digest = hmac.new(key, _signed_bytes(envelope), hashlib.sha256).hexdigest()
    return "hmac-sha256:" + digest


def encode_envelope(envelope: dict) -> bytes:
    return canonical_json(envelope)


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


def format_utc(value: datetime) -> str:
    if value.tzinfo is None:
        raise ValueError("Timestamp must be timezone-aware")
    return value.astimezone(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


def _parse_utc(value, field: str) -> datetime:
    if not isinstance(value, str) or not value.endswith("Z"):
        _reject("INVALID_SCHEMA", f"{field} must be an RFC 3339 UTC timestamp")
    try:
        parsed = datetime.fromisoformat(value[:-1] + "+00:00")
    except ValueError:
        _reject("INVALID_SCHEMA", f"{field} is not a valid timestamp")
    if parsed.utcoffset() != timezone.utc.utcoffset(parsed):
        _reject("INVALID_SCHEMA", f"{field} must be UTC")
    return parsed


def _validate_uuid(value, field: str):
    try:
        parsed = uuid.UUID(value)
    except (AttributeError, TypeError, ValueError):
        _reject("INVALID_SCHEMA", f"{field} must be a UUID")
    if parsed.version != 4 or str(parsed) != value:
        _reject("INVALID_SCHEMA", f"{field} must be a lowercase UUIDv4")


def _require_exact_fields(value, expected: set[str], label: str):
    if not isinstance(value, dict) or set(value) != expected:
        _reject("INVALID_SCHEMA", f"{label} fields do not match schema {SCHEMA_VERSION}")


def _validate_producer(value, expected_app: str):
    _require_exact_fields(value, PRODUCER_FIELDS, "producer")
    if value["app"] != expected_app or not isinstance(value["version"], str) or not value["version"]:
        _reject("INVALID_SCHEMA", "producer is invalid")
    _validate_uuid(value["instance_id"], "producer.instance_id")


def _text(value, field: str, *, maximum: int = 500):
    if not isinstance(value, str) or not value.strip() or len(value) > maximum:
        _reject("INVALID_SCHEMA", f"{field} is invalid")


def _validate_payload(command: str, payload: dict, role: str):
    if command == "health_check":
        _require_exact_fields(payload, set(), "health_check payload")
    elif command == "list_inbox":
        _require_exact_fields(payload, {"page_size", "cursor", "filters"}, "list_inbox payload")
        if isinstance(payload["page_size"], bool) or not isinstance(payload["page_size"], int) or not 1 <= payload["page_size"] <= 100:
            _reject("INVALID_SCHEMA", "page_size must be between 1 and 100")
        if payload["cursor"] is not None and (not isinstance(payload["cursor"], str) or len(payload["cursor"]) > 500):
            _reject("INVALID_SCHEMA", "cursor is invalid")
        _require_exact_fields(payload["filters"], {"unread_only", "from_date", "to_date"}, "list_inbox filters")
        if not isinstance(payload["filters"]["unread_only"], bool):
            _reject("INVALID_SCHEMA", "unread_only must be boolean")
        for field in ("from_date", "to_date"):
            value = payload["filters"][field]
            if value is not None and (not isinstance(value, str) or len(value) > 64):
                _reject("INVALID_SCHEMA", f"{field} is invalid")
    elif command == "get_message":
        _require_exact_fields(payload, {"message_id", "include_body"}, "get_message payload")
        _text(payload["message_id"], "message_id")
        if not isinstance(payload["include_body"], bool):
            _reject("INVALID_SCHEMA", "include_body must be boolean")
        if payload["include_body"] and role not in {"replier", "admin"}:
            _reject("UNAUTHORIZED_USER", "Role cannot request full message body")
    elif command == "list_attachments":
        _require_exact_fields(payload, {"message_id"}, "list_attachments payload")
        _text(payload["message_id"], "message_id")
    elif command == "prepare_reply":
        _require_exact_fields(payload, {"message_id", "subject", "body"}, "prepare_reply payload")
        _text(payload["message_id"], "message_id")
        _text(payload["subject"], "subject", maximum=1000)
        _text(payload["body"], "body", maximum=50_000)
        if role not in {"replier", "admin"}:
            _reject("UNAUTHORIZED_USER", "Role cannot prepare replies")
    elif command == "send_reply":
        _require_exact_fields(payload, {"message_id", "draft_id", "confirmation_token"}, "send_reply payload")
        _text(payload["message_id"], "message_id")
        _validate_uuid(payload["draft_id"], "draft_id")
        _text(payload["confirmation_token"], "confirmation_token", maximum=256)
        if role not in {"replier", "admin"}:
            _reject("UNAUTHORIZED_USER", "Role cannot send replies")
    elif command == "get_request_status":
        _require_exact_fields(payload, {"target_request_id"}, "get_request_status payload")
        _validate_uuid(payload["target_request_id"], "target_request_id")


def _load_strict(data: bytes, max_bytes: int) -> dict:
    if not isinstance(data, bytes) or len(data) > max_bytes:
        _reject("INVALID_SCHEMA", "File is not bytes or exceeds the configured limit")

    def no_duplicates(pairs):
        result = {}
        for key, value in pairs:
            if key in result:
                _reject("INVALID_SCHEMA", f"Duplicate JSON key: {key}")
            result[key] = value
        return result

    try:
        value = json.loads(data.decode("utf-8"), object_pairs_hook=no_duplicates)
    except ProtocolError:
        raise
    except (UnicodeDecodeError, json.JSONDecodeError):
        _reject("INVALID_SCHEMA", "File is not strict UTF-8 JSON")
    _validate_json_value(value)
    if not isinstance(value, dict):
        _reject("INVALID_SCHEMA", "Envelope must be a JSON object")
    return value


def _verify_signature(envelope: dict, keys: dict[str, bytes]):
    key_id = envelope.get("key_id")
    key = keys.get(key_id) if isinstance(key_id, str) else None
    match = SIGNATURE.fullmatch(envelope.get("signature", "")) if isinstance(envelope.get("signature"), str) else None
    if key is None or match is None:
        _reject("INVALID_SIGNATURE", "Unknown key or malformed signature")
    expected = signature_for(envelope, key).split(":", 1)[1]
    if not hmac.compare_digest(match.group(1), expected):
        _reject("INVALID_SIGNATURE", "HMAC verification failed")


def make_request(*, key: bytes, key_id: str, request_id: str, correlation_id: str,
                 sequence: int, command: str, created_at: datetime, expires_at: datetime,
                 actor: dict, payload: dict, producer: dict) -> dict:
    envelope = {
        "schema_version": SCHEMA_VERSION,
        "request_id": request_id,
        "correlation_id": correlation_id,
        "sequence": sequence,
        "command": command,
        "created_at": format_utc(created_at),
        "expires_at": format_utc(expires_at),
        "actor": actor,
        "payload": payload,
        "payload_sha256": content_sha256(payload),
        "producer": producer,
        "key_id": key_id,
        "signature": "",
    }
    envelope["signature"] = signature_for(envelope, key)
    validate_request(envelope, {key_id: key}, now=created_at, check_expiry=False)
    return envelope


def validate_request(envelope: dict, keys: dict[str, bytes], *, now: datetime | None = None,
                     check_expiry: bool = True) -> dict:
    _require_exact_fields(envelope, REQUEST_FIELDS, "request")
    if envelope["schema_version"] != SCHEMA_VERSION:
        _reject("INVALID_SCHEMA", "Unknown schema version")
    _validate_uuid(envelope["request_id"], "request_id")
    _validate_uuid(envelope["correlation_id"], "correlation_id")
    if isinstance(envelope["sequence"], bool) or not isinstance(envelope["sequence"], int) or envelope["sequence"] < 1:
        _reject("INVALID_SCHEMA", "sequence must be a positive integer")
    if envelope["command"] not in COMMANDS:
        _reject("INVALID_SCHEMA", "Unknown command")
    created = _parse_utc(envelope["created_at"], "created_at")
    expires = _parse_utc(envelope["expires_at"], "expires_at")
    if expires <= created:
        _reject("INVALID_SCHEMA", "expires_at must be after created_at")
    _require_exact_fields(envelope["actor"], ACTOR_FIELDS, "actor")
    _validate_uuid(envelope["actor"]["actor_ref"], "actor.actor_ref")
    if envelope["actor"]["role"] not in ROLES:
        _reject("INVALID_SCHEMA", "Unknown actor role")
    if not isinstance(envelope["payload"], dict):
        _reject("INVALID_SCHEMA", "payload must be an object")
    _validate_payload(envelope["command"], envelope["payload"], envelope["actor"]["role"])
    if not HEX_64.fullmatch(envelope["payload_sha256"] or ""):
        _reject("INVALID_SCHEMA", "payload_sha256 is invalid")
    if not hmac.compare_digest(envelope["payload_sha256"], content_sha256(envelope["payload"])):
        _reject("HASH_MISMATCH", "Payload hash does not match")
    _validate_producer(envelope["producer"], "bale_gateway")
    if not isinstance(envelope["key_id"], str) or not KEY_ID.fullmatch(envelope["key_id"]):
        _reject("INVALID_SCHEMA", "key_id is invalid")
    _verify_signature(envelope, keys)
    current = now or utc_now()
    if current.tzinfo is None:
        raise ValueError("now must be timezone-aware")
    if check_expiry and current.astimezone(timezone.utc) >= expires:
        _reject("EXPIRED_REQUEST", "Request has expired")
    return envelope


def parse_request(data: bytes, keys: dict[str, bytes], *, now: datetime | None = None,
                  max_bytes: int = 256 * 1024) -> dict:
    return validate_request(_load_strict(data, max_bytes), keys, now=now)


def make_response(*, key: bytes, key_id: str, request: dict, status: str,
                  created_at: datetime, completed_at: datetime, result,
                  error_code: str | None, error_message: str | None, producer: dict) -> dict:
    envelope = {
        "schema_version": SCHEMA_VERSION,
        "request_id": request["request_id"],
        "correlation_id": request["correlation_id"],
        "status": status,
        "created_at": format_utc(created_at),
        "completed_at": format_utc(completed_at),
        "result": result,
        "error_code": error_code,
        "error_message": error_message,
        "result_sha256": content_sha256(result),
        "producer": producer,
        "key_id": key_id,
        "signature": "",
    }
    envelope["signature"] = signature_for(envelope, key)
    validate_response(envelope, {key_id: key})
    return envelope


def validate_response(envelope: dict, keys: dict[str, bytes], *, expected_request_id: str | None = None) -> dict:
    _require_exact_fields(envelope, RESPONSE_FIELDS, "response")
    if envelope["schema_version"] != SCHEMA_VERSION or envelope["status"] not in STATUSES:
        _reject("INVALID_SCHEMA", "Response version or status is invalid")
    _validate_uuid(envelope["request_id"], "request_id")
    _validate_uuid(envelope["correlation_id"], "correlation_id")
    if expected_request_id is not None and envelope["request_id"] != expected_request_id:
        _reject("RESPONSE_WITHOUT_REQUEST", "Response does not match the expected request")
    created = _parse_utc(envelope["created_at"], "created_at")
    completed = _parse_utc(envelope["completed_at"], "completed_at")
    if completed < created:
        _reject("INVALID_SCHEMA", "completed_at precedes created_at")
    succeeded = envelope["status"] == "succeeded"
    if succeeded and (not isinstance(envelope["result"], dict) or envelope["error_code"] is not None or envelope["error_message"] is not None):
        _reject("INVALID_SCHEMA", "Successful response fields are inconsistent")
    if not succeeded and (envelope["result"] is not None or not isinstance(envelope["error_code"], str)):
        _reject("INVALID_SCHEMA", "Failed response fields are inconsistent")
    if envelope["error_message"] is not None and (
        not isinstance(envelope["error_message"], str) or len(envelope["error_message"]) > 500
    ):
        _reject("INVALID_SCHEMA", "error_message is invalid")
    if not HEX_64.fullmatch(envelope["result_sha256"] or ""):
        _reject("INVALID_SCHEMA", "result_sha256 is invalid")
    if not hmac.compare_digest(envelope["result_sha256"], content_sha256(envelope["result"])):
        _reject("HASH_MISMATCH", "Result hash does not match")
    _validate_producer(envelope["producer"], "pargar_worker")
    _verify_signature(envelope, keys)
    return envelope


def parse_response(data: bytes, keys: dict[str, bytes], *, expected_request_id: str | None = None,
                   max_bytes: int = 1024 * 1024) -> dict:
    return validate_response(_load_strict(data, max_bytes), keys, expected_request_id=expected_request_id)
