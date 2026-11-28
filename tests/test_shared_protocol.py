import json
import unittest
import uuid
from datetime import datetime, timedelta, timezone

from shared_protocol import (
    ProtocolError,
    encode_envelope,
    make_request,
    make_response,
    parse_request,
    parse_response,
    signature_for,
)


KEY = b"k" * 32
KEYS = {"exchange-key-1": KEY}
NOW = datetime(2026, 11, 27, 12, 0, tzinfo=timezone.utc)


def producer(app):
    return {"app": app, "version": "0.1.0", "instance_id": str(uuid.uuid4())}


def request(command="health_check", payload=None, sequence=1):
    request_id = str(uuid.uuid4())
    return make_request(
        key=KEY, key_id="exchange-key-1", request_id=request_id,
        correlation_id=request_id, sequence=sequence, command=command,
        created_at=NOW, expires_at=NOW + timedelta(minutes=5),
        actor={"actor_ref": str(uuid.uuid4()), "role": "admin"},
        payload={} if payload is None else payload, producer=producer("bale_gateway"),
    )


class SharedProtocolTest(unittest.TestCase):
    def assert_code(self, code, callback):
        with self.assertRaises(ProtocolError) as caught:
            callback()
        self.assertEqual(caught.exception.code, code)

    def test_request_and_response_round_trip(self):
        outgoing = request()
        parsed = parse_request(encode_envelope(outgoing), KEYS, now=NOW)
        response = make_response(
            key=KEY, key_id="exchange-key-1", request=parsed, status="succeeded",
            created_at=NOW, completed_at=NOW, result={"worker_status": "ready"},
            error_code=None, error_message=None, producer=producer("pargar_worker"),
        )
        received = parse_response(
            encode_envelope(response), KEYS, expected_request_id=outgoing["request_id"]
        )
        self.assertEqual(received["result"], {"worker_status": "ready"})

    def test_hash_mismatch_is_rejected_before_execution(self):
        outgoing = request(
            "list_inbox",
            {"page_size": 10, "cursor": None, "filters": {"unread_only": False, "from_date": None, "to_date": None}},
        )
        outgoing["payload"]["page_size"] = 11
        outgoing["signature"] = signature_for(outgoing, KEY)
        self.assert_code(
            "HASH_MISMATCH",
            lambda: parse_request(encode_envelope(outgoing), KEYS, now=NOW),
        )

    def test_invalid_hmac_is_rejected(self):
        outgoing = request()
        outgoing["signature"] = "hmac-sha256:" + "0" * 64
        self.assert_code(
            "INVALID_SIGNATURE",
            lambda: parse_request(encode_envelope(outgoing), KEYS, now=NOW),
        )

    def test_unknown_and_extra_schema_fields_are_rejected(self):
        outgoing = request()
        outgoing["unexpected"] = True
        self.assert_code(
            "INVALID_SCHEMA",
            lambda: parse_request(encode_envelope(outgoing), KEYS, now=NOW),
        )

    def test_duplicate_json_keys_are_rejected(self):
        raw = b'{"schema_version":"1.0","schema_version":"1.0"}'
        self.assert_code("INVALID_SCHEMA", lambda: parse_request(raw, KEYS, now=NOW))

    def test_expired_request_is_rejected(self):
        outgoing = request()
        self.assert_code(
            "EXPIRED_REQUEST",
            lambda: parse_request(encode_envelope(outgoing), KEYS, now=NOW + timedelta(minutes=6)),
        )

    def test_orphan_response_is_rejected(self):
        outgoing = request()
        response = make_response(
            key=KEY, key_id="exchange-key-1", request=outgoing, status="failed",
            created_at=NOW, completed_at=NOW, result=None,
            error_code="PARGAR_NOT_CONFIGURED", error_message="offline",
            producer=producer("pargar_worker"),
        )
        self.assert_code(
            "RESPONSE_WITHOUT_REQUEST",
            lambda: parse_response(encode_envelope(response), KEYS, expected_request_id=str(uuid.uuid4())),
        )

    def test_credentials_cannot_be_added_to_strict_envelope(self):
        outgoing = request()
        outgoing["token"] = "secret"
        outgoing["signature"] = signature_for(outgoing, KEY)
        self.assert_code(
            "INVALID_SCHEMA",
            lambda: parse_request(encode_envelope(outgoing), KEYS, now=NOW),
        )

    def test_command_payload_is_strict(self):
        outgoing = request(
            "list_inbox",
            {"page_size": 10, "cursor": None, "filters": {"unread_only": False, "from_date": None, "to_date": None}},
        )
        del outgoing["payload"]["filters"]
        self.assert_code(
            "INVALID_SCHEMA",
            lambda: parse_request(encode_envelope(outgoing), KEYS, now=NOW),
        )

    def test_reader_cannot_request_full_body_or_reply(self):
        outgoing = request("get_message", {"message_id": "mail-1", "include_body": True})
        outgoing["actor"]["role"] = "reader"
        outgoing["signature"] = signature_for(outgoing, KEY)
        self.assert_code(
            "UNAUTHORIZED_USER",
            lambda: parse_request(encode_envelope(outgoing), KEYS, now=NOW),
        )


if __name__ == "__main__":
    unittest.main()
