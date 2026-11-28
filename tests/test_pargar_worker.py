import tempfile
import unittest
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path

from exchange_folder import atomic_write, request_name, response_name
from pargar_worker import process_exchange_once, process_request_bytes
from shared_protocol import encode_envelope, make_request, parse_response
from state_store import open_worker_state, recover_worker_requests


KEY = b"w" * 32
KEYS = {"exchange-key-1": KEY}
NOW = datetime(2026, 11, 27, 13, 0, tzinfo=timezone.utc)
WORKER = {"app": "pargar_worker", "version": "0.1.0", "instance_id": str(uuid.uuid4())}


def signed_request(command="health_check", sequence=1, payload=None):
    request_id = str(uuid.uuid4())
    return make_request(
        key=KEY, key_id="exchange-key-1", request_id=request_id,
        correlation_id=request_id, sequence=sequence, command=command,
        created_at=NOW, expires_at=NOW + timedelta(minutes=5),
        actor={"actor_ref": str(uuid.uuid4()), "role": "admin"},
        payload={} if payload is None else payload,
        producer={"app": "bale_gateway", "version": "0.1.0", "instance_id": str(uuid.uuid4())},
    )


class PargarWorkerTest(unittest.TestCase):
    def test_health_check_is_offline_and_signed(self):
        with tempfile.TemporaryDirectory() as folder:
            db = open_worker_state(Path(folder) / "worker.sqlite3")
            try:
                outgoing = signed_request()
                response = process_request_bytes(
                    db, encode_envelope(outgoing), keys=KEYS,
                    key_id="exchange-key-1", producer=WORKER, now=NOW,
                )
                parsed = parse_response(response, KEYS, expected_request_id=outgoing["request_id"])
                self.assertEqual(parsed["result"], {"worker_status": "ready", "live_pargar": False})
            finally:
                db.close()

    def test_requests_are_executed_in_sequence_order(self):
        with tempfile.TemporaryDirectory() as folder:
            db = open_worker_state(Path(folder) / "worker.sqlite3")
            calls = []
            first = signed_request("get_request_status", sequence=2, payload={"target_request_id": str(uuid.uuid4())})
            second = signed_request("get_request_status", sequence=1, payload={"target_request_id": str(uuid.uuid4())})
            atomic_write(folder, request_name(first["request_id"]), encode_envelope(first))
            atomic_write(folder, request_name(second["request_id"]), encode_envelope(second))
            try:
                process_exchange_once(
                    folder, db, keys=KEYS, key_id="exchange-key-1", producer=WORKER,
                    handlers={"get_request_status": lambda payload: calls.append(payload["target_request_id"]) or {}},
                    now=NOW,
                )
                self.assertEqual(calls, [second["payload"]["target_request_id"], first["payload"]["target_request_id"]])
            finally:
                db.close()

    def test_duplicate_request_does_not_execute_handler_twice(self):
        with tempfile.TemporaryDirectory() as folder:
            db = open_worker_state(Path(folder) / "worker.sqlite3")
            calls = []
            inbox_payload = {
                "page_size": 10, "cursor": None,
                "filters": {"unread_only": False, "from_date": None, "to_date": None},
            }
            outgoing = signed_request("list_inbox", payload=inbox_payload)
            raw = encode_envelope(outgoing)
            try:
                first = process_request_bytes(
                    db, raw, keys=KEYS, key_id="exchange-key-1", producer=WORKER,
                    handlers={"list_inbox": lambda _payload: calls.append(1) or {"items": []}}, now=NOW,
                )
                second = process_request_bytes(
                    db, raw, keys=KEYS, key_id="exchange-key-1", producer=WORKER,
                    handlers={"list_inbox": lambda _payload: calls.append(2) or {"items": []}}, now=NOW,
                )
                self.assertEqual(first, second)
                self.assertEqual(calls, [1])
            finally:
                db.close()

    def test_send_reply_exception_becomes_ambiguous_and_is_not_retried(self):
        with tempfile.TemporaryDirectory() as folder:
            db = open_worker_state(Path(folder) / "worker.sqlite3")
            calls = []
            outgoing = signed_request(
                "send_reply",
                payload={"message_id": "mail-1", "draft_id": str(uuid.uuid4()), "confirmation_token": "confirm"},
            )
            raw = encode_envelope(outgoing)

            def uncertain(_payload):
                calls.append(1)
                raise TimeoutError("private transport detail")

            try:
                first = process_request_bytes(
                    db, raw, keys=KEYS, key_id="exchange-key-1", producer=WORKER,
                    handlers={"send_reply": uncertain}, now=NOW,
                )
                second = process_request_bytes(
                    db, raw, keys=KEYS, key_id="exchange-key-1", producer=WORKER,
                    handlers={"send_reply": uncertain}, now=NOW,
                )
                parsed = parse_response(first, KEYS, expected_request_id=outgoing["request_id"])
                self.assertEqual(parsed["status"], "ambiguous")
                self.assertNotIn("private transport detail", first.decode("utf-8"))
                self.assertEqual(first, second)
                self.assertEqual(calls, [1])
            finally:
                db.close()

    def test_restart_after_dispatch_does_not_call_send_handler(self):
        with tempfile.TemporaryDirectory() as folder:
            db = open_worker_state(Path(folder) / "worker.sqlite3")
            outgoing = signed_request(
                "send_reply",
                payload={"message_id": "mail-1", "draft_id": str(uuid.uuid4()), "confirmation_token": "confirm"},
            )
            raw = encode_envelope(outgoing)
            from state_store import claim_worker_request, mark_dispatch_started
            from shared_protocol import file_sha256
            claim_worker_request(db, outgoing["request_id"], file_sha256(raw), "send_reply")
            mark_dispatch_started(db, outgoing["request_id"])
            recover_worker_requests(db)
            calls = []
            try:
                response = process_request_bytes(
                    db, raw, keys=KEYS, key_id="exchange-key-1", producer=WORKER,
                    handlers={"send_reply": lambda _payload: calls.append(1) or {}}, now=NOW,
                )
                parsed = parse_response(response, KEYS, expected_request_id=outgoing["request_id"])
                self.assertEqual(parsed["status"], "ambiguous")
                self.assertEqual(calls, [])
            finally:
                db.close()

    def test_filename_request_id_mismatch_is_rejected(self):
        with tempfile.TemporaryDirectory() as folder:
            db = open_worker_state(Path(folder) / "worker.sqlite3")
            outgoing = signed_request()
            wrong_id = str(uuid.uuid4())
            atomic_write(folder, request_name(wrong_id), encode_envelope(outgoing))
            try:
                events = process_exchange_once(
                    folder, db, keys=KEYS, key_id="exchange-key-1", producer=WORKER, now=NOW,
                )
                self.assertEqual(events[0][1], "INVALID_SCHEMA")
                self.assertTrue((Path(folder) / f"PGR-REQ--{wrong_id}.rejected").exists())
                self.assertFalse((Path(folder) / response_name(outgoing["request_id"])).exists())
            finally:
                db.close()


if __name__ == "__main__":
    unittest.main()
