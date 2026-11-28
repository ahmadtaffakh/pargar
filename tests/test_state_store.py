import sqlite3
import tempfile
import unittest
from pathlib import Path

from state_store import (
    claim_worker_request,
    complete_worker_request,
    mark_dispatch_started,
    open_thin_state,
    open_worker_state,
    record_thin_request,
    record_thin_response,
    recover_worker_requests,
    worker_request,
)


class StateStoreTest(unittest.TestCase):
    def test_duplicate_replays_previous_response(self):
        with tempfile.TemporaryDirectory() as folder:
            db = open_worker_state(Path(folder) / "worker.sqlite3")
            try:
                self.assertEqual(claim_worker_request(db, "id", "hash", "health_check"), "new")
                complete_worker_request(db, "id", "succeeded", b"response", "rsp-hash", None)
                self.assertEqual(claim_worker_request(db, "id", "hash", "health_check"), "replay")
                self.assertEqual(bytes(worker_request(db, "id")["response_bytes"]), b"response")
            finally:
                db.close()

    def test_same_request_id_with_different_hash_is_rejected(self):
        with tempfile.TemporaryDirectory() as folder:
            db = open_worker_state(Path(folder) / "worker.sqlite3")
            try:
                claim_worker_request(db, "id", "hash-1", "health_check")
                with self.assertRaisesRegex(ValueError, "REQUEST_ID_CONFLICT"):
                    claim_worker_request(db, "id", "hash-2", "health_check")
            finally:
                db.close()

    def test_restart_retries_safe_work_but_not_started_send_reply(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "worker.sqlite3"
            db = open_worker_state(path)
            claim_worker_request(db, "read", "hash-1", "list_inbox")
            claim_worker_request(db, "send", "hash-2", "send_reply")
            mark_dispatch_started(db, "send")
            db.close()

            db = open_worker_state(path)
            try:
                pending, ambiguous = recover_worker_requests(db)
                self.assertEqual((pending, ambiguous), (1, 1))
                self.assertEqual(worker_request(db, "read")["status"], "pending")
                self.assertEqual(worker_request(db, "send")["status"], "ambiguous")
            finally:
                db.close()

    def test_thin_and_worker_use_separate_databases(self):
        with tempfile.TemporaryDirectory() as folder:
            thin_path = Path(folder) / "thin.sqlite3"
            worker_path = Path(folder) / "worker.sqlite3"
            thin = open_thin_state(thin_path)
            worker = open_worker_state(worker_path)
            try:
                record_thin_request(thin, "id", "actor", "health_check", "hash")
                record_thin_response(thin, "id", b"response", "rsp-hash", "succeeded")
                self.assertIsNone(worker_request(worker, "id"))
                self.assertNotEqual(thin_path, worker_path)
            finally:
                thin.close()
                worker.close()

    def test_sqlite_schema_has_no_credential_columns(self):
        with tempfile.TemporaryDirectory() as folder:
            db = open_worker_state(Path(folder) / "worker.sqlite3")
            try:
                columns = {row[1].lower() for row in db.execute("PRAGMA table_info(requests)")}
                self.assertTrue(columns.isdisjoint({"token", "password", "credential", "secret"}))
            finally:
                db.close()

    def test_response_without_thin_request_is_rejected(self):
        with tempfile.TemporaryDirectory() as folder:
            db = open_thin_state(Path(folder) / "thin.sqlite3")
            try:
                with self.assertRaisesRegex(ValueError, "RESPONSE_WITHOUT_REQUEST"):
                    record_thin_response(db, "missing", b"response", "hash", "succeeded")
            finally:
                db.close()


if __name__ == "__main__":
    unittest.main()
