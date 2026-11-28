"""Separate local SQLite state for gateway and intranet worker."""

from __future__ import annotations

import sqlite3
import time
from pathlib import Path


def _open(path) -> sqlite3.Connection:
    value = Path(path)
    value.parent.mkdir(parents=True, exist_ok=True)
    connection = sqlite3.connect(value, timeout=15)
    connection.row_factory = sqlite3.Row
    connection.execute("PRAGMA journal_mode=WAL")
    connection.execute("PRAGMA foreign_keys=ON")
    return connection


def open_worker_state(path) -> sqlite3.Connection:
    db = _open(path)
    db.execute(
        "CREATE TABLE IF NOT EXISTS requests ("
        "request_id TEXT PRIMARY KEY, file_hash TEXT NOT NULL, command TEXT NOT NULL, "
        "status TEXT NOT NULL, dispatch_started INTEGER NOT NULL DEFAULT 0, "
        "response_bytes BLOB, response_file_hash TEXT, error_code TEXT, "
        "created_at REAL NOT NULL, updated_at REAL NOT NULL)"
    )
    db.execute(
        "CREATE TABLE IF NOT EXISTS audit ("
        "id INTEGER PRIMARY KEY, request_id TEXT, event TEXT NOT NULL, created_at REAL NOT NULL)"
    )
    db.commit()
    return db


def open_thin_state(path) -> sqlite3.Connection:
    db = _open(path)
    db.execute(
        "CREATE TABLE IF NOT EXISTS requests ("
        "request_id TEXT PRIMARY KEY, actor_ref TEXT NOT NULL, command TEXT NOT NULL, "
        "status TEXT NOT NULL, request_file_hash TEXT NOT NULL, response_bytes BLOB, "
        "response_file_hash TEXT, created_at REAL NOT NULL, updated_at REAL NOT NULL)"
    )
    db.execute(
        "CREATE TABLE IF NOT EXISTS audit ("
        "id INTEGER PRIMARY KEY, actor_ref TEXT, event TEXT NOT NULL, created_at REAL NOT NULL)"
    )
    db.commit()
    return db


def claim_worker_request(db, request_id: str, file_hash: str, command: str, *, now: float | None = None) -> str:
    timestamp = time.time() if now is None else now
    db.execute("BEGIN IMMEDIATE")
    try:
        row = db.execute("SELECT * FROM requests WHERE request_id=?", (request_id,)).fetchone()
        if row is None:
            db.execute(
                "INSERT INTO requests(request_id,file_hash,command,status,created_at,updated_at) "
                "VALUES(?,?,?,?,?,?)",
                (request_id, file_hash, command, "processing", timestamp, timestamp),
            )
            outcome = "new"
        elif row["file_hash"] != file_hash or row["command"] != command:
            raise ValueError("REQUEST_ID_CONFLICT")
        elif row["response_bytes"] is not None:
            outcome = "replay"
        elif row["status"] in {"pending", "processing"} and not row["dispatch_started"]:
            db.execute("UPDATE requests SET status='processing',updated_at=? WHERE request_id=?", (timestamp, request_id))
            outcome = "resume"
        else:
            outcome = row["status"]
        db.commit()
        return outcome
    except Exception:
        db.rollback()
        raise


def mark_dispatch_started(db, request_id: str, *, now: float | None = None):
    timestamp = time.time() if now is None else now
    with db:
        changed = db.execute(
            "UPDATE requests SET dispatch_started=1,updated_at=? "
            "WHERE request_id=? AND status='processing' AND dispatch_started=0",
            (timestamp, request_id),
        ).rowcount
    if changed != 1:
        raise ValueError("REQUEST_NOT_DISPATCHABLE")


def complete_worker_request(db, request_id: str, status: str, response_bytes: bytes,
                            response_file_hash: str, error_code: str | None, *, now: float | None = None):
    timestamp = time.time() if now is None else now
    with db:
        changed = db.execute(
            "UPDATE requests SET status=?,response_bytes=?,response_file_hash=?,error_code=?,updated_at=? "
            "WHERE request_id=?",
            (status, response_bytes, response_file_hash, error_code, timestamp, request_id),
        ).rowcount
    if changed != 1:
        raise ValueError("UNKNOWN_REQUEST")


def worker_request(db, request_id: str):
    return db.execute("SELECT * FROM requests WHERE request_id=?", (request_id,)).fetchone()


def recover_worker_requests(db, *, now: float | None = None) -> tuple[int, int]:
    timestamp = time.time() if now is None else now
    with db:
        ambiguous = db.execute(
            "UPDATE requests SET status='ambiguous',error_code='AMBIGUOUS_PARGAR_RESULT',updated_at=? "
            "WHERE status='processing' AND command='send_reply' AND dispatch_started=1",
            (timestamp,),
        ).rowcount
        pending = db.execute(
            "UPDATE requests SET status='pending',updated_at=? "
            "WHERE status='processing' AND dispatch_started=0",
            (timestamp,),
        ).rowcount
    return pending, ambiguous


def record_thin_request(db, request_id: str, actor_ref: str, command: str, file_hash: str,
                        *, now: float | None = None):
    timestamp = time.time() if now is None else now
    with db:
        db.execute(
            "INSERT INTO requests(request_id,actor_ref,command,status,request_file_hash,created_at,updated_at) "
            "VALUES(?,?,?,?,?,?,?)",
            (request_id, actor_ref, command, "pending", file_hash, timestamp, timestamp),
        )


def record_thin_response(db, request_id: str, response_bytes: bytes, response_file_hash: str,
                         status: str, *, now: float | None = None):
    timestamp = time.time() if now is None else now
    with db:
        changed = db.execute(
            "UPDATE requests SET status=?,response_bytes=?,response_file_hash=?,updated_at=? WHERE request_id=?",
            (status, response_bytes, response_file_hash, timestamp, request_id),
        ).rowcount
    if changed != 1:
        raise ValueError("RESPONSE_WITHOUT_REQUEST")
