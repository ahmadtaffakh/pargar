"""Offline worker core. No Bale or Pargar network connection exists in phase one."""

from __future__ import annotations

from datetime import datetime, timezone

from exchange_folder import atomic_write, discover_requests, read_stable, reject, response_name
from shared_protocol import (
    ProtocolError,
    encode_envelope,
    file_sha256,
    make_response,
    parse_request,
)
from state_store import (
    claim_worker_request,
    complete_worker_request,
    mark_dispatch_started,
    worker_request,
)


def _error_response(request, *, key, key_id, producer, status, code, message, now):
    response = make_response(
        key=key, key_id=key_id, request=request, status=status,
        created_at=now, completed_at=now, result=None,
        error_code=code, error_message=message[:500], producer=producer,
    )
    return encode_envelope(response)


def process_request_bytes(db, data: bytes, *, keys: dict[str, bytes], key_id: str,
                          producer: dict, handlers: dict | None = None,
                          now: datetime | None = None) -> bytes:
    current = now or datetime.now(timezone.utc)
    request = parse_request(data, keys, now=current)
    digest = file_sha256(encode_envelope(request))
    outcome = claim_worker_request(db, request["request_id"], digest, request["command"])
    row = worker_request(db, request["request_id"])
    if outcome == "replay":
        return bytes(row["response_bytes"])
    if outcome == "ambiguous":
        response_bytes = _error_response(
            request, key=keys[key_id], key_id=key_id, producer=producer,
            status="ambiguous", code="AMBIGUOUS_PARGAR_RESULT",
            message="Previous delivery result is ambiguous; automatic retry is disabled.", now=current,
        )
        complete_worker_request(
            db, request["request_id"], "ambiguous", response_bytes,
            file_sha256(response_bytes), "AMBIGUOUS_PARGAR_RESULT",
        )
        return response_bytes

    selected = dict(handlers or {})
    selected.setdefault("health_check", lambda _payload: {"worker_status": "ready", "live_pargar": False})
    selected.setdefault(
        "get_request_status",
        lambda payload: _request_status(db, payload["target_request_id"]),
    )
    handler = selected.get(request["command"])
    if handler is None:
        response_bytes = _error_response(
            request, key=keys[key_id], key_id=key_id, producer=producer,
            status="failed", code="PARGAR_NOT_CONFIGURED",
            message="This command is offline-only in phase one.", now=current,
        )
        status, error_code = "failed", "PARGAR_NOT_CONFIGURED"
    else:
        if request["command"] == "send_reply":
            mark_dispatch_started(db, request["request_id"])
        try:
            result = handler(request["payload"])
            if not isinstance(result, dict):
                raise ValueError("Handler result must be an object")
            response = make_response(
                key=keys[key_id], key_id=key_id, request=request, status="succeeded",
                created_at=current, completed_at=current, result=result,
                error_code=None, error_message=None, producer=producer,
            )
            response_bytes = encode_envelope(response)
            status, error_code = "succeeded", None
        except Exception:
            ambiguous = request["command"] == "send_reply"
            status = "ambiguous" if ambiguous else "failed"
            error_code = "AMBIGUOUS_PARGAR_RESULT" if ambiguous else "OPERATION_FAILED"
            message = (
                "Delivery may have started; automatic retry is disabled."
                if ambiguous else "Offline handler failed."
            )
            response_bytes = _error_response(
                request, key=keys[key_id], key_id=key_id, producer=producer,
                status=status, code=error_code, message=message, now=current,
            )
    complete_worker_request(
        db, request["request_id"], status, response_bytes,
        file_sha256(response_bytes), error_code,
    )
    return response_bytes


def _request_status(db, request_id: str) -> dict:
    row = worker_request(db, request_id)
    return {
        "request_id": request_id,
        "status": "unknown" if row is None else row["status"],
        "error_code": None if row is None else row["error_code"],
    }


def process_exchange_once(folder, db, *, keys: dict[str, bytes], key_id: str,
                          producer: dict, handlers: dict | None = None,
                          now: datetime | None = None) -> list[tuple[str, str]]:
    current = now or datetime.now(timezone.utc)
    valid = []
    events = []
    for path in discover_requests(folder):
        try:
            data = read_stable(path, 256 * 1024)
            request = parse_request(data, keys, now=current)
            filename_id = path.name[len("PGR-REQ--"):-len(".req")]
            if filename_id != request["request_id"]:
                raise ProtocolError("INVALID_SCHEMA", "Filename does not match request_id")
            valid.append((request["sequence"], request["request_id"], path, data))
        except (OSError, ValueError, ProtocolError) as error:
            code = error.code if isinstance(error, ProtocolError) else "INVALID_SCHEMA"
            try:
                reject(path)
            except (OSError, ValueError):
                pass
            events.append((path.name, code))
    for _sequence, request_id, path, data in sorted(valid):
        try:
            response_bytes = process_request_bytes(
                db, data, keys=keys, key_id=key_id, producer=producer,
                handlers=handlers, now=current,
            )
            name = response_name(request_id)
            try:
                atomic_write(folder, name, response_bytes)
            except FileExistsError:
                existing = read_stable(path.parent / name, 1024 * 1024)
                if existing != response_bytes:
                    raise ValueError("RESPONSE_FILE_CONFLICT")
            events.append((path.name, "processed"))
        except Exception as error:
            events.append((path.name, str(error)))
    return events
