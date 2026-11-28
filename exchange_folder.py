"""Non-recursive and atomic exchange-folder operations."""

from __future__ import annotations

import hashlib
import os
import re
from pathlib import Path


UUID4 = r"([0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12})"
REQUEST_NAME = re.compile(r"^PGR-REQ--" + UUID4 + r"\.req$")
RESPONSE_NAME = re.compile(r"^PGR-RSP--" + UUID4 + r"\.rsp$")


def _folder(path) -> Path:
    value = Path(path)
    if not value.is_dir():
        raise OSError("Exchange folder is unavailable")
    return value


def request_name(request_id: str) -> str:
    return f"PGR-REQ--{request_id}.req"


def response_name(request_id: str) -> str:
    return f"PGR-RSP--{request_id}.rsp"


def atomic_write(folder, final_name: str, data: bytes) -> str:
    directory = _folder(folder)
    if not (REQUEST_NAME.fullmatch(final_name) or RESPONSE_NAME.fullmatch(final_name)):
        raise ValueError("Invalid exchange filename")
    final_path = directory / final_name
    temporary_path = directory / (final_name + ".tmp")
    if final_path.exists() or temporary_path.exists():
        raise FileExistsError(final_path)
    try:
        with temporary_path.open("xb") as stream:
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        written = temporary_path.read_bytes()
        if written != data:
            raise OSError("Temporary file verification failed")
        digest = hashlib.sha256(written).hexdigest()
        os.rename(temporary_path, final_path)
        return digest
    except Exception:
        try:
            temporary_path.unlink(missing_ok=True)
        except OSError:
            pass
        raise


def _discover(folder, pattern: re.Pattern) -> list[Path]:
    directory = _folder(folder)
    result = []
    for path in directory.iterdir():
        if path.is_symlink() or not path.is_file() or not pattern.fullmatch(path.name):
            continue
        result.append(path)
    return sorted(result, key=lambda path: path.name)


def discover_requests(folder) -> list[Path]:
    return _discover(folder, REQUEST_NAME)


def discover_responses(folder) -> list[Path]:
    return _discover(folder, RESPONSE_NAME)


def read_stable(path, max_bytes: int) -> bytes:
    value = Path(path)
    if value.is_symlink() or not value.is_file():
        raise OSError("Exchange file is unavailable")
    before = value.stat()
    if before.st_size > max_bytes:
        raise ValueError("Exchange file exceeds configured limit")
    data = value.read_bytes()
    after = value.stat()
    if (before.st_size, before.st_mtime_ns) != (after.st_size, after.st_mtime_ns) or len(data) != after.st_size:
        raise OSError("Exchange file changed while being read")
    return data


def reject(path) -> Path:
    source = Path(path)
    if source.suffix not in {".req", ".rsp"}:
        raise ValueError("Only final request or response files can be rejected")
    target = source.with_suffix(".rejected")
    if target.exists():
        raise FileExistsError(target)
    os.rename(source, target)
    return target
