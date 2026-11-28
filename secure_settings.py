"""Small Windows-DPAPI secret store; plaintext secrets are never serialized."""

from __future__ import annotations

import base64
import ctypes
import json
import os
from pathlib import Path
from ctypes import wintypes


class _DATA_BLOB(ctypes.Structure):
    _fields_ = [("cbData", wintypes.DWORD), ("pbData", ctypes.POINTER(wintypes.BYTE))]


def _blob(data: bytes):
    buffer = ctypes.create_string_buffer(data)
    return _DATA_BLOB(len(data), ctypes.cast(buffer, ctypes.POINTER(wintypes.BYTE))), buffer


def _crypt32():
    if os.name != "nt":
        raise OSError("Windows DPAPI is required")
    crypt32 = ctypes.windll.crypt32
    kernel32 = ctypes.windll.kernel32
    crypt32.CryptProtectData.argtypes = [
        ctypes.POINTER(_DATA_BLOB), wintypes.LPCWSTR, ctypes.POINTER(_DATA_BLOB),
        wintypes.LPVOID, wintypes.LPVOID, wintypes.DWORD, ctypes.POINTER(_DATA_BLOB),
    ]
    crypt32.CryptProtectData.restype = wintypes.BOOL
    crypt32.CryptUnprotectData.argtypes = [
        ctypes.POINTER(_DATA_BLOB), ctypes.POINTER(wintypes.LPWSTR), ctypes.POINTER(_DATA_BLOB),
        wintypes.LPVOID, wintypes.LPVOID, wintypes.DWORD, ctypes.POINTER(_DATA_BLOB),
    ]
    crypt32.CryptUnprotectData.restype = wintypes.BOOL
    kernel32.LocalFree.argtypes = [wintypes.HLOCAL]
    kernel32.LocalFree.restype = wintypes.HLOCAL
    return crypt32, kernel32


def protect_secret(secret: str, *, entropy: bytes = b"pargar-bale-bridge-v1") -> str:
    if not isinstance(secret, str) or not secret:
        raise ValueError("Secret must be a non-empty string")
    crypt32, kernel32 = _crypt32()
    source, source_buffer = _blob(secret.encode("utf-8"))
    extra, extra_buffer = _blob(entropy)
    output = _DATA_BLOB()
    if not crypt32.CryptProtectData(
        ctypes.byref(source), None, ctypes.byref(extra), None, None, 0x1, ctypes.byref(output)
    ):
        raise ctypes.WinError()
    try:
        return base64.b64encode(ctypes.string_at(output.pbData, output.cbData)).decode("ascii")
    finally:
        ctypes.memset(source_buffer, 0, len(source_buffer))
        if output.pbData:
            kernel32.LocalFree(output.pbData)
        del source_buffer, extra_buffer


def unprotect_secret(protected: str, *, entropy: bytes = b"pargar-bale-bridge-v1") -> str:
    crypt32, kernel32 = _crypt32()
    try:
        encrypted = base64.b64decode(protected, validate=True)
    except (ValueError, TypeError) as error:
        raise ValueError("Protected secret is not valid base64") from error
    source, source_buffer = _blob(encrypted)
    extra, extra_buffer = _blob(entropy)
    output = _DATA_BLOB()
    if not crypt32.CryptUnprotectData(
        ctypes.byref(source), None, ctypes.byref(extra), None, None, 0x1, ctypes.byref(output)
    ):
        raise ctypes.WinError()
    try:
        return ctypes.string_at(output.pbData, output.cbData).decode("utf-8")
    finally:
        ctypes.memset(source_buffer, 0, len(source_buffer))
        if output.pbData:
            ctypes.memset(output.pbData, 0, output.cbData)
            kernel32.LocalFree(output.pbData)
        del source_buffer, extra_buffer


def save_protected_settings(path, secrets: dict[str, str]):
    if not isinstance(secrets, dict) or any(not isinstance(key, str) for key in secrets):
        raise ValueError("Secrets must be a string dictionary")
    value = Path(path)
    value.parent.mkdir(parents=True, exist_ok=True)
    payload = {"schema_version": 1, "protected": {key: protect_secret(secret) for key, secret in secrets.items()}}
    data = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    temporary = value.with_suffix(value.suffix + ".tmp")
    try:
        with temporary.open("xb") as stream:
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, value)
    finally:
        temporary.unlink(missing_ok=True)


def load_protected_settings(path) -> dict[str, str]:
    payload = json.loads(Path(path).read_text(encoding="utf-8"))
    if set(payload) != {"schema_version", "protected"} or payload["schema_version"] != 1 or not isinstance(payload["protected"], dict):
        raise ValueError("Protected settings schema is invalid")
    return {key: unprotect_secret(value) for key, value in payload["protected"].items()}
