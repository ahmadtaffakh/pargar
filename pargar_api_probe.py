"""Read-only probe for the Pargar HTTP API documented in ``API (1).pdf``.

The probe never sends POST/PUT/PATCH/DELETE requests and never writes the API
token to its report.  It records response shapes instead of correspondence
contents so the resulting JSON can be shared for implementation work.
"""

from __future__ import annotations

import argparse
import base64
import getpass
import json
import os
import ssl
import sys
from datetime import datetime, timezone
from pathlib import Path
from urllib.error import HTTPError, URLError
from urllib.parse import urlencode
from urllib.request import Request, build_opener, HTTPSHandler


DEFAULT_OUTPUT = "pargar-api-probe-result.json"


def _url(base_url: str, path: str, params: dict | None = None) -> str:
    result = base_url.rstrip("/") + "/" + path.lstrip("/")
    if params:
        result += "?" + urlencode(
            {key: value for key, value in params.items() if value is not None}
        )
    return result


def _authorization(username: str, token: str) -> str:
    credentials = f"{username}:{token}".encode("utf-8")
    return "Basic " + base64.b64encode(credentials).decode("ascii")


def _shape(value, *, depth: int = 0):
    """Keep field names and types, but remove correspondence values."""
    if depth >= 8:
        return {"type": type(value).__name__, "truncated": True}
    if isinstance(value, dict):
        return {key: _shape(item, depth=depth + 1) for key, item in value.items()}
    if isinstance(value, list):
        result = {"type": "list", "count": len(value), "items": []}
        if value:
            result["items"] = [_shape(value[0], depth=depth + 1)]
        return result
    if value is None:
        return {"type": "null"}
    if isinstance(value, bool):
        return {"type": "bool"}
    if isinstance(value, str):
        return {"type": "str", "length": len(value)}
    if isinstance(value, (int, float)):
        return {"type": type(value).__name__}
    return {"type": type(value).__name__}


def _api_summary(body):
    if not isinstance(body, dict):
        return None
    return {
        key: body.get(key)
        for key in ("Succeeded", "ErrorCode", "Message", "ShowToUser", "TotalCount", "Total")
        if key in body
    }


def _safe_params(params: dict | None) -> dict:
    result = {}
    for key, value in (params or {}).items():
        lowered = key.lower()
        if lowered == "username" or lowered == "id" or lowered.endswith("id"):
            result[key] = {"provided": value is not None, "value_included": False}
        else:
            result[key] = value
    return result


def request_json(opener, authorization: str, base_url: str, name: str,
                 path: str, params: dict | None, timeout: float):
    url = _url(base_url, path, params)
    request = Request(
        url,
        method="GET",
        headers={"Authorization": authorization, "Accept": "application/json"},
    )
    try:
        with opener.open(request, timeout=timeout) as response:
            status = response.status
            content_type = response.headers.get("Content-Type", "")
            raw = response.read()
    except HTTPError as error:
        status = error.code
        content_type = error.headers.get("Content-Type", "")
        raw = error.read()
    except (URLError, TimeoutError, OSError) as error:
        return {
            "name": name,
            "method": "GET",
            "path": path,
            "params": _safe_params(params),
            "transport_error": f"{type(error).__name__}: {error}",
        }, None

    try:
        body = json.loads(raw.decode("utf-8-sig"))
        parse_error = None
    except (UnicodeDecodeError, json.JSONDecodeError) as error:
        body = None
        parse_error = f"{type(error).__name__}: {error}"

    result = {
        "name": name,
        "method": "GET",
        "path": path,
        "params": _safe_params(params),
        "http_status": status,
        "content_type": content_type,
        "response_bytes": len(raw),
        "api_summary": _api_summary(body),
        "body_shape": _shape(body) if body is not None else None,
    }
    if parse_error:
        result["parse_error"] = parse_error
    return result, body


def _entities(body, *keys):
    if not isinstance(body, dict):
        return []
    for key in keys:
        value = body.get(key)
        if isinstance(value, list):
            return value
    return []


def _first_value(items, key: str):
    for item in items:
        if isinstance(item, dict) and item.get(key):
            return item[key]
    return None


def run_probe(opener, *, base_url: str, username: str, token: str,
              timeout: float, start_date: str, end_date: str) -> dict:
    authorization = _authorization(username, token)
    checks = []

    def get(name, path, params=None):
        result, body = request_json(
            opener, authorization, base_url, name, path, params, timeout
        )
        checks.append(result)
        return body

    authentication = get(
        "authentication", "inf.Api/v0/Authentication/Authenticate"
    )
    auth_check = checks[-1]
    if (
        auth_check.get("http_status") != 200
        or isinstance(authentication, dict) and authentication.get("Succeeded") is False
    ):
        return {"checks": checks, "stopped_after": "authentication"}

    inbox_body = get("get_inboxes", "MailBox.Api/v0/Messages/GetInbox")
    entity_types_body = get(
        "get_entity_types", "MailBox.Api/v0/Messages/GetEntityTypes"
    )
    get(
        "get_sender_contacts",
        "MailBox.Api/v0/Messages/GetCurrentUserSenderContacts",
        {"pageNum": 0, "searchterm": "", "pageSize": 5},
    )
    get(
        "get_receiving_candidates",
        "MailBox.Api/v0/Messages/MessageReceivingCandidates",
        {"pageNum": 0, "searchterm": "", "pageSize": 5},
    )

    inbox_id = _first_value(_entities(inbox_body, "Entities", "Results"), "InboxId")
    entity_types = _entities(entity_types_body, "Results", "Entities")
    letter_type_id = next(
        (
            item.get("Id")
            for item in entity_types
            if isinstance(item, dict) and str(item.get("Text", "")).lower() == "letter"
        ),
        None,
    )

    incoming_body = None
    if inbox_id:
        get(
            "incoming_mail_count",
            "MailBox.Api/v0/Messages/IncomingMailsCount",
            {"inboxId": inbox_id},
        )
        incoming_body = get(
            "incoming_mails_v1",
            "MailBox.Api/v1/Messages/IncomingMails",
            {
                "inboxId": inbox_id,
                "startDate": start_date,
                "endDate": end_date,
                "skip": 0,
                "take": 5,
            },
        )
        if letter_type_id:
            get(
                "incoming_letters_v0",
                "MailBox.Api/v0/Messages/IncomingMails",
                {
                    "inboxId": inbox_id,
                    "referenceTypeId": letter_type_id,
                    "startDate": start_date,
                    "endDate": end_date,
                    "isRead": False,
                    "skip": 0,
                    "take": 5,
                },
            )

    mail_id = _first_value(_entities(incoming_body, "Entities", "Results"), "MailId")
    if mail_id:
        get("get_message", "MailBox.Api/v0/Messages/Get", {"id": mail_id})
        chain_body = get(
            "get_mail_chain",
            "MailBox.Api/v0/Messages/GetMailChainTextBody",
            {
                "mailId": mail_id,
                "orderSentDateAsc": False,
                "onlyDirectChain": False,
            },
        )
        if checks[-1].get("http_status") == 404:
            get(
                "get_mail_chain_documented_typo",
                "MailBox.Api/v0/Messsage/GetMailChainTextBody",
                {
                    "mailId": mail_id,
                    "orderSentDateAsc": False,
                    "onlyDirectChain": False,
                },
            )
            chain_body = chain_body or None

    return {
        "checks": checks,
        "discovered": {
            "inbox": bool(inbox_id),
            "letter_entity_type": bool(letter_type_id),
            "message": bool(mail_id),
        },
    }


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Run read-only Pargar API checks and create a share-safe JSON report."
    )
    parser.add_argument("--base-url", default=os.environ.get("PARGAR_BASE_URL"))
    parser.add_argument("--username", default=os.environ.get("PARGAR_USERNAME"))
    parser.add_argument("--output", default=DEFAULT_OUTPUT)
    parser.add_argument("--timeout", type=float, default=30.0)
    parser.add_argument("--start-date", default="01/01/2000", help="MM/DD/YYYY")
    parser.add_argument("--end-date", default="12/31/2099", help="MM/DD/YYYY")
    parser.add_argument(
        "--insecure",
        action="store_true",
        help="Disable TLS certificate validation for an internal HTTPS server.",
    )
    return parser


def main(argv=None) -> int:
    args = _parser().parse_args(argv)
    base_url = args.base_url or input("Pargar base URL (example: http://server/Fonix): ").strip()
    username = args.username or input("Pargar username: ").strip()
    token = os.environ.get("PARGAR_API_TOKEN") or getpass.getpass("Pargar API token: ")
    if not base_url or not username or not token:
        print("Base URL, username, and API token are required.", file=sys.stderr)
        return 2

    context = ssl._create_unverified_context() if args.insecure else ssl.create_default_context()
    opener = build_opener(HTTPSHandler(context=context))
    result = run_probe(
        opener,
        base_url=base_url,
        username=username,
        token=token,
        timeout=args.timeout,
        start_date=args.start_date,
        end_date=args.end_date,
    )
    report = {
        "probe_version": "1.0",
        "created_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "base_url_included": False,
        "username_included": bool(username),
        "token_included": False,
        "read_only": True,
        **result,
    }
    output = Path(args.output)
    output.write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8")
    print(f"Report written to: {output.resolve()}")
    print(f"Completed checks: {len(report['checks'])}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
