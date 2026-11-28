import base64
import io
import json
import unittest

from pargar_api_probe import _authorization, _shape, request_json, run_probe


class FakeHeaders(dict):
    def get(self, key, default=None):
        return super().get(key, default)


class FakeResponse:
    def __init__(self, body, status=200):
        self.status = status
        self.headers = FakeHeaders({"Content-Type": "application/json"})
        self._stream = io.BytesIO(json.dumps(body).encode("utf-8"))

    def read(self):
        return self._stream.read()

    def __enter__(self):
        return self

    def __exit__(self, *_args):
        return False


class FakeOpener:
    def __init__(self, responses):
        self.responses = iter(responses)
        self.requests = []

    def open(self, request, timeout):
        self.requests.append((request, timeout))
        return FakeResponse(next(self.responses))


class PargarApiProbeTest(unittest.TestCase):
    def test_basic_auth_uses_utf8_and_is_not_part_of_report(self):
        header = _authorization("کاربر", "توکن")
        decoded = base64.b64decode(header.removeprefix("Basic ")).decode("utf-8")
        self.assertEqual(decoded, "کاربر:توکن")

        opener = FakeOpener([{"Succeeded": True}])
        result, _body = request_json(
            opener, header, "http://pargar/Fonix", "auth",
            "inf.Api/v0/Authentication/Authenticate", None, 10,
        )
        self.assertNotIn("Authorization", json.dumps(result))
        self.assertNotIn("توکن", json.dumps(result, ensure_ascii=False))

    def test_shape_keeps_schema_but_removes_values(self):
        shaped = _shape({"Entity": {"MailId": "private-id", "IsRead": False}})
        serialized = json.dumps(shaped)
        self.assertIn("MailId", serialized)
        self.assertIn('"type": "str"', serialized)
        self.assertNotIn("private-id", serialized)

    def test_failed_authentication_stops_follow_up_calls(self):
        opener = FakeOpener([{"Succeeded": False, "Message": "bad token"}])
        result = run_probe(
            opener,
            base_url="http://pargar/Fonix",
            username="user",
            token="secret",
            timeout=10,
            start_date="01/01/2000",
            end_date="12/31/2099",
        )
        self.assertEqual(len(opener.requests), 1)
        self.assertEqual(result["stopped_after"], "authentication")

    def test_successful_probe_chains_discovered_ids_without_reporting_them(self):
        inbox_id = "11111111-1111-1111-1111-111111111111"
        type_id = "22222222-2222-2222-2222-222222222222"
        mail_id = "33333333-3333-3333-3333-333333333333"
        opener = FakeOpener([
            {"Succeeded": True},
            {"Entities": [{"InboxId": inbox_id}], "Succeeded": True},
            {"Results": [{"Id": type_id, "Text": "Letter"}]},
            {"Entities": []},
            {"Entities": []},
            {"TotalCount": 1, "Succeeded": True},
            {"Entities": [{"MailId": mail_id}], "Succeeded": True},
            {"Entities": [], "Succeeded": True},
            {"Entity": {"MailId": mail_id}, "Succeeded": True},
            {"Entities": [], "Succeeded": True},
        ])
        result = run_probe(
            opener,
            base_url="http://pargar/Fonix",
            username="user",
            token="secret",
            timeout=10,
            start_date="01/01/2000",
            end_date="12/31/2099",
        )
        self.assertEqual(result["discovered"], {
            "inbox": True, "letter_entity_type": True, "message": True,
        })
        report = json.dumps(result)
        self.assertNotIn(inbox_id, report)
        self.assertNotIn(type_id, report)
        self.assertNotIn(mail_id, report)
        self.assertIn("inboxId=" + inbox_id, opener.requests[6][0].full_url)


if __name__ == "__main__":
    unittest.main()
