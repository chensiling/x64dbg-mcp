from __future__ import annotations

import json
import sys
import unittest
from pathlib import Path
from unittest.mock import patch


SERVER_ROOT = Path(__file__).resolve().parents[1]
if str(SERVER_ROOT) not in sys.path:
    sys.path.insert(0, str(SERVER_ROOT))

from bridge_client import BridgeClient  # noqa: E402
from server import _call_bridge_tool, _forward_rpc_bytes  # noqa: E402


class BridgeResponseIdContractTests(unittest.TestCase):
    @staticmethod
    def _connected_client() -> BridgeClient:
        client = BridgeClient("http://127.0.0.1:21464")
        client._base_url = "http://127.0.0.1:21464"
        return client

    def test_bridge_client_accepts_producer_response_with_exact_id(self):
        client = self._connected_client()
        observed_request = {}

        def respond(method, path, payload=None, timeout_ms=0):
            observed_request.update(payload or {})
            self.assertEqual((method, path), ("POST", "/rpc"))
            return {"id": payload["id"], "result": {"value": "0x30"}}

        with patch.object(client, "_http_json", side_effect=respond):
            result = client.call("evaluate", {"expression": "0x30"})

        self.assertTrue(result["ok"])
        self.assertEqual(result["data"], {"value": "0x30"})
        self.assertEqual(result["bridge_id"], observed_request["id"])
        self.assertIs(type(observed_request["id"]), str)

    def test_bridge_client_rejects_unbound_ids_without_consuming_result(self):
        cases = {
            "missing": lambda request_id: {"result": {"secret": "unbound"}},
            "wrong_value": lambda request_id: {
                "id": f"{request_id}-other",
                "result": {"secret": "unbound"},
            },
            "wrong_type": lambda request_id: {
                "id": int(request_id),
                "result": {"secret": "unbound"},
            },
        }
        for name, response_for in cases.items():
            with self.subTest(name=name):
                client = self._connected_client()

                def respond(method, path, payload=None, timeout_ms=0):
                    return response_for(payload["id"])

                with patch("bridge_client.time.time", return_value=1.0), patch.object(
                    client, "_http_json", side_effect=respond
                ):
                    result = client.call("evaluate", {"expression": "0x30"})

                self.assertFalse(result["ok"])
                self.assertEqual(result["error"]["code"], "INVALID_RESPONSE")
                self.assertIsNone(result["data"])
                self.assertNotIn("bridge_id", result)

    def test_broker_call_path_also_binds_forwarded_response_id(self):
        def exact_response(alias, body):
            request = json.loads(body.decode("utf-8"))
            return json.dumps({"id": request["id"], "result": {"state": "paused"}}).encode("utf-8")

        with patch("server._forward_rpc_bytes", side_effect=exact_response):
            success = _call_bridge_tool("get_debug_state")
        self.assertTrue(success["ok"])
        self.assertEqual(success["data"], {"state": "paused"})

        cases = {
            "missing": lambda request_id: {"result": {"secret": "unbound"}},
            "wrong_value": lambda request_id: {
                "id": f"{request_id}-other",
                "result": {"secret": "unbound"},
            },
            "wrong_type": lambda request_id: {
                "id": int(request_id),
                "result": {"secret": "unbound"},
            },
        }
        for name, response_for in cases.items():
            with self.subTest(name=name):
                def invalid_response(alias, body):
                    request = json.loads(body.decode("utf-8"))
                    return json.dumps(response_for(request["id"])).encode("utf-8")

                with patch("server.time.time", return_value=1.0), patch(
                    "server._forward_rpc_bytes", side_effect=invalid_response
                ):
                    result = _call_bridge_tool("get_debug_state")

                self.assertFalse(result["ok"])
                self.assertEqual(result["error"]["code"], "INVALID_RESPONSE")
                self.assertIsNone(result["data"])
                self.assertNotIn("bridge_id", result)

    def test_broker_no_session_error_echoes_id_and_preserves_actionable_code(self):
        with patch("server.time.time", return_value=1.0), patch.dict(
            "server.BROKER_SESSIONS", {}, clear=True
        ):
            result = _call_bridge_tool("get_debug_state")

        self.assertFalse(result["ok"])
        self.assertEqual(result["error"]["code"], "BRIDGE_UNAVAILABLE")
        self.assertEqual(result["bridge_id"], "1000000")
        self.assertIsNone(result["data"])

    def test_broker_no_session_rejects_malformed_or_unbound_requests(self):
        cases = {
            "malformed_json": b"{",
            "malformed_utf8": b"\xff",
            "missing_id": b"{}",
            "non_string_id": b'{"id": 1}',
        }
        for name, body in cases.items():
            with self.subTest(name=name), patch.dict("server.BROKER_SESSIONS", {}, clear=True):
                response = json.loads(_forward_rpc_bytes("", body).decode("utf-8"))

            self.assertNotIn("id", response)
            self.assertEqual(response["error"]["code"], "INVALID_RESPONSE")

    def test_broker_distinguishes_invalid_addresses_from_malformed_responses(self):
        with patch("server._forward_rpc_bytes") as forward:
            invalid_address = _call_bridge_tool("read_memory", {"addr": "1000", "size": "0x1"})
        self.assertEqual(invalid_address["error"]["code"], "INVALID_ADDRESS")
        forward.assert_not_called()

        malformed_responses = {
            "malformed_json": b'{"id":',
            "malformed_utf8": b"\xff",
        }
        for name, raw in malformed_responses.items():
            with self.subTest(name=name), patch("server._forward_rpc_bytes", return_value=raw):
                result = _call_bridge_tool("get_debug_state")

            self.assertFalse(result["ok"])
            self.assertEqual(result["error"]["code"], "INVALID_RESPONSE")
            self.assertIsNone(result["data"])

    def test_health_probe_does_not_require_an_rpc_id(self):
        client = BridgeClient("http://127.0.0.1:21464")
        responses = iter([{"broker": "running"}])

        with patch.object(client, "_http_json", side_effect=lambda *args, **kwargs: next(responses)):
            self.assertTrue(client._probe_url("http://127.0.0.1:21464"))


if __name__ == "__main__":
    unittest.main()
