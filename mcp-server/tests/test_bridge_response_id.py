from __future__ import annotations

import asyncio
import io
import json
import sys
import unittest
import urllib.error
from pathlib import Path
from unittest.mock import patch

from mcp.types import CallToolRequest, CallToolRequestParams


SERVER_ROOT = Path(__file__).resolve().parents[1]
if str(SERVER_ROOT) not in sys.path:
    sys.path.insert(0, str(SERVER_ROOT))

from bridge_client import BridgeClient  # noqa: E402
from server import (  # noqa: E402
    BrokerHandler,
    _call_bridge_tool,
    _create_stdio_mcp_server,
    _forward_rpc_bytes,
    _rpc_proxy_route,
    _utc_now,
)


class _BytesResponse:
    def __init__(self, body: bytes):
        self.body = body

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False

    def read(self, limit: int = -1) -> bytes:
        return self.body if limit < 0 else self.body[:limit]


class _RawRouteRequest:
    def __init__(self, body: bytes, alias: str = ""):
        self._body = body
        self.path_params = {"alias": alias}

    async def body(self) -> bytes:
        return self._body


class _FakeBridgeClient:
    def __init__(self):
        self.connect_count = 0
        self.call_count = 0

    def connect(self) -> bool:
        self.connect_count += 1
        return True

    def call(self, command, params=None):
        self.call_count += 1
        raise AssertionError(f"unexpected bridge call: {command} {params}")


class BridgeResponseIdContractTests(unittest.TestCase):
    @staticmethod
    def _connected_client() -> BridgeClient:
        client = BridgeClient("http://127.0.0.1:21464")
        client._base_url = "http://127.0.0.1:21464"
        return client

    @staticmethod
    def _session(alias: str = "A") -> dict:
        return {
            "alias": alias,
            "plugin_id": f"plugin-{alias}",
            "control_url": "http://127.0.0.1:21464",
            "last_seen": _utc_now(),
        }

    @staticmethod
    def _strict_response_cases(request_id: str) -> dict[str, bytes]:
        return {
            "duplicate_id_expected_last": (
                f'{{"id":"wrong","id":"{request_id}","result":{{"secret":"unbound"}}}}'
            ).encode("utf-8"),
            "duplicate_id_expected_first": (
                f'{{"id":"{request_id}","id":"wrong","result":{{"secret":"unbound"}}}}'
            ).encode("utf-8"),
            "duplicate_id_identical": (
                f'{{"id":"{request_id}","id":"{request_id}","result":{{"secret":"unbound"}}}}'
            ).encode("utf-8"),
            "duplicate_non_id": (
                f'{{"id":"{request_id}","result":{{"secret":"first"}},'
                '"result":{"secret":"last"}}}'
            ).encode("utf-8"),
            "duplicate_nested": (
                f'{{"id":"{request_id}","result":{{"value":"first","value":"last"}}}}'
            ).encode("utf-8"),
            "nonfinite_number": (
                f'{{"id":"{request_id}","result":{{"value":NaN}}}}'
            ).encode("utf-8"),
            "positive_float_overflow": (
                f'{{"id":"{request_id}","result":{{"secret":"unbound","value":1e999}}}}'
            ).encode("utf-8"),
            "negative_float_overflow": (
                f'{{"id":"{request_id}","result":{{"secret":"unbound","value":-1e999}}}}'
            ).encode("utf-8"),
        }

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

    def test_bridge_client_strictly_rejects_duplicate_members_and_nonfinite_numbers(self):
        for name, raw in self._strict_response_cases("1000000").items():
            with self.subTest(name=name):
                client = self._connected_client()
                with patch("bridge_client.time.time", return_value=1.0), patch(
                    "bridge_client.urllib.request.urlopen",
                    return_value=_BytesResponse(raw),
                ):
                    result = client.call("evaluate", {"expression": "0x30"})

                self.assertFalse(result["ok"])
                self.assertEqual(result["error"]["code"], "INVALID_RESPONSE")
                self.assertIsNone(result["data"])
                self.assertNotIn("secret", json.dumps(result))

    def test_bridge_client_classifies_malformed_bodies_and_transport_failures(self):
        malformed_bodies = {
            "empty": b"",
            "malformed_json": b'{"id":',
            "malformed_utf8": b"\xff",
        }
        for name, raw in malformed_bodies.items():
            with self.subTest(name=name):
                client = self._connected_client()
                with patch(
                    "bridge_client.urllib.request.urlopen",
                    return_value=_BytesResponse(raw),
                ):
                    result = client.call("get_debug_state")
                self.assertFalse(result["ok"])
                self.assertEqual(result["error"]["code"], "INVALID_RESPONSE")
                self.assertIsNone(result["data"])

        transport_errors = {
            "url": urllib.error.URLError("connection refused"),
            "timeout": TimeoutError("timed out"),
            "os": OSError("socket failed"),
        }
        for name, error in transport_errors.items():
            with self.subTest(name=name):
                client = self._connected_client()
                with patch("bridge_client.urllib.request.urlopen", side_effect=error):
                    result = client.call("get_debug_state")
                self.assertFalse(result["ok"])
                self.assertEqual(result["error"]["code"], "TRANSPORT_ERROR")
                self.assertIsNone(result["data"])

    def test_bridge_client_rejects_invalid_address_before_io(self):
        client = self._connected_client()
        with patch("bridge_client.urllib.request.urlopen") as urlopen:
            result = client.call("read_memory", {"addr": "1000", "size": "0x1"})
        self.assertFalse(result["ok"])
        self.assertEqual(result["error"]["code"], "INVALID_ADDRESS")
        self.assertIsNone(result["data"])
        urlopen.assert_not_called()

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

    def test_broker_call_path_strictly_rejects_duplicate_members_and_nonfinite_numbers(self):
        for name, raw in self._strict_response_cases("1000000").items():
            with self.subTest(name=name), patch("server.time.time", return_value=1.0), patch(
                "server._forward_rpc_bytes",
                return_value=raw,
            ):
                result = _call_bridge_tool("get_debug_state")

            self.assertFalse(result["ok"])
            self.assertEqual(result["error"]["code"], "INVALID_RESPONSE")
            self.assertIsNone(result["data"])
            self.assertNotIn("secret", json.dumps(result))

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
            "empty": b"",
            "malformed_json": b"{",
            "malformed_utf8": b"\xff",
            "missing_id": b"{}",
            "non_string_id": b'{"id": 1}',
            "duplicate_id_expected_last": b'{"id":"wrong","id":"req-42"}',
            "duplicate_id_expected_first": b'{"id":"req-42","id":"wrong"}',
            "duplicate_id_identical": b'{"id":"req-42","id":"req-42"}',
            "duplicate_non_id": b'{"id":"req-42","params":{},"params":{}}',
            "duplicate_nested": b'{"id":"req-42","params":{"x":1,"x":1}}',
            "nonfinite": b'{"id":"req-42","params":{"x":Infinity}}',
            "float_overflow": b'{"id":"req-42","params":{"x":1e999}}',
        }
        sessions = {"plugin-A": self._session()}
        for name, body in cases.items():
            with self.subTest(name=name), patch.dict(
                "server.BROKER_SESSIONS", sessions, clear=True
            ), patch("server.urllib.request.urlopen") as urlopen:
                response = json.loads(_forward_rpc_bytes("", body).decode("utf-8"))

            self.assertNotIn("id", response)
            self.assertEqual(response["error"]["code"], "INVALID_RESPONSE")
            urlopen.assert_not_called()

    def test_broker_session_errors_echo_id_with_distinct_typed_codes(self):
        body = b'{"id":"req-42","method":"get_debug_state","params":{}}'
        cases = (
            ("no_session", "", {}, "BRIDGE_UNAVAILABLE"),
            (
                "multiple_sessions",
                "",
                {"plugin-A": self._session("A"), "plugin-B": self._session("B")},
                "SESSION_AMBIGUOUS",
            ),
            (
                "missing_alias",
                "B",
                {"plugin-A": self._session("A")},
                "SESSION_NOT_FOUND",
            ),
        )
        for name, alias, sessions, expected_code in cases:
            with self.subTest(name=name), patch.dict(
                "server.BROKER_SESSIONS", sessions, clear=True
            ), patch("server.urllib.request.urlopen") as urlopen:
                response = json.loads(_forward_rpc_bytes(alias, body).decode("utf-8"))

            self.assertEqual(response["id"], "req-42")
            self.assertEqual(response["error"]["code"], expected_code)
            urlopen.assert_not_called()

    def test_broker_upstream_transport_errors_echo_id_and_typed_code(self):
        body = b'{"id":"req-42","method":"get_debug_state","params":{}}'
        errors = {
            "url": urllib.error.URLError("upstream unavailable"),
            "timeout": TimeoutError("upstream timeout"),
            "os": OSError("upstream socket failed"),
        }
        for name, error in errors.items():
            with self.subTest(name=name), patch.dict(
                "server.BROKER_SESSIONS", {"plugin-A": self._session()}, clear=True
            ), patch("server.urllib.request.urlopen", side_effect=error):
                response = json.loads(_forward_rpc_bytes("", body).decode("utf-8"))

            self.assertEqual(response["id"], "req-42")
            self.assertEqual(response["error"]["code"], "TRANSPORT_ERROR")

        invalid_session = self._session()
        invalid_session["control_url"] = ""
        with patch.dict(
            "server.BROKER_SESSIONS", {"plugin-A": invalid_session}, clear=True
        ):
            response = json.loads(_forward_rpc_bytes("", body).decode("utf-8"))
        self.assertEqual(response["id"], "req-42")
        self.assertEqual(response["error"]["code"], "TRANSPORT_ERROR")

    def test_raw_broker_rejects_malformed_duplicate_or_unbound_upstream_response(self):
        body = b'{"id":"req-42","method":"get_debug_state","params":{}}'
        responses = {
            "malformed": b"{",
            "malformed_utf8": b"\xff",
            "duplicate_id": b'{"id":"wrong","id":"req-42","result":{"secret":1}}',
            "duplicate_nested": b'{"id":"req-42","result":{"secret":1,"secret":2}}',
            "wrong_id": b'{"id":"other","result":{"secret":1}}',
            "nonfinite": b'{"id":"req-42","result":{"value":-Infinity}}',
            "float_overflow": b'{"id":"req-42","result":{"secret":"unbound","value":-1e999}}',
        }
        for name, raw in responses.items():
            with self.subTest(name=name), patch.dict(
                "server.BROKER_SESSIONS", {"plugin-A": self._session()}, clear=True
            ), patch(
                "server.urllib.request.urlopen",
                return_value=_BytesResponse(raw),
            ):
                response = json.loads(_forward_rpc_bytes("", body).decode("utf-8"))

            self.assertEqual(response["id"], "req-42")
            self.assertEqual(response["error"]["code"], "INVALID_RESPONSE")
            self.assertNotIn("secret", json.dumps(response))

    def test_asgi_and_legacy_raw_routes_share_the_strict_forwarding_boundary(self):
        duplicate = b'{"id":"req-42","params":{"x":1,"x":2}}'
        with patch.dict(
            "server.BROKER_SESSIONS", {"plugin-A": self._session()}, clear=True
        ), patch("server.urllib.request.urlopen") as urlopen:
            asgi_response = asyncio.run(_rpc_proxy_route(_RawRouteRequest(duplicate)))
        asgi_payload = json.loads(asgi_response.body.decode("utf-8"))
        self.assertEqual(asgi_payload["error"]["code"], "INVALID_RESPONSE")
        self.assertNotIn("id", asgi_payload)
        urlopen.assert_not_called()

        handler = object.__new__(BrokerHandler)
        handler.path = "/rpc"
        handler.headers = {"Content-Length": str(len(duplicate))}
        handler.rfile = io.BytesIO(duplicate)
        captured = []
        handler._send_json_bytes = lambda status, raw: captured.append((status, raw))
        with patch.dict(
            "server.BROKER_SESSIONS", {"plugin-A": self._session()}, clear=True
        ), patch("server.urllib.request.urlopen") as urlopen:
            handler._handle_rpc_proxy()
        self.assertEqual(captured[0][0], 200)
        legacy_payload = json.loads(captured[0][1].decode("utf-8"))
        self.assertEqual(legacy_payload["error"]["code"], "INVALID_RESPONSE")
        self.assertNotIn("id", legacy_payload)
        urlopen.assert_not_called()

    def test_stdio_invalid_request_never_preconnects_or_calls_bridge(self):
        bridge = _FakeBridgeClient()
        server = _create_stdio_mcp_server(bridge)
        handler = server.request_handlers[CallToolRequest]
        request = CallToolRequest(params=CallToolRequestParams(
            name="patch",
            arguments={"addr": "0x1000", "instruction": "", "bytes": "90"},
        ))

        result = asyncio.run(handler(request)).root
        self.assertTrue(result.isError)
        self.assertEqual(result.structuredContent["error"]["code"], "INVALID_PARAM")
        self.assertEqual(bridge.connect_count, 0)
        self.assertEqual(bridge.call_count, 0)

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
