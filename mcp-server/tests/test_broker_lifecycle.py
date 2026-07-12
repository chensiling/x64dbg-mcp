import asyncio
import json
from pathlib import Path
import re
import socket
import sys
import threading
import time
from types import SimpleNamespace
import unittest
import urllib.request


SERVER_DIR = Path(__file__).resolve().parents[1]
if str(SERVER_DIR) not in sys.path:
    sys.path.insert(0, str(SERVER_DIR))

from server import (  # noqa: E402
    BROKER_OWNER_ENV,
    BROKER_OWNER_HEADER,
    BrokerLifecycle,
    _broker_snapshot,
    _create_broker_server,
    _owner_identity_route,
    _owner_shutdown_route,
)


OWNER_ENVIRONMENT = {
    BROKER_OWNER_ENV["pid"]: "4242",
    BROKER_OWNER_ENV["creation_time"]: "0123456789ABCDEF",
    BROKER_OWNER_ENV["instance_id"]: "b" * 32,
    BROKER_OWNER_ENV["token"]: "a" * 64,
    BROKER_OWNER_ENV["protocol"]: "1",
}


def _response_json(response) -> dict:
    return json.loads(response.body.decode("utf-8"))


def _request(lifecycle: BrokerLifecycle, token: str = ""):
    return SimpleNamespace(
        app=SimpleNamespace(state=SimpleNamespace(broker_lifecycle=lifecycle)),
        headers={BROKER_OWNER_HEADER: token} if token else {},
    )


class BrokerLifecycleContractTests(unittest.TestCase):
    def test_unmanaged_environment_has_no_owner_identity(self):
        lifecycle = BrokerLifecycle.from_environment({})

        self.assertFalse(lifecycle.managed)
        with self.assertRaisesRegex(RuntimeError, "not managed"):
            lifecycle.identity()

    def test_managed_environment_must_be_complete_and_strict(self):
        for missing_name in OWNER_ENVIRONMENT:
            with self.subTest(missing=missing_name):
                incomplete = dict(OWNER_ENVIRONMENT)
                incomplete.pop(missing_name)
                with self.assertRaisesRegex(RuntimeError, "incomplete managed broker environment") as raised:
                    BrokerLifecycle.from_environment(incomplete)
                self.assertNotIn(OWNER_ENVIRONMENT[BROKER_OWNER_ENV["token"]], str(raised.exception))

        invalid = {
            "pid": "0",
            "creation_time": "not-a-filetime",
            "instance_id": "f" * 31,
            "token": "secret",
            "protocol": "2",
        }
        for field, value in invalid.items():
            with self.subTest(field=field):
                environment = dict(OWNER_ENVIRONMENT)
                environment[BROKER_OWNER_ENV[field]] = value
                with self.assertRaises(RuntimeError):
                    BrokerLifecycle.from_environment(environment)

    def test_identity_is_complete_and_never_contains_token(self):
        lifecycle = BrokerLifecycle.from_environment(OWNER_ENVIRONMENT)

        identity = lifecycle.identity()
        self.assertEqual(identity["owner_pid"], "4242")
        self.assertEqual(identity["owner_creation_time"], "0123456789ABCDEF")
        self.assertEqual(identity["owner_instance_id"], "b" * 32)
        self.assertEqual(identity["protocol"], "1")
        self.assertRegex(identity["broker_instance_id"], r"^[0-9a-f]{32}$")
        self.assertNotIn("token", json.dumps(identity).lower())
        self.assertNotIn("a" * 64, json.dumps(identity))
        self.assertNotIn("owner_pid", _broker_snapshot())
        self.assertNotIn("owner_instance_id", _broker_snapshot())

    def test_missing_and_wrong_tokens_cannot_probe_or_shutdown(self):
        lifecycle = BrokerLifecycle.from_environment(OWNER_ENVIRONMENT)
        fake_server = SimpleNamespace(should_exit=False)
        lifecycle.attach_server(fake_server)

        for token in ("", "c" * 64, "\u00e9" * 64):
            with self.subTest(token="missing" if not token else "wrong"):
                identity_response = asyncio.run(_owner_identity_route(_request(lifecycle, token)))
                shutdown_response = asyncio.run(_owner_shutdown_route(_request(lifecycle, token)))
                self.assertEqual(identity_response.status_code, 403)
                self.assertEqual(shutdown_response.status_code, 403)
                self.assertEqual(_response_json(identity_response)["error"]["code"], "OWNER_AUTH_REQUIRED")
                self.assertFalse(fake_server.should_exit)

        identity_response = asyncio.run(_owner_identity_route(_request(lifecycle, "a" * 64)))
        shutdown_response = asyncio.run(_owner_shutdown_route(_request(lifecycle, "a" * 64)))
        self.assertEqual(identity_response.status_code, 200)
        self.assertEqual(shutdown_response.status_code, 200)
        self.assertTrue(fake_server.should_exit)


class BrokerLifecycleUvicornTests(unittest.TestCase):
    @staticmethod
    def _free_port() -> int:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
            probe.bind(("127.0.0.1", 0))
            return int(probe.getsockname()[1])

    @staticmethod
    def _request_json(url: str, token: str = "", method: str = "GET") -> dict:
        headers = {BROKER_OWNER_HEADER: token} if token else {}
        data = b"{}" if method == "POST" else None
        request = urllib.request.Request(url, data=data, headers=headers, method=method)
        with urllib.request.urlopen(request, timeout=1) as response:
            return json.loads(response.read().decode("utf-8"))

    def test_authenticated_shutdown_stops_explicit_uvicorn_server(self):
        lifecycle = BrokerLifecycle.from_environment(OWNER_ENVIRONMENT)
        port = self._free_port()
        server = _create_broker_server("127.0.0.1", port, lifecycle)
        thread = threading.Thread(target=server.run, name="broker-lifecycle-test", daemon=True)
        thread.start()
        base_url = f"http://127.0.0.1:{port}"

        deadline = time.monotonic() + 3
        while not server.started and thread.is_alive() and time.monotonic() < deadline:
            time.sleep(0.02)
        self.assertTrue(server.started)
        try:
            public_health = self._request_json(base_url + "/api/health")
            public_text = json.dumps(public_health)
            self.assertNotIn("a" * 64, public_text)
            self.assertNotIn("b" * 32, public_text)
            self.assertNotIn("owner_pid", public_health)

            identity = self._request_json(base_url + "/api/owner", "a" * 64)
            self.assertEqual(identity["owner_instance_id"], "b" * 32)
            self.assertTrue(re.fullmatch(r"[0-9a-f]{32}", identity["broker_instance_id"]))

            shutdown = self._request_json(base_url + "/api/owner/shutdown", "a" * 64, "POST")
            self.assertEqual(shutdown, {"ok": True, "shutting_down": True})
            thread.join(3)
            self.assertFalse(thread.is_alive(), "Uvicorn did not exit within the managed shutdown bound")
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
                probe.settimeout(0.5)
                self.assertNotEqual(probe.connect_ex(("127.0.0.1", port)), 0)
        finally:
            server.should_exit = True
            thread.join(3)


if __name__ == "__main__":
    unittest.main()
