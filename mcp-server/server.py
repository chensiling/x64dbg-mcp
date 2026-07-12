"""
x64dbg MCP Server - Exposes x64dbg debugger functionality via MCP protocol.
All addresses use HEX STRINGS to avoid JSON integer precision loss.
"""
import asyncio
from datetime import datetime, timezone
import hmac
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import re
import secrets
import sys
import threading
import time
from typing import Any, Mapping
import urllib.error
import urllib.request

from bridge_client import StrictJsonError, _strict_json_loads

BROKER_HOST = "127.0.0.1"
BROKER_PORT = 21463
BROKER_STATE_LOCK = threading.Lock()
BROKER_PLUGINS: dict[str, dict[str, Any]] = {}
BROKER_SESSIONS: dict[str, dict[str, Any]] = {}
BROKER_WEB_ROOT: Path | None = None
BROKER_STALE_AFTER_SECONDS = 30
BROKER_LIFECYCLE_PROTOCOL = "1"
BROKER_OWNER_HEADER = "x-x64dbg-mcp-owner-token"
BROKER_OWNER_ENV = {
    "pid": "X64DBG_MCP_OWNER_PID",
    "creation_time": "X64DBG_MCP_OWNER_CREATION_TIME",
    "instance_id": "X64DBG_MCP_OWNER_INSTANCE_ID",
    "token": "X64DBG_MCP_OWNER_TOKEN",
    "protocol": "X64DBG_MCP_LIFECYCLE_PROTOCOL",
}

SERVER_INSTRUCTIONS = (
    "Operate only when exactly one active debugger session is unambiguous; this delivery has no MCP tool "
    "for session selection or switching. "
    "Confirm the debuggee target identity before reporting debugger facts. "
    "Treat observations as direct facts, derivations as reproducible calculations, and signals as rule matches only. "
    "Check limitations and failed_sources before claiming that a search or collection is empty or complete. "
    "An empty DbgXrefGet result is partial with EMPTY_UNVERIFIED and must not be reported as no xrefs. "
    "Use tool-returned canonical values and derivations for address or quantity calculations; do not silently correct them. "
    "Obtain user authorization before mutations, execution, stepping, or breakpoint changes. "
    "Report a mutation as successful only when verification.matched is true and include before, requested, and observed values."
)


class BrokerLifecycle:
    """Managed-broker identity and the only authorized shutdown boundary."""

    def __init__(self, owner: dict[str, str] | None = None) -> None:
        self._owner = dict(owner) if owner is not None else None
        self._server: Any | None = None
        self.broker_instance_id = secrets.token_hex(16)

    @classmethod
    def from_environment(cls, environ: Mapping[str, str] | None = None) -> "BrokerLifecycle":
        source = os.environ if environ is None else environ
        values = {key: source.get(name, "") for key, name in BROKER_OWNER_ENV.items()}
        present = {key for key, value in values.items() if value}
        if not present:
            return cls()
        if len(present) != len(values):
            missing = sorted(BROKER_OWNER_ENV[key] for key in values.keys() - present)
            raise RuntimeError("incomplete managed broker environment: missing " + ", ".join(missing))

        if not values["pid"].isdigit() or not 0 < int(values["pid"]) <= 0xFFFFFFFF:
            raise RuntimeError("invalid managed broker owner PID")
        if re.fullmatch(r"[0-9A-Fa-f]{16}", values["creation_time"]) is None:
            raise RuntimeError("invalid managed broker owner creation time")
        if re.fullmatch(r"[0-9A-Fa-f]{32}", values["instance_id"]) is None:
            raise RuntimeError("invalid managed broker owner instance ID")
        if re.fullmatch(r"[0-9A-Fa-f]{64}", values["token"]) is None:
            raise RuntimeError("invalid managed broker owner token")
        if values["protocol"] != BROKER_LIFECYCLE_PROTOCOL:
            raise RuntimeError("unsupported managed broker lifecycle protocol")
        return cls(values)

    @property
    def managed(self) -> bool:
        return self._owner is not None

    def attach_server(self, server: Any) -> None:
        self._server = server

    def authorized(self, supplied_token: str) -> bool:
        if self._owner is None or re.fullmatch(r"[0-9A-Fa-f]{64}", supplied_token) is None:
            return False
        return hmac.compare_digest(supplied_token, self._owner["token"])

    def identity(self) -> dict[str, Any]:
        if self._owner is None:
            raise RuntimeError("broker is not managed by an x64dbg plugin")
        return {
            "ok": True,
            "managed": True,
            "protocol": self._owner["protocol"],
            "owner_pid": self._owner["pid"],
            "owner_creation_time": self._owner["creation_time"],
            "owner_instance_id": self._owner["instance_id"],
            "broker_instance_id": self.broker_instance_id,
        }

    def request_shutdown(self) -> bool:
        if self._server is None:
            return False
        self._server.should_exit = True
        return True


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _seen_timestamp(value: Any) -> float:
    if not isinstance(value, str) or not value:
        return 0
    try:
        return datetime.fromisoformat(value.replace("Z", "+00:00")).timestamp()
    except ValueError:
        return 0


def _prune_stale_locked() -> None:
    cutoff = datetime.now(timezone.utc).timestamp() - BROKER_STALE_AFTER_SECONDS
    stale_sessions = [
        plugin_id for plugin_id, session in BROKER_SESSIONS.items()
        if _seen_timestamp(session.get("last_seen")) < cutoff
    ]
    for plugin_id in stale_sessions:
        BROKER_SESSIONS.pop(plugin_id, None)

    stale_plugins = [
        plugin_id for plugin_id, plugin in BROKER_PLUGINS.items()
        if _seen_timestamp(plugin.get("last_seen")) < cutoff
    ]
    for plugin_id in stale_plugins:
        BROKER_PLUGINS.pop(plugin_id, None)


def _allocate_alias(preferred: str | None = None) -> str:
    used = {session.get("alias") for session in BROKER_SESSIONS.values()}
    if preferred and preferred not in used:
        return preferred
    for code in range(ord("A"), ord("Z") + 1):
        alias = chr(code)
        if alias not in used:
            return alias
    return f"S{len(used) + 1}"


def _broker_snapshot() -> dict[str, Any]:
    with BROKER_STATE_LOCK:
        _prune_stale_locked()
        plugins = list(BROKER_PLUGINS.values())
        sessions = list(BROKER_SESSIONS.values())
    return {
        "ok": True,
        "broker": "running",
        "version": "0.1.0",
        "plugins": len(plugins),
        "sessions": len(sessions),
        "plugin_list": plugins,
        "session_list": sessions,
        "time": _utc_now(),
    }


def _session_error(alias: str, sessions: list[dict[str, Any]]) -> tuple[str, str]:
    if alias:
        return "SESSION_NOT_FOUND", f"session alias not found: {alias}"
    if not sessions:
        return "BRIDGE_UNAVAILABLE", "no active debug session"
    aliases = ", ".join(str(item.get("alias") or "?") for item in sessions)
    return "SESSION_AMBIGUOUS", f"multiple active debug sessions ({aliases}); route through /<alias>/rpc"


def _select_session(alias: str = "") -> tuple[dict[str, Any] | None, str | None, str | None]:
    with BROKER_STATE_LOCK:
        _prune_stale_locked()
        sessions = list(BROKER_SESSIONS.values())
        if alias:
            session = next((item for item in sessions if item.get("alias") == alias), None)
        else:
            session = sessions[0] if len(sessions) == 1 else None
    if session:
        return session, None, None
    code, message = _session_error(alias, sessions)
    return None, code, message


def _rpc_error_bytes(code: str, message: str, request_id: str | None = None) -> bytes:
    payload: dict[str, Any] = {
        "error": {
            "code": code,
            "message": message,
        },
    }
    if request_id is not None:
        payload["id"] = request_id
    return json.dumps(payload, ensure_ascii=False).encode("utf-8")


def _parse_rpc_request(body: bytes) -> tuple[dict[str, Any] | None, bytes | None]:
    try:
        request = _strict_json_loads(body or b"{}")
    except (StrictJsonError, UnicodeDecodeError, json.JSONDecodeError):
        return None, _rpc_error_bytes(
            "INVALID_RESPONSE",
            "Broker received malformed RPC JSON",
        )
    if not isinstance(request, dict) or not isinstance(request.get("id"), str):
        return None, _rpc_error_bytes(
            "INVALID_RESPONSE",
            "Broker received an RPC request without a valid string id",
        )
    return request, None


def _validate_rpc_response_bytes(raw: bytes, request_id: str) -> bytes:
    try:
        response = _strict_json_loads(raw)
    except (StrictJsonError, UnicodeDecodeError, json.JSONDecodeError):
        return _rpc_error_bytes(
            "INVALID_RESPONSE",
            "Bridge returned malformed JSON",
            request_id,
        )
    if not isinstance(response, dict):
        return _rpc_error_bytes(
            "INVALID_RESPONSE",
            f"Bridge response must be an object, got {type(response).__name__}",
            request_id,
        )
    response_id = response.get("id")
    if not isinstance(response_id, str) or response_id != request_id:
        return _rpc_error_bytes(
            "INVALID_RESPONSE",
            "Bridge response id does not exactly match the request id",
            request_id,
        )
    return raw


def _forward_rpc_bytes(alias: str, body: bytes) -> bytes:
    rpc_request, invalid_request = _parse_rpc_request(body)
    if invalid_request is not None:
        return invalid_request
    assert rpc_request is not None
    request_id = rpc_request["id"]

    session, error_code, error_message = _select_session(alias)
    if not session:
        return _rpc_error_bytes(
            error_code or "BRIDGE_UNAVAILABLE",
            error_message or "No active debug session",
            request_id,
        )

    try:
        control_url = str(session.get("control_url", "")).rstrip("/")
        request = urllib.request.Request(
            f"{control_url}/rpc",
            data=body,
            headers={"Content-Type": "application/json", "Accept": "application/json"},
            method="POST",
        )
        with urllib.request.urlopen(request, timeout=5) as response:
            raw = response.read(256 * 1024)
    except (urllib.error.URLError, TimeoutError, OSError, ValueError) as exc:
        return _rpc_error_bytes("TRANSPORT_ERROR", str(exc), request_id)
    return _validate_rpc_response_bytes(raw, request_id)


def _call_bridge_tool(command: str, params: dict[str, Any] | None = None) -> dict[str, Any]:
    from bridge_client import _convert_addrs, _normalize_rpc_response

    try:
        converted_params = _convert_addrs(params or {})
    except ValueError as exc:
        return {"ok": False, "data": None, "error": {"code": "INVALID_ADDRESS", "message": str(exc)}}

    request = {
        "id": str(int(time.time() * 1000000)),
        "method": command,
        "params": converted_params,
    }
    try:
        raw = _forward_rpc_bytes("", json.dumps(request).encode("utf-8"))
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        return {"ok": False, "data": None, "error": {"code": "TRANSPORT_ERROR", "message": str(exc)}}

    try:
        response = _strict_json_loads(raw)
    except (StrictJsonError, UnicodeDecodeError, json.JSONDecodeError):
        return {
            "ok": False,
            "data": None,
            "error": {"code": "INVALID_RESPONSE", "message": "Bridge returned malformed JSON"},
        }
    return _normalize_rpc_response(response, request["id"])


def _default_health_html() -> str:
    return """<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>x64dbg MCP Health</title>
  <style>
    body { font-family: Segoe UI, Arial, sans-serif; margin: 24px; color: #202124; }
    h1 { font-size: 22px; margin: 0 0 16px; }
    table { border-collapse: collapse; width: 100%; margin-top: 12px; }
    th, td { border-bottom: 1px solid #ddd; padding: 8px; text-align: left; font-size: 13px; }
    th { background: #f4f6f8; }
    .ok { color: #137333; font-weight: 600; }
    .muted { color: #5f6368; }
    code { background: #f1f3f4; padding: 1px 4px; border-radius: 3px; }
  </style>
</head>
<body>
  <h1>x64dbg MCP Broker</h1>
  <div id="status" class="muted">Loading...</div>
  <h2>Sessions</h2>
  <table id="sessions"></table>
  <h2>Plugins</h2>
  <table id="plugins"></table>
  <script>
    function row(values) { return "<tr>" + values.map(v => "<td>" + (v ?? "") + "</td>").join("") + "</tr>"; }
    function table(id, headers, rows) {
      document.getElementById(id).innerHTML = "<tr>" + headers.map(h => "<th>" + h + "</th>").join("") + "</tr>" + rows.join("");
    }
    async function refresh() {
      const res = await fetch("/api/health");
      const data = await res.json();
      document.getElementById("status").innerHTML = '<span class="ok">running</span> ' +
        data.sessions + " sessions, " + data.plugins + " plugins, " + data.time;
      table("sessions", ["Alias", "Target", "State", "Plugin", "URL"], data.session_list.map(s =>
        row([s.alias, s.target_hint || s.target_name, s.state, s.plugin_id, "<code>" + s.control_url + "</code>"])));
      table("plugins", ["Plugin", "PID", "State", "Port", "Target"], data.plugin_list.map(p =>
        row([p.plugin_id, p.pid, p.state, p.control_port, p.target_hint])));
    }
    refresh();
    setInterval(refresh, 2000);
  </script>
</body>
</html>"""


class BrokerHandler(BaseHTTPRequestHandler):
    server_version = "x64dbg-mcp-broker/0.1"

    def log_message(self, format: str, *args: Any) -> None:
        return

    def _send_json(self, status: int, data: Any) -> None:
        raw = json.dumps(data, ensure_ascii=False).encode("utf-8")
        self._send_json_bytes(status, raw)

    def _send_json_bytes(self, status: int, raw: bytes) -> None:
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def _send_html(self, status: int, html_text: str) -> None:
        raw = html_text.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def _read_json(self) -> dict[str, Any]:
        length = int(self.headers.get("Content-Length", "0") or "0")
        raw = self.rfile.read(length) if length > 0 else b"{}"
        data = json.loads(raw.decode("utf-8"))
        if not isinstance(data, dict):
            raise ValueError("expected JSON object")
        return data

    def do_GET(self) -> None:
        if self.path == "/health":
            health_file = BROKER_WEB_ROOT / "health.html" if BROKER_WEB_ROOT else None
            if health_file and health_file.exists():
                try:
                    self._send_html(200, health_file.read_text(encoding="utf-8"))
                    return
                except OSError:
                    pass
            self._send_html(200, _default_health_html())
            return
        if self.path == "/api/health":
            self._send_json(200, _broker_snapshot())
            return
        if self.path == "/api/instances":
            self._send_json(200, {"ok": True, "instances": _broker_snapshot()["plugin_list"]})
            return
        if self.path == "/api/sessions":
            self._send_json(200, {"ok": True, "sessions": _broker_snapshot()["session_list"]})
            return
        self._send_json(404, {"ok": False, "error": "not found"})

    def do_POST(self) -> None:
        if self.path == "/api/register_session":
            self._handle_register_session()
            return
        if self.path == "/api/unregister_session":
            self._handle_unregister_session()
            return
        if self.path.endswith("/rpc"):
            self._handle_rpc_proxy()
            return
        self._send_json(404, {"ok": False, "error": "not found"})

    def _handle_register_session(self) -> None:
        try:
            payload = self._read_json()
        except (json.JSONDecodeError, UnicodeDecodeError, ValueError) as exc:
            self._send_json(400, {"ok": False, "error": str(exc)})
            return

        plugin_id = str(payload.get("plugin_id") or payload.get("pid") or payload.get("control_url") or "")
        control_url = str(payload.get("control_url") or "")
        if not plugin_id or not control_url:
            self._send_json(400, {"ok": False, "error": "plugin_id and control_url are required"})
            return

        now = _utc_now()
        with BROKER_STATE_LOCK:
            _prune_stale_locked()
            plugin = dict(payload)
            plugin["plugin_id"] = plugin_id
            plugin["last_seen"] = now
            BROKER_PLUGINS[plugin_id] = plugin

            alias = BROKER_SESSIONS.get(plugin_id, {}).get("alias") or _allocate_alias(payload.get("preferred_alias"))
            session = dict(payload)
            session["plugin_id"] = plugin_id
            session["alias"] = alias
            session["registered_at"] = BROKER_SESSIONS.get(plugin_id, {}).get("registered_at", now)
            session["last_seen"] = now
            BROKER_SESSIONS[plugin_id] = session

        self._send_json(200, {"ok": True, "alias": alias, "plugin_id": plugin_id})

    def _handle_unregister_session(self) -> None:
        try:
            payload = self._read_json()
        except (json.JSONDecodeError, UnicodeDecodeError, ValueError) as exc:
            self._send_json(400, {"ok": False, "error": str(exc)})
            return
        plugin_id = str(payload.get("plugin_id") or payload.get("pid") or payload.get("control_url") or "")
        with BROKER_STATE_LOCK:
            if plugin_id:
                BROKER_SESSIONS.pop(plugin_id, None)
                if plugin_id in BROKER_PLUGINS:
                    BROKER_PLUGINS[plugin_id]["state"] = "idle"
                    BROKER_PLUGINS[plugin_id]["last_seen"] = _utc_now()
        self._send_json(200, {"ok": True})

    def _handle_rpc_proxy(self) -> None:
        alias = self.path.strip("/").split("/", 1)[0] if self.path != "/rpc" else ""
        length = int(self.headers.get("Content-Length", "0") or "0")
        body = self.rfile.read(length) if length > 0 else b"{}"
        self._send_json_bytes(200, _forward_rpc_bytes(alias, body))


def _json_response(data: Any, status_code: int = 200):
    from starlette.responses import JSONResponse

    return JSONResponse(
        data,
        status_code=status_code,
        headers={
            "Access-Control-Allow-Origin": "*",
            "Cache-Control": "no-store",
        },
    )


def _html_response(text: str, status_code: int = 200):
    from starlette.responses import HTMLResponse

    return HTMLResponse(
        text,
        status_code=status_code,
        headers={"Cache-Control": "no-store"},
    )


async def _health_route(request):
    health_file = BROKER_WEB_ROOT / "health.html" if BROKER_WEB_ROOT else None
    if health_file and health_file.exists():
        try:
            return _html_response(health_file.read_text(encoding="utf-8"))
        except OSError:
            pass
    return _html_response(_default_health_html())


async def _api_health_route(request):
    return _json_response(_broker_snapshot())


def _owner_auth_error():
    return _json_response({
        "ok": False,
        "error": {
            "code": "OWNER_AUTH_REQUIRED",
            "message": "valid managed-broker owner authentication is required",
        },
    }, 403)


async def _owner_identity_route(request):
    lifecycle: BrokerLifecycle = request.app.state.broker_lifecycle
    if not lifecycle.managed:
        return _json_response({"ok": False, "error": {"code": "UNMANAGED_BROKER", "message": "broker has no plugin owner"}}, 404)
    if not lifecycle.authorized(request.headers.get(BROKER_OWNER_HEADER, "")):
        return _owner_auth_error()
    return _json_response(lifecycle.identity())


async def _owner_shutdown_route(request):
    lifecycle: BrokerLifecycle = request.app.state.broker_lifecycle
    if not lifecycle.managed:
        return _json_response({"ok": False, "error": {"code": "UNMANAGED_BROKER", "message": "broker has no plugin owner"}}, 404)
    if not lifecycle.authorized(request.headers.get(BROKER_OWNER_HEADER, "")):
        return _owner_auth_error()
    if not lifecycle.request_shutdown():
        return _json_response({"ok": False, "error": {"code": "SHUTDOWN_UNAVAILABLE", "message": "broker server is not running"}}, 503)
    return _json_response({"ok": True, "shutting_down": True})


async def _api_instances_route(request):
    return _json_response({"ok": True, "instances": _broker_snapshot()["plugin_list"]})


async def _api_sessions_route(request):
    return _json_response({"ok": True, "sessions": _broker_snapshot()["session_list"]})


async def _register_session_route(request):
    try:
        payload = await request.json()
        if not isinstance(payload, dict):
            raise ValueError("expected JSON object")
    except (json.JSONDecodeError, UnicodeDecodeError, ValueError) as exc:
        return _json_response({"ok": False, "error": str(exc)}, 400)

    plugin_id = str(payload.get("plugin_id") or payload.get("pid") or payload.get("control_url") or "")
    control_url = str(payload.get("control_url") or "")
    if not plugin_id or not control_url:
        return _json_response({"ok": False, "error": "plugin_id and control_url are required"}, 400)

    now = _utc_now()
    with BROKER_STATE_LOCK:
        _prune_stale_locked()
        plugin = dict(payload)
        plugin["plugin_id"] = plugin_id
        plugin["last_seen"] = now
        BROKER_PLUGINS[plugin_id] = plugin

        alias = BROKER_SESSIONS.get(plugin_id, {}).get("alias") or _allocate_alias(payload.get("preferred_alias"))
        session = dict(payload)
        session["plugin_id"] = plugin_id
        session["alias"] = alias
        session["registered_at"] = BROKER_SESSIONS.get(plugin_id, {}).get("registered_at", now)
        session["last_seen"] = now
        BROKER_SESSIONS[plugin_id] = session

    return _json_response({"ok": True, "alias": alias, "plugin_id": plugin_id})


async def _unregister_session_route(request):
    try:
        payload = await request.json()
        if not isinstance(payload, dict):
            raise ValueError("expected JSON object")
    except (json.JSONDecodeError, UnicodeDecodeError, ValueError) as exc:
        return _json_response({"ok": False, "error": str(exc)}, 400)

    plugin_id = str(payload.get("plugin_id") or payload.get("pid") or payload.get("control_url") or "")
    with BROKER_STATE_LOCK:
        if plugin_id:
            BROKER_SESSIONS.pop(plugin_id, None)
            if plugin_id in BROKER_PLUGINS:
                BROKER_PLUGINS[plugin_id]["state"] = "idle"
                BROKER_PLUGINS[plugin_id]["last_seen"] = _utc_now()
    return _json_response({"ok": True})


async def _rpc_proxy_route(request):
    alias = request.path_params.get("alias", "")
    body = await request.body()
    raw = _forward_rpc_bytes(alias, body)

    from starlette.responses import Response

    return Response(raw, media_type="application/json")


def _make_call_tool_result(result: dict[str, Any]):
    """Return native structured MCP content with a JSON text compatibility rendering."""
    from mcp.types import CallToolResult, TextContent

    return CallToolResult(
        content=[TextContent(type="text", text=json.dumps(result, indent=2, ensure_ascii=False))],
        structuredContent=result,
        isError=result.get("ok") is not True,
    )


def _create_broker_mcp_server():
    from mcp.server import Server
    from mcp.types import CallToolResult, Tool

    from agent_tools import get_tools, execute_agent_tool

    server = Server("x64dbg-mcp", instructions=SERVER_INSTRUCTIONS)

    @server.list_tools()
    async def list_tools() -> list[Tool]:
        return get_tools()

    @server.call_tool(validate_input=False)
    async def call_tool(name: str, arguments: dict[str, Any]) -> CallToolResult:
        result = execute_agent_tool(name, arguments, _call_bridge_tool)
        return _make_call_tool_result(result)

    return server


def _create_stdio_mcp_server(bridge):
    from mcp.server import Server
    from mcp.types import CallToolResult, Tool

    from agent_tools import get_tools, execute_agent_tool

    server = Server("x64dbg-mcp", instructions=SERVER_INSTRUCTIONS)

    @server.list_tools()
    async def list_tools() -> list[Tool]:
        return get_tools()

    @server.call_tool(validate_input=False)
    async def call_tool(name: str, arguments: dict[str, Any]) -> CallToolResult:
        result = execute_agent_tool(name, arguments, bridge.call)
        return _make_call_tool_result(result)

    return server


class _StreamableHTTPASGIApp:
    def __init__(self, session_manager):
        self.session_manager = session_manager

    async def __call__(self, scope, receive, send):
        await self.session_manager.handle_request(scope, receive, send)


def _create_broker_application(lifecycle: BrokerLifecycle):
    from mcp.server.streamable_http_manager import StreamableHTTPSessionManager
    from starlette.applications import Starlette
    from starlette.routing import Route

    mcp_server = _create_broker_mcp_server()
    session_manager = StreamableHTTPSessionManager(
        app=mcp_server,
        json_response=False,
        stateless=False,
    )
    mcp_app = _StreamableHTTPASGIApp(session_manager)
    app = Starlette(
        routes=[
            Route("/", endpoint=mcp_app, methods=["GET", "POST", "DELETE"]),
            Route("/health", endpoint=_health_route, methods=["GET"]),
            Route("/api/health", endpoint=_api_health_route, methods=["GET"]),
            Route("/api/owner", endpoint=_owner_identity_route, methods=["GET"]),
            Route("/api/owner/shutdown", endpoint=_owner_shutdown_route, methods=["POST"]),
            Route("/api/instances", endpoint=_api_instances_route, methods=["GET"]),
            Route("/api/sessions", endpoint=_api_sessions_route, methods=["GET"]),
            Route("/api/register_session", endpoint=_register_session_route, methods=["POST"]),
            Route("/api/unregister_session", endpoint=_unregister_session_route, methods=["POST"]),
            Route("/rpc", endpoint=_rpc_proxy_route, methods=["POST"]),
            Route("/{alias:str}/rpc", endpoint=_rpc_proxy_route, methods=["POST"]),
        ],
        lifespan=lambda app: session_manager.run(),
    )
    app.state.broker_lifecycle = lifecycle
    return app


def _create_broker_server(host: str, port: int, lifecycle: BrokerLifecycle):
    import uvicorn

    app = _create_broker_application(lifecycle)
    config = uvicorn.Config(
        app,
        host=host,
        port=port,
        log_level="warning",
        timeout_graceful_shutdown=1,
    )
    server = uvicorn.Server(config)
    lifecycle.attach_server(server)
    return server


def run_broker(argv: list[str]) -> None:
    global BROKER_WEB_ROOT
    host = BROKER_HOST
    port = BROKER_PORT
    web_root: Path | None = None
    if "--host" in argv:
        host = argv[argv.index("--host") + 1]
    if "--port" in argv:
        port = int(argv[argv.index("--port") + 1])
    if "--web-root" in argv:
        web_root = Path(argv[argv.index("--web-root") + 1])
    BROKER_WEB_ROOT = web_root

    lifecycle = BrokerLifecycle.from_environment()
    server = _create_broker_server(host, port, lifecycle)

    print(f"x64dbg MCP broker starting on http://{host}:{port}", flush=True)
    server.run()


async def run_mcp() -> None:
    from mcp.server.stdio import stdio_server

    from bridge_client import BridgeClient

    bridge = BridgeClient()
    server = _create_stdio_mcp_server(bridge)

    async with stdio_server() as (read_stream, write_stream):
        await server.run(read_stream, write_stream, server.create_initialization_options())


if __name__ == "__main__":
    if "--broker" in sys.argv:
        run_broker(sys.argv[1:])
    else:
        asyncio.run(run_mcp())
