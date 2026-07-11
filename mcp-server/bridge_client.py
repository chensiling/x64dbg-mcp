"""
x64dbg MCP Bridge Client - HTTP communication with the bridge plugin.
"""
from __future__ import annotations

import json
import math
import os
import re
import tempfile
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any, Optional

HTTP_HOST = "127.0.0.1"
HTTP_PORT_START = 21464
HTTP_PORT_END = 21564
BROKER_URL = "http://127.0.0.1:21463"
HTTP_TIMEOUT_MS = 5000
DEFAULT_BUFFER_SIZE = 256 * 1024
INSTANCE_DIR = Path(tempfile.gettempdir()) / "x64dbg-mcp" / "instances"

ADDR_KEYS = {"addr", "address", "module_base", "base", "start", "end", "from", "to"}
ADDRESS_RE = re.compile(r"^0[xX][0-9A-Fa-f]+$")
MAX_X64_ADDRESS = 0xFFFFFFFFFFFFFFFF
STRICT_JSON_MAX_INTEGER_DIGITS = 1024
STRICT_JSON_MAX_CONTAINER_DEPTH = 64
STRICT_JSON_MAX_CONTAINER_ITEMS = 65536
STRICT_JSON_ERROR_MESSAGE = "Invalid JSON body"


class StrictJsonError(ValueError):
    """Raised when a JSON body uses syntax outside strict JSON."""


class DuplicateJsonMemberError(StrictJsonError):
    """Raised when strict JSON decoding encounters a duplicate object member."""


def _reject_duplicate_json_members(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise DuplicateJsonMemberError("Duplicate JSON object member")
        result[key] = value
    return result


def _reject_nonfinite_json_constant(value: str) -> Any:
    raise StrictJsonError(f"Non-finite JSON number is not allowed: {value}")


def _parse_finite_json_float(value: str) -> float:
    parsed = float(value)
    if not math.isfinite(parsed):
        raise StrictJsonError("Non-finite JSON number is not allowed")
    return parsed


def _parse_bounded_json_int(value: str) -> int:
    negative = value.startswith("-")
    digits = value[1:] if negative else value
    if (
        not digits
        or len(digits) > STRICT_JSON_MAX_INTEGER_DIGITS
        or any(digit < "0" or digit > "9" for digit in digits)
    ):
        raise StrictJsonError(STRICT_JSON_ERROR_MESSAGE)

    parsed = 0
    for digit in digits:
        parsed = parsed * 10 + (ord(digit) - ord("0"))
    return -parsed if negative else parsed


def _validate_json_resources(value: Any) -> None:
    if not isinstance(value, (dict, list)):
        return

    item_count = 0
    stack: list[tuple[dict | list, int]] = [(value, 1)]
    while stack:
        container, depth = stack.pop()
        if depth > STRICT_JSON_MAX_CONTAINER_DEPTH:
            raise StrictJsonError(STRICT_JSON_ERROR_MESSAGE)

        item_count += len(container)
        if item_count > STRICT_JSON_MAX_CONTAINER_ITEMS:
            raise StrictJsonError(STRICT_JSON_ERROR_MESSAGE)

        children = container.values() if isinstance(container, dict) else container
        for child in children:
            if isinstance(child, (dict, list)):
                stack.append((child, depth + 1))


def _strict_json_loads(raw: bytes | str) -> Any:
    """Decode strict UTF-8 JSON with deterministic resource limits."""
    try:
        text = raw.decode("utf-8") if isinstance(raw, bytes) else raw
        value = json.loads(
            text,
            object_pairs_hook=_reject_duplicate_json_members,
            parse_constant=_reject_nonfinite_json_constant,
            parse_float=_parse_finite_json_float,
            parse_int=_parse_bounded_json_int,
        )
    except (
        ValueError,
        UnicodeDecodeError,
        json.JSONDecodeError,
        RecursionError,
        OverflowError,
    ):
        raise StrictJsonError(STRICT_JSON_ERROR_MESSAGE) from None

    _validate_json_resources(value)
    return value


def _error_response(code: str, message: str, bridge_id: Any = None,
                    data: Any = None, details: Any = None,
                    context: dict[str, Any] | None = None) -> dict:
    error: dict[str, Any] = {"code": code, "message": message}
    if details is not None:
        error["details"] = details
    response = {
        "ok": False,
        "data": data,
        "error": error,
    }
    if bridge_id is not None:
        response["bridge_id"] = bridge_id
    if context is not None:
        response["context"] = context
    return response


def _convert_addrs(params: dict) -> dict:
    """Validate and canonicalize address strings at the bridge JSON boundary."""
    if not params:
        return params
    result = {}
    for k, v in params.items():
        if k not in ADDR_KEYS:
            result[k] = v
            continue
        if isinstance(v, bool) or not isinstance(v, str) or not ADDRESS_RE.fullmatch(v):
            raise ValueError(f"{k} must be an unsigned 0x-prefixed hexadecimal string")
        significant = v[2:].lstrip("0") or "0"
        if len(significant) > 16 or int(significant, 16) > MAX_X64_ADDRESS:
            raise ValueError(f"{k} exceeds the x64 address range")
        result[k] = f"0x{int(significant, 16):X}"
    return result


def _normalize_response(response: Any) -> dict:
    """Convert bridge JSON-RPC-ish responses into a stable MCP payload shape."""
    if not isinstance(response, dict):
        return _error_response("INVALID_RESPONSE", f"Expected object, got {type(response).__name__}")

    bridge_id = response.get("id")
    top_level_error = response.get("error")
    if top_level_error is not None:
        error = top_level_error
        if isinstance(error, dict):
            code = str(error.get("code", "BRIDGE_ERROR"))
            message = str(error.get("message", error))
        else:
            code = "BRIDGE_ERROR"
            message = str(error)
        return _error_response(code, message, bridge_id, data=response.get("data"), details=error,
                               context=response.get("context") if isinstance(response.get("context"), dict) else None)

    data = response.get("result", response.get("data", response))
    failed = response.get("ok") is False
    if isinstance(data, dict):
        failed = failed or data.get("ok") is False or data.get("success") is False

    if failed:
        domain_error = data.get("error") if isinstance(data, dict) else None
        if isinstance(domain_error, dict):
            code = str(domain_error.get("code") or "COMMAND_FAILED")
            message = str(domain_error.get("message") or "Bridge command failed")
        elif domain_error:
            code = "COMMAND_FAILED"
            message = str(domain_error)
        elif isinstance(data, dict) and data.get("success") is False:
            code = "COMMAND_FAILED"
            message = str(data.get("message") or "Bridge command reported success=false")
        else:
            code = "COMMAND_FAILED"
            message = "Bridge command failed"
        return _error_response(code, message, bridge_id, data=data, details=domain_error,
                               context=response.get("context") if isinstance(response.get("context"), dict) else None)

    normalized = {
        "ok": True,
        "data": data,
        "error": None,
    }
    if bridge_id is not None:
        normalized["bridge_id"] = bridge_id
    if isinstance(response.get("context"), dict):
        normalized["context"] = response["context"]
    return normalized


def _normalize_rpc_response(response: Any, expected_id: Any) -> dict:
    """Bind an RPC response to its request before consuming its payload."""
    if not isinstance(response, dict):
        return _error_response(
            "INVALID_RESPONSE",
            f"Expected object, got {type(response).__name__}",
        )
    if "id" not in response:
        return _error_response(
            "INVALID_RESPONSE",
            "Bridge response is missing its request id",
            details={"expected_id": expected_id},
        )

    response_id = response["id"]
    if type(response_id) is not type(expected_id) or response_id != expected_id:
        return _error_response(
            "INVALID_RESPONSE",
            "Bridge response id does not exactly match the request id",
            details={
                "expected_id": expected_id,
                "expected_type": type(expected_id).__name__,
                "received_type": type(response_id).__name__,
            },
        )
    return _normalize_response(response)


def _normalize_base_url(value: str) -> str:
    value = value.strip().rstrip("/")
    if value.startswith("http://") or value.startswith("https://"):
        return value
    if value.isdigit():
        return f"http://{HTTP_HOST}:{value}"
    return f"http://{value}"


def discover_instances(instance_dir: Path = INSTANCE_DIR) -> list[dict]:
    """Read x64dbg HTTP bridge instance files from the temp directory."""
    instances: list[dict] = []
    if not instance_dir.exists():
        return instances

    for path in instance_dir.glob("*.json"):
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError, UnicodeDecodeError):
            continue
        if not isinstance(data, dict):
            continue
        url = data.get("url")
        port = data.get("port")
        if not isinstance(url, str) and isinstance(port, int):
            url = f"http://{HTTP_HOST}:{port}"
        if not isinstance(url, str):
            continue
        data = dict(data)
        data["url"] = _normalize_base_url(url)
        data["instance_file"] = str(path)
        try:
            data["mtime"] = path.stat().st_mtime
        except OSError:
            data["mtime"] = 0
        instances.append(data)

    instances.sort(key=lambda item: item.get("mtime", 0), reverse=True)

    deduped: dict[str, dict] = {}
    for instance in instances:
        deduped.setdefault(instance["url"], instance)
    return list(deduped.values())


class BridgeClient:
    """HTTP client for communicating with the x64dbg MCP bridge plugin."""

    def __init__(self, base_url: Optional[str] = None):
        self._configured_url = _normalize_base_url(base_url) if base_url else None
        self._base_url: Optional[str] = None
        self.last_error: Optional[str] = None

    def _http_json(self, method: str, path: str, payload: Optional[dict] = None,
                   timeout_ms: int = HTTP_TIMEOUT_MS) -> Any:
        if not self._base_url:
            raise RuntimeError("HTTP bridge URL is not selected")

        url = f"{self._base_url}{path}"
        data = None
        headers = {"Accept": "application/json"}
        if payload is not None:
            data = json.dumps(payload).encode("utf-8")
            headers["Content-Type"] = "application/json"

        request = urllib.request.Request(url, data=data, headers=headers, method=method)
        try:
            with urllib.request.urlopen(request, timeout=timeout_ms / 1000) as response:
                raw = response.read(DEFAULT_BUFFER_SIZE)
        except urllib.error.HTTPError as exc:
            raw = exc.read(DEFAULT_BUFFER_SIZE)
        return _strict_json_loads(raw)

    def _probe_url(self, url: str) -> bool:
        original_url = self._base_url
        self._base_url = url
        try:
            health = self._http_json("GET", "/api/health")
            if isinstance(health, dict) and health.get("broker") == "running":
                return True
        except Exception:
            pass
        try:
            health = self._http_json("GET", "/health")
            return isinstance(health, dict) and health.get("ok") is True
        except Exception:
            return False
        finally:
            self._base_url = original_url

    def _candidate_urls(self) -> tuple[list[str], bool]:
        env_url = os.environ.get("X64DBG_MCP_URL")
        if env_url:
            return [_normalize_base_url(env_url)], False

        env_port = os.environ.get("X64DBG_MCP_PORT")
        if env_port:
            return [_normalize_base_url(env_port)], False

        instances = discover_instances()
        if instances:
            return [BROKER_URL] + [item["url"] for item in instances], True

        return [BROKER_URL] + [f"http://{HTTP_HOST}:{port}" for port in range(HTTP_PORT_START, HTTP_PORT_END + 1)], False

    def connect(self) -> bool:
        self.last_error = None
        require_single = False
        if self._configured_url:
            candidates = [self._configured_url]
        else:
            candidates, require_single = self._candidate_urls()
        if not candidates:
            if not self.last_error:
                self.last_error = "No x64dbg HTTP bridge instances found"
            return False

        errors = []
        live_urls = []
        original_url = self._base_url
        for url in candidates:
            if not url:
                continue
            try:
                if not self._probe_url(url):
                    raise RuntimeError("health check failed")
                live_urls.append(url)
            except Exception as exc:  # noqa: BLE001 - stored for user-facing diagnostics
                errors.append(f"{url}: {exc}")
        self._base_url = original_url

        if live_urls:
            if BROKER_URL in live_urls:
                self._base_url = BROKER_URL
                return True
            if require_single and len(live_urls) > 1:
                ports = ", ".join(url.rsplit(":", 1)[-1] for url in live_urls)
                self.last_error = f"Multiple x64dbg HTTP instances found ({ports}); set X64DBG_MCP_PORT or X64DBG_MCP_URL"
                return False
            self._base_url = live_urls[0]
            return True

        self.last_error = "; ".join(errors) if errors else "No x64dbg HTTP bridge instances found"
        return False

    def disconnect(self):
        self._base_url = None

    def is_connected(self) -> bool:
        return self._base_url is not None

    def call(self, method: str, params: Optional[dict] = None,
             timeout_ms: int = HTTP_TIMEOUT_MS) -> dict:
        try:
            converted_params = _convert_addrs(params or {})
        except ValueError as exc:
            return _error_response("INVALID_ADDRESS", str(exc))
        if self._base_url is None and not self.connect():
            return _error_response("BRIDGE_UNAVAILABLE", self.last_error or "Cannot connect to x64dbg HTTP bridge")

        request = {
            "id": str(int(time.time() * 1000000)),
            "method": method,
            "params": converted_params,
        }

        try:
            response = self._http_json("POST", "/rpc", request, timeout_ms=timeout_ms)
            return _normalize_rpc_response(response, request["id"])
        except (StrictJsonError, UnicodeDecodeError, json.JSONDecodeError):
            return _error_response("INVALID_RESPONSE", "Bridge returned malformed JSON")
        except (urllib.error.URLError, TimeoutError, OSError, RuntimeError) as exc:
            self.disconnect()
            return _error_response("TRANSPORT_ERROR", str(exc))

    def __enter__(self):
        self.connect()
        return self

    def __exit__(self, *args):
        self.disconnect()
