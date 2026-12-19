#!/usr/bin/env python3
"""Small, fail-closed Python 3.10+ client for the public KubeTEE LLM gateway.

The module uses only the Python standard library. It deliberately implements only
client-scoped discovery, synthetic inference probes, and diagnostics.
"""

from __future__ import annotations

import argparse
import codecs
import ipaddress
import json
import math
import os
import re
import socket
import ssl
import sys
import time
import unicodedata
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from typing import Any, Protocol

DEFAULT_BASE_URL = "https://llm.kubetee.ai/v1"
SYNTHETIC_PROMPT = "Reply with the single word OK."
# The stream probe needs an answer long enough to show how it is delivered: a few
# hundred tokens, still inside the probe cap.
STREAM_PROMPT = "Count from 1 to 100. Write one number per line and nothing else."
# The delivery verdict rests on arrival times, never on the number of chunks read.
# STREAMING: deltas at STREAM_MIN_ARRIVALS or more distinct times, the first and the last
# at least STREAM_MIN_SPREAD_SECONDS apart.
# BUFFERED: the deltas arrived within BUFFERED_MAX_SPREAD_SECONDS of each other, after a
# wait of at least BUFFERED_MIN_WAIT_SECONDS since the request was sent.
# INCONCLUSIVE: fewer than STREAM_MIN_DELTAS deltas, or timings between the two.
STREAM_MIN_DELTAS = 8
STREAM_MIN_ARRIVALS = 4
STREAM_MIN_SPREAD_SECONDS = 0.3
BUFFERED_MAX_SPREAD_SECONDS = 0.05
BUFFERED_MIN_WAIT_SECONDS = 1.0
# A reasoning model spends tokens on reasoning before the answer, so the probe cap leaves room
# for both. The model stops as soon as the one-word answer is complete.
DEFAULT_PROBE_MAX_TOKENS = 512
MAX_PROBE_MAX_TOKENS = 2048
PUBLIC_CATALOG_PATH = "/public/model_hub"
# The whole stream probe must end within this time, whatever the pace of its reads.
STREAM_DEADLINE_SECONDS = 300.0
# Arrival times printed per list; the counts are always complete.
MAX_PRINTED_TIMES = 64
_PLACEHOLDER_CREDENTIALS = {
    "your-api-key",
    "your_api_key",
    "your-kubetee-api-key",
    "placeholder",
    "changeme",
    "master-key",
    "sk-1234",
    "sk-1234 default",
}
MAX_RESPONSE_BYTES = 1024 * 1024
MAX_STREAM_BYTES = 2 * 1024 * 1024
MAX_SSE_EVENT_BYTES = 256 * 1024
READ_BYTES = 16 * 1024
DEFAULT_TIMEOUT = 20.0
MAX_TIMEOUT = 120.0
_ALLOWED_HEADERS = {
    "x-litellm-call-id",
    "x-litellm-model-id",
    "x-litellm-model-name",
    "x-litellm-model-api-base",
}
_BIDI_CHARACTERS = {
    "\u061c",
    "\u200e",
    "\u200f",
    "\u202a",
    "\u202b",
    "\u202c",
    "\u202d",
    "\u202e",
    "\u2066",
    "\u2067",
    "\u2068",
    "\u2069",
}
_SECRET_LABEL = (
    r"(?:authorization|bearer|api[_-]?key|access[_-]?token|auth[_-]?token|secret|password)"
)
_QUOTED_SECRET_PATTERN = re.compile(
    rf"(?i)(?P<prefix>(?P<key_quote>[\"']?){_SECRET_LABEL}(?P=key_quote)\s*[:=]\s*)"
    rf"(?P<value>\"(?:\\.|[^\"\\])*\"|'(?:\\.|[^'\\])*')"
)
_SECRET_PATTERNS = (
    re.compile(r"(?i)\bBearer\s+[^\s,;]+"),
    re.compile(r"(?i)(authorization\s*[:=]\s*)((?:Bearer\s+)?)[^\s,;]+"),
    re.compile(rf"(?i)((?!authorization\b){_SECRET_LABEL}\s*[:=]\s*)[^\s,\"'}};]+"),
)


def _redact_quoted_secret(match: re.Match[str]) -> str:
    value = match["value"]
    return f"{match['prefix']}{value[0]}[REDACTED]{value[-1]}"


class ClientError(Exception):
    """Expected client failure with safe, structured output."""

    def __init__(self, category: str, message: str, *, http_status: int | None = None):
        super().__init__(message)
        self.category = category
        self.message = message
        self.http_status = http_status

    def as_dict(self) -> dict[str, Any]:
        return {
            "category": self.category,
            "http_status": self.http_status,
            "message": self.message,
        }


class ConfigError(ClientError):
    def __init__(self, message: str):
        super().__init__("configuration", message)


class UsageError(ClientError):
    def __init__(self, message: str):
        super().__init__("usage", message)


class ResponseError(ClientError):
    def __init__(self, message: str, *, http_status: int | None = None):
        super().__init__("response", message, http_status=http_status)


class RequestError(ClientError):
    def __init__(
        self,
        category: str,
        message: str,
        *,
        http_status: int | None = None,
        error_type: str | None = None,
        code: str | None = None,
    ):
        super().__init__(category, message, http_status=http_status)
        self.error_type = error_type
        self.code = code

    def as_dict(self) -> dict[str, Any]:
        result = super().as_dict()
        result.update(
            {
                "type": self.error_type,
                "code": self.code,
                "retry_attempted": False,
            }
        )
        return result


class Transport(Protocol):
    def __call__(
        self,
        request: urllib.request.Request,
        timeout: float,
        context: ssl.SSLContext,
    ) -> Any: ...


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


class UrllibTransport:
    """One bounded urllib request with TLS 1.3+ and no credential redirects."""

    def __call__(
        self,
        request: urllib.request.Request,
        timeout: float,
        context: ssl.SSLContext,
    ) -> Any:
        opener = urllib.request.build_opener(
            _NoRedirect(),
            urllib.request.HTTPSHandler(context=context),
        )
        try:
            return opener.open(request, timeout=timeout)
        except urllib.error.HTTPError as response:
            return response


def _normalized_line(value: Any) -> str:
    text = str(value)
    text = text.replace("\r", " ").replace("\n", " ").replace("\t", " ")
    cleaned = []
    for character in text:
        if character in _BIDI_CHARACTERS:
            continue
        if unicodedata.category(character) == "Cc":
            cleaned.append("�")
        else:
            cleaned.append(character)
    return "".join(cleaned)


def _single_line(value: Any, *, limit: int = 512) -> str:
    return _normalized_line(value)[:limit]


def _exact_identity(value: Any, label: str, error_class: type[UsageError | ResponseError]) -> str:
    if not isinstance(value, str) or not value.strip():
        raise error_class(f"{label} must be an exact nonempty identifier")
    if value != value.strip() or len(value) > 512:
        raise error_class(f"{label} must not have surrounding whitespace or exceed 512 characters")
    if any(
        character in _BIDI_CHARACTERS or unicodedata.category(character) == "Cc"
        for character in value
    ):
        raise error_class(f"{label} contains unsafe control characters")
    return value


def _valid_model(model: Any) -> str:
    return _exact_identity(model, "model ID", UsageError)


def _response_identity(value: Any, label: str) -> str:
    return _exact_identity(value, label, ResponseError)


def _token_count(value: Any) -> int | None:
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        return None
    return value


def stream_verdict(delta_times: Sequence[float]) -> str:
    """Classify delivery from the arrival time of each delta, in seconds since the
    request was sent."""

    if len(delta_times) < STREAM_MIN_DELTAS:
        return "INCONCLUSIVE"
    spread = round(delta_times[-1] - delta_times[0], 6)
    if spread >= STREAM_MIN_SPREAD_SECONDS and len(set(delta_times)) >= STREAM_MIN_ARRIVALS:
        return "STREAMING"
    if spread <= BUFFERED_MAX_SPREAD_SECONDS and delta_times[0] >= BUFFERED_MIN_WAIT_SECONDS:
        return "BUFFERED"
    return "INCONCLUSIVE"


def _published_count(value: Any) -> int | None:
    """A whole, non-negative count; the public catalog writes these as floats (512.0)."""

    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    if not math.isfinite(value) or value < 0 or value != int(value):
        return None
    return int(value)


def _published_price(value: Any) -> int | float | None:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    if not math.isfinite(value) or value < 0:
        return None
    return value


def _probe_max_tokens(value: Any) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise UsageError("max tokens must be a whole number")
    if not 1 <= value <= MAX_PROBE_MAX_TOKENS:
        raise UsageError(f"max tokens must be between 1 and {MAX_PROBE_MAX_TOKENS}")
    return value


def _unique_json_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate JSON object member")
        result[key] = value
    return result


def _finite_json_float(value: str) -> float:
    number = float(value)
    if not math.isfinite(number):
        raise ValueError("non-finite JSON number")
    return number


def _reject_json_constant(value: str) -> None:
    raise ValueError("non-finite JSON number")


def _strict_json_loads(value: str) -> Any:
    return json.loads(
        value,
        object_pairs_hook=_unique_json_object,
        parse_float=_finite_json_float,
        parse_constant=_reject_json_constant,
    )


def _validate_created(value: dict[str, Any], label: str) -> None:
    if "created" in value and _token_count(value["created"]) is None:
        raise ResponseError(f"{label} created must be a nonnegative integer")


def _parse_usage(value: Any) -> dict[str, int | None]:
    usage = value if isinstance(value, dict) else {}
    prompt_details = usage.get("prompt_tokens_details")
    completion_details = usage.get("completion_tokens_details")
    if not isinstance(prompt_details, dict):
        prompt_details = {}
    if not isinstance(completion_details, dict):
        completion_details = {}
    return {
        "prompt_tokens": _token_count(usage.get("prompt_tokens")),
        # This is the reported completion total. Never add or subtract reasoning tokens.
        "completion_tokens": _token_count(usage.get("completion_tokens")),
        "total_tokens": _token_count(usage.get("total_tokens")),
        "cached_tokens": _token_count(prompt_details.get("cached_tokens")),
        "reasoning_tokens": _token_count(completion_details.get("reasoning_tokens")),
    }


def _validated_usage(value: Any, label: str) -> dict[str, Any] | None:
    if value is None:
        return None
    if not isinstance(value, dict):
        raise ResponseError(f"{label} usage must be an object or null")
    for field in ("prompt_tokens", "completion_tokens", "total_tokens"):
        if field in value and value[field] is not None and _token_count(value[field]) is None:
            raise ResponseError(f"{label} usage {field} must be a nonnegative integer")
    for field, detail_field in (
        ("prompt_tokens_details", "cached_tokens"),
        ("completion_tokens_details", "reasoning_tokens"),
    ):
        details = value.get(field)
        if not isinstance(details, (dict, type(None))):
            raise ResponseError(f"{label} usage {field} must be an object or null")
        if (
            isinstance(details, dict)
            and details.get(detail_field) is not None
            and _token_count(details[detail_field]) is None
        ):
            raise ResponseError(f"{label} usage {detail_field} must be a nonnegative integer")
    return value


def _origin(parts: urllib.parse.SplitResult) -> str:
    return urllib.parse.urlunsplit((parts.scheme, parts.netloc, "", "", ""))


def _validated_completion_parts(value: dict[str, Any]) -> tuple[dict[str, Any], dict[str, Any]]:
    _validate_created(value, "completion")
    if value.get("object") != "chat.completion":
        raise ResponseError("completion response must be an OpenAI chat.completion object")
    choices = value.get("choices")
    if not isinstance(choices, list) or not choices:
        raise ResponseError("completion response must contain nonempty choices[]")
    for choice in choices:
        if not isinstance(choice, dict):
            raise ResponseError("every completion choice must be an object")
        message = choice.get("message")
        if not isinstance(message, dict):
            raise ResponseError("every nonstream completion choice must contain a message object")
        if "finish_reason" not in choice or not isinstance(
            choice["finish_reason"], (str, type(None))
        ):
            raise ResponseError("completion finish_reason must be present as a string or null")
        if "content" not in message or not isinstance(message["content"], (str, type(None))):
            raise ResponseError("nonstream completion content must be present as text or null")
        if not isinstance(message.get("reasoning_content"), (str, type(None))):
            raise ResponseError("nonstream reasoning_content must be text or null")
    _validated_usage(value.get("usage"), "completion")
    return choices[0], choices[0]["message"]


def _validated_stream_parts(value: Any) -> tuple[list[dict[str, Any]], dict[str, Any] | None]:
    if not isinstance(value, dict):
        raise ResponseError("stream chunk must be a JSON object")
    _validate_created(value, "stream")
    usage = _validated_usage(value.get("usage"), "stream")
    choices = value.get("choices", [])
    if not isinstance(choices, list):
        raise ResponseError("stream choices must be an array when present")
    for choice in choices:
        if not isinstance(choice, dict):
            raise ResponseError("every stream choice must be an object")
        delta = choice.get("delta", {})
        if not isinstance(delta, dict):
            raise ResponseError("stream choice delta must be an object")
        for field in ("content", "reasoning_content"):
            if not isinstance(delta.get(field), (str, type(None))):
                raise ResponseError(f"stream delta {field} must be text or null")
        if "finish_reason" in choice and not isinstance(choice["finish_reason"], (str, type(None))):
            raise ResponseError("stream finish_reason must be a string or null")
    return choices, usage


def _validate_base_url(base_url: str, allow_custom_base: bool) -> str:
    try:
        parts = urllib.parse.urlsplit(base_url)
        port = parts.port
    except (TypeError, ValueError) as exc:
        raise ConfigError("base URL is malformed") from exc
    if parts.scheme not in {"https", "http"} or not parts.hostname:
        raise ConfigError("base URL must use an HTTP(S) origin")
    if parts.username is not None or parts.password is not None:
        raise ConfigError("base URL must not contain user information")
    if parts.query or parts.fragment or "?" in base_url or "#" in base_url:
        raise ConfigError("base URL must not contain a query or a fragment")
    path = parts.path.rstrip("/")
    if path.endswith("/v1/v1") or "/v1/v1/" in path:
        raise ConfigError("base URL duplicates the API version path")
    official = (
        parts.scheme == "https"
        and parts.hostname.lower() == "llm.kubetee.ai"
        and path == "/v1"
        and port in {None, 443}
    )
    if not official:
        if not allow_custom_base:
            raise ConfigError(
                "nonofficial base URL refused; use --allow-custom-base only for controlled development"
            )
        hostname = parts.hostname.lower()
        try:
            loopback = hostname == "localhost" or ipaddress.ip_address(hostname).is_loopback
        except ValueError:
            loopback = False
        if not loopback:
            raise ConfigError("nonofficial base URL is allowed only for loopback development")
    if parts.scheme == "http" and not allow_custom_base:
        raise ConfigError("plain HTTP requires explicit custom-development opt in")
    if not path:
        raise ConfigError("base URL must include the controlled API base path")
    return urllib.parse.urlunsplit((parts.scheme, parts.netloc, path, "", ""))


def _scrub_api_base(value: str) -> str:
    try:
        if (
            not isinstance(value, str)
            or not value
            or "\\" in value
            or any(character.isspace() for character in value)
        ):
            return "unknown"
        parts = urllib.parse.urlsplit(value)
        if parts.scheme not in {"http", "https"} or not parts.netloc or not parts.hostname:
            return "unknown"
        host = parts.hostname
        port = parts.port
        if ":" in host and not host.startswith("["):
            host = f"[{host}]"
        authority = host if port is None else f"{host}:{port}"
        return _single_line(urllib.parse.urlunsplit((parts.scheme, authority, parts.path, "", "")))
    except (TypeError, ValueError, UnicodeError):
        return "unknown"


class _SSEParser:
    def __init__(self):
        self.buffer = ""
        self.data_lines = []
        self.pending_bytes = 0

    def _line(self, line: str, events: list[str]) -> None:
        line = line.rstrip("\r\n")
        if not line:
            if self.data_lines:
                events.append("\n".join(self.data_lines))
                self.data_lines = []
                self.pending_bytes = 0
            return
        if line.startswith(":"):
            return
        field, separator, value = line.partition(":")
        if field != "data":
            return
        if separator and value.startswith(" "):
            value = value[1:]
        self.data_lines.append(value)
        self.pending_bytes += len(value.encode("utf-8")) + 1
        if self.pending_bytes > MAX_SSE_EVENT_BYTES:
            raise ResponseError("SSE event exceeds the configured size bound")

    def feed(self, text: str, *, final: bool = False) -> list[str]:
        self.buffer += text
        events = []
        position = 0
        while position < len(self.buffer):
            cr = self.buffer.find("\r", position)
            lf = self.buffer.find("\n", position)
            candidates = [index for index in (cr, lf) if index >= 0]
            if not candidates:
                break
            boundary = min(candidates)
            if self.buffer[boundary] == "\r" and boundary + 1 == len(self.buffer) and not final:
                break
            self._line(self.buffer[position:boundary], events)
            if self.buffer[boundary : boundary + 2] == "\r\n":
                position = boundary + 2
            else:
                position = boundary + 1
        self.buffer = self.buffer[position:]
        if final:
            # An SSE event exists only after its terminating blank line.
            self.buffer = ""
            self.data_lines = []
            self.pending_bytes = 0
        return events


@dataclass(frozen=True)
class _Reply:
    status: int
    headers: dict[str, str]
    body: bytes


class GatewayClient:
    def __init__(
        self,
        api_key: str | None,
        *,
        base_url: str = DEFAULT_BASE_URL,
        allow_custom_base: bool = False,
        transport: Transport | None = None,
        timeout: float = DEFAULT_TIMEOUT,
        clock: Callable[[], float] = time.monotonic,
    ):
        if api_key is None:
            # Keyless use: only the root routes that take no credential can be called.
            api_key = ""
        elif not isinstance(api_key, str) or not api_key or api_key != api_key.strip():
            raise ConfigError("KUBETEE_API_KEY must contain a nonempty client key")
        if any(unicodedata.category(character) == "Cc" for character in api_key):
            raise ConfigError("KUBETEE_API_KEY contains unsafe control characters")
        if api_key.lower() in _PLACEHOLDER_CREDENTIALS or re.fullmatch(r"<[^<>]*>", api_key):
            raise ConfigError("KUBETEE_API_KEY contains an obvious placeholder, not a client key")
        # Text alone cannot distinguish arbitrary privileged credentials from client keys.
        # Callers must establish credential scope through bounded model discovery.
        self._api_key = api_key
        self.base_url = _validate_base_url(base_url, allow_custom_base)
        self._base_parts = urllib.parse.urlsplit(self.base_url)
        try:
            self.timeout = float(timeout)
        except (TypeError, ValueError) as exc:
            raise ConfigError("timeout must be numeric") from exc
        if not math.isfinite(self.timeout) or not 0 < self.timeout <= MAX_TIMEOUT:
            raise ConfigError(
                f"timeout must be greater than zero and at most {MAX_TIMEOUT:g} seconds"
            )
        self._transport = transport or UrllibTransport()
        self._clock = clock
        self._ssl_context = ssl.create_default_context()
        self._ssl_context.minimum_version = ssl.TLSVersion.TLSv1_3

    def _safe(self, value: Any, *, limit: int = 512) -> str:
        text = _normalized_line(value)
        if self._api_key:
            text = text.replace(self._api_key, "[REDACTED]")
        text = _QUOTED_SECRET_PATTERN.sub(_redact_quoted_secret, text)
        text = _SECRET_PATTERNS[0].sub("Bearer [REDACTED]", text)
        text = _SECRET_PATTERNS[1].sub(r"\1\2[REDACTED]", text)
        text = _SECRET_PATTERNS[2].sub(r"\1[REDACTED]", text)
        return _single_line(text, limit=limit)

    def _request(
        self, path: str, *, method: str = "GET", payload: Any = None
    ) -> urllib.request.Request:
        headers = {
            "Accept": "application/json",
            "User-Agent": "kubetee-gateway-client/0.1.0",
        }
        data = None
        if path.startswith("/health/") or path == PUBLIC_CATALOG_PATH:
            # Root routes that need no credential: the key is never sent to them.
            url = _origin(self._base_parts) + path
        else:
            if not self._api_key:
                raise ConfigError("KUBETEE_API_KEY must be set to a client-scoped key")
            url = self.base_url + path
            headers["Authorization"] = f"Bearer {self._api_key}"
        if payload is not None:
            data = json.dumps(payload, separators=(",", ":"), ensure_ascii=True).encode("utf-8")
            headers["Content-Type"] = "application/json"
        return urllib.request.Request(url, data=data, headers=headers, method=method)

    @staticmethod
    def _mapped_transport_error(exc: OSError, operation: str) -> RequestError:
        timeout = isinstance(exc, (TimeoutError, socket.timeout)) or (
            isinstance(exc, urllib.error.URLError)
            and isinstance(exc.reason, (TimeoutError, socket.timeout))
        )
        if operation == "stream":
            message = (
                "stream timed out; no retry was attempted"
                if timeout
                else "stream transport failed; no retry was attempted"
            )
        else:
            message = (
                "request timed out; no retry was attempted"
                if timeout
                else "network transport failed; no retry was attempted"
            )
        return RequestError("timeout" if timeout else "transport", message)

    def _send(self, request: urllib.request.Request) -> Any:
        try:
            return self._transport(request, self.timeout, self._ssl_context)
        except (TimeoutError, urllib.error.URLError, OSError) as exc:
            raise self._mapped_transport_error(exc, "request") from exc

    @staticmethod
    def _status(response: Any) -> int:
        status = getattr(response, "status", None)
        if status is None:
            status = response.getcode()
        return int(status)

    def _response_headers(self, response: Any) -> dict[str, str]:
        headers = getattr(response, "headers", {})
        items = headers.items() if hasattr(headers, "items") else ()
        lowered = {}
        for key, value in items:
            lowered[str(key).lower()] = str(value)
        return {key: lowered[key] for key in _ALLOWED_HEADERS if key in lowered}

    @staticmethod
    def _read(response: Any, limit: int) -> bytes:
        body = bytearray()
        while True:
            chunk = response.read(min(READ_BYTES, limit + 1 - len(body)))
            if not chunk:
                break
            body.extend(chunk)
            if len(body) > limit:
                raise ResponseError("response exceeds the configured size bound")
        return bytes(body)

    def _error_from_reply(self, reply: _Reply) -> RequestError:
        error_value = None
        try:
            decoded = _strict_json_loads(reply.body.decode("utf-8"))
            if isinstance(decoded, dict):
                error_value = decoded.get("error")
        except (UnicodeDecodeError, ValueError):
            pass
        if isinstance(error_value, str):
            error_value = {"message": error_value}
        if not isinstance(error_value, dict):
            error_value = {}
        message = self._safe(error_value.get("message") or "request failed")
        error_type = self._safe(error_value["type"]) if "type" in error_value else None
        code = self._safe(error_value["code"]) if "code" in error_value else None
        status = reply.status
        if status == 401:
            category = "authentication"
        elif status == 403:
            category = "permission"
        elif status in {400, 422}:
            category = "invalid_request"
        elif status == 404:
            category = "not_found"
        elif status == 429:
            evidence = " ".join(filter(None, (message, error_type, code))).lower()
            budget_markers = ("budget", "insufficient_quota", "quota_exceeded", "quota exhausted")
            category = (
                "budget_exhausted"
                if any(item in evidence for item in budget_markers)
                else "cooldown"
            )
        elif 500 <= status <= 599:
            category = "server"
        elif 300 <= status <= 399:
            category = "redirect_rejected"
        else:
            category = "http"
        return RequestError(
            category,
            message,
            http_status=status,
            error_type=error_type,
            code=code,
        )

    def _exchange(self, request: urllib.request.Request) -> _Reply:
        try:
            response = self._send(request)
            try:
                status = self._status(response)
                headers = self._response_headers(response)
                body = self._read(response, MAX_RESPONSE_BYTES)
            finally:
                response.close()
        except (TimeoutError, urllib.error.URLError, OSError) as exc:
            raise self._mapped_transport_error(exc, "request") from exc
        reply = _Reply(status, headers, body)
        if not 200 <= status <= 299:
            raise self._error_from_reply(reply)
        return reply

    @staticmethod
    def _json_object(reply: _Reply) -> dict[str, Any]:
        try:
            value = _strict_json_loads(reply.body.decode("utf-8"))
        except (UnicodeDecodeError, ValueError) as exc:
            raise ResponseError(
                "response was not valid UTF-8 JSON", http_status=reply.status
            ) from exc
        if not isinstance(value, dict):
            raise ResponseError("response JSON must be an object", http_status=reply.status)
        return value

    def _metadata(self, headers: Mapping[str, str]) -> dict[str, str]:
        model_id = headers.get("x-litellm-model-id")
        model_name = headers.get("x-litellm-model-name")
        api_base = headers.get("x-litellm-model-api-base")
        call_id = headers.get("x-litellm-call-id")
        return {
            "call_id": _response_identity(call_id, "call ID") if call_id else "unknown",
            "actual_model": (
                _response_identity(model_id, "actual model ID") if model_id else "unknown"
            ),
            "actual_model_name": (
                _response_identity(model_name, "actual model name") if model_name else "unknown"
            ),
            "model_api_base": self._safe(_scrub_api_base(api_base)) if api_base else "unknown",
        }

    @staticmethod
    def _health_result(name: str, reply: _Reply) -> dict[str, Any]:
        return {
            "ok": True,
            "operation": "health",
            "check": name,
            "http_status": reply.status,
        }

    def health(self, check: str = "liveness") -> dict[str, Any]:
        if check not in {"liveness", "readiness"}:
            raise UsageError("health check must be liveness or readiness")
        reply = self._exchange(self._request(f"/health/{check}"))
        return self._health_result(check, reply)

    def _public_catalog(self) -> dict[str, dict[str, Any]]:
        reply = self._exchange(self._request(PUBLIC_CATALOG_PATH))
        try:
            value = _strict_json_loads(reply.body.decode("utf-8"))
        except (UnicodeDecodeError, ValueError) as exc:
            raise ResponseError(
                "public catalog was not valid UTF-8 JSON", http_status=reply.status
            ) from exc
        if not isinstance(value, list):
            raise ResponseError("public catalog must be a JSON array", http_status=reply.status)
        entries: dict[str, dict[str, Any]] = {}
        for item in value:
            if isinstance(item, dict) and isinstance(item.get("model_group"), str):
                entries.setdefault(item["model_group"], item)
        return entries

    def _catalog_row(self, model_id: str, entry: dict[str, Any] | None) -> dict[str, Any]:
        row: dict[str, Any] = {"id": model_id, "listed": entry is not None}
        entry = entry or {}
        mode = entry.get("mode")
        row["mode"] = self._safe(mode, limit=64) if isinstance(mode, str) and mode else None
        for field in ("max_input_tokens", "max_output_tokens"):
            row[field] = _published_count(entry.get(field))
        for field in ("input_cost_per_token", "output_cost_per_token"):
            row[field] = _published_price(entry.get(field))
        return row

    def catalog(self) -> dict[str, Any]:
        """Every model the public catalog publishes. No key is needed or sent."""

        entries = self._public_catalog()
        models = [
            self._catalog_row(_response_identity(model_id, "model ID"), entry)
            for model_id, entry in entries.items()
        ]
        return {
            "ok": True,
            "operation": "catalog",
            "http_status": 200,
            "key_sent": False,
            "model_count": len(models),
            "models": models,
        }

    def list_models(self, *, details: bool = False) -> dict[str, Any]:
        result = self._list_model_ids()
        if not details:
            return result
        # Second request, without the key: what the public catalog publishes for these IDs.
        try:
            catalog = self._public_catalog()
        except ClientError as error:
            result["catalog"] = {
                "ok": False,
                "http_status": error.http_status,
                "error": error.as_dict(),
            }
            return result
        result["catalog"] = {"ok": True, "http_status": 200}
        result["models"] = [
            self._catalog_row(model_id, catalog.get(model_id)) for model_id in result["model_ids"]
        ]
        return result

    def _list_model_ids(self) -> dict[str, Any]:
        reply = self._exchange(self._request("/models"))
        value = self._json_object(reply)
        data = value.get("data")
        if value.get("object") != "list" or not isinstance(data, list):
            raise ResponseError("models response must be an OpenAI object:list with data[]")
        model_ids = []
        for item in data:
            if not isinstance(item, dict) or "id" not in item:
                raise ResponseError("every models data[] entry must contain a nonempty id")
            model_ids.append(_response_identity(item["id"], "model ID"))
        call_id = reply.headers.get("x-litellm-call-id")
        return {
            "ok": True,
            "operation": "models",
            "http_status": reply.status,
            "model_ids": model_ids,
            "model_count": len(model_ids),
            "call_id": _response_identity(call_id, "call ID") if call_id else "unknown",
        }

    def _completion_request(
        self, model: str, *, stream: bool, max_tokens: int = DEFAULT_PROBE_MAX_TOKENS
    ) -> urllib.request.Request:
        selected_model = _valid_model(model)
        payload = {
            "model": selected_model,
            "messages": [
                {"role": "user", "content": STREAM_PROMPT if stream else SYNTHETIC_PROMPT}
            ],
            "max_tokens": _probe_max_tokens(max_tokens),
            "stream": stream,
        }
        if stream:
            payload["stream_options"] = {"include_usage": True}
        return self._request("/chat/completions", method="POST", payload=payload)

    def complete(
        self,
        model: str,
        *,
        show_content: bool = False,
        max_tokens: int = DEFAULT_PROBE_MAX_TOKENS,
    ) -> dict[str, Any]:
        selected_model = _valid_model(model)
        reply = self._exchange(
            self._completion_request(selected_model, stream=False, max_tokens=max_tokens)
        )
        value = self._json_object(reply)
        first, message = _validated_completion_parts(value)
        content = message["content"] or ""
        reasoning = message.get("reasoning_content") or ""
        result = {
            "ok": True,
            "operation": "complete",
            "http_status": reply.status,
            "requested_model": selected_model,
            **self._metadata(reply.headers),
            "response_id": (
                _response_identity(value["id"], "response ID") if "id" in value else "unknown"
            ),
            "response_object": self._safe(value.get("object", "unknown")),
            "response_model": (
                _response_identity(value["model"], "response model ID")
                if "model" in value
                else "unknown"
            ),
            "created": value.get("created") if isinstance(value.get("created"), int) else None,
            "finish_reason": (
                self._safe(first["finish_reason"]) if first["finish_reason"] is not None else None
            ),
            # The cap was spent before any answer text, typically on reasoning.
            "cap_reached_before_answer": first["finish_reason"] == "length" and content == "",
            "content_present": bool(content),
            "content_empty": content == "",
            "content_length": len(content),
            "reasoning_present": bool(reasoning),
            "reasoning_length": len(reasoning),
            "usage": _parse_usage(value.get("usage")),
        }
        if show_content:
            result["content"] = self._safe(content, limit=MAX_RESPONSE_BYTES)
            result["reasoning_content"] = self._safe(reasoning, limit=MAX_RESPONSE_BYTES)
        return result

    def stream(
        self,
        model: str,
        *,
        show_content: bool = False,
        max_tokens: int = DEFAULT_PROBE_MAX_TOKENS,
    ) -> dict[str, Any]:
        selected_model = _valid_model(model)
        request = self._completion_request(selected_model, stream=True, max_tokens=max_tokens)
        request.add_header("Accept", "text/event-stream")
        # Times are counted from the moment the request is sent, so the wait for the
        # first delta is part of what is measured.
        started = self._clock()
        response = self._send(request)
        headers_time = round(max(0.0, self._clock() - started), 6)
        parser = _SSEParser()
        decoder = codecs.getincrementaldecoder("utf-8-sig")(errors="strict")
        batch_times = []
        event_times = []
        delta_times = []
        content_parts = []
        reasoning_parts = []
        arrival_bursts = 0
        event_count = 0
        delta_count = 0
        malformed_events = 0
        done_seen = False
        response_bytes = 0
        usage = _parse_usage(None)
        finish_reason = None

        def process_events(events: list[str], now: float) -> None:
            nonlocal event_count, delta_count, malformed_events, done_seen, usage, finish_reason
            for event in events:
                event_count += 1
                event_times.append(round(max(0.0, now - started), 6))
                if event.strip() == "[DONE]":
                    done_seen = True
                    break
                try:
                    value = _strict_json_loads(event)
                    choices, event_usage = _validated_stream_parts(value)
                except (ValueError, ResponseError):
                    malformed_events += 1
                    continue
                if event_usage is not None:
                    usage = _parse_usage(event_usage)
                for choice in choices:
                    delta = choice.get("delta", {})
                    if isinstance(choice.get("finish_reason"), str):
                        finish_reason = self._safe(choice["finish_reason"])
                    content = delta.get("content")
                    reasoning = delta.get("reasoning_content")
                    has_delta = False
                    if isinstance(content, str) and content:
                        content_parts.append(content)
                        has_delta = True
                    if isinstance(reasoning, str) and reasoning:
                        reasoning_parts.append(reasoning)
                        has_delta = True
                    if has_delta:
                        delta_count += 1
                        delta_times.append(round(max(0.0, now - started), 6))

        try:
            status = self._status(response)
            headers = self._response_headers(response)
            if not 200 <= status <= 299:
                body = self._read(response, MAX_RESPONSE_BYTES)
                raise self._error_from_reply(_Reply(status, headers, body))
            # read() waits until READ_BYTES have arrived or the stream ends, which hides how a
            # short stream was delivered. read1() returns what one arrival made available.
            read_available = getattr(response, "read1", None)
            if not callable(read_available):
                read_available = response.read
            while not done_seen:
                chunk = read_available(READ_BYTES)
                if not chunk:
                    break
                response_bytes += len(chunk)
                if response_bytes > MAX_STREAM_BYTES:
                    raise ResponseError("stream exceeds the configured size bound")
                arrival_bursts += 1
                now = self._clock()
                if now - started > STREAM_DEADLINE_SECONDS:
                    raise RequestError(
                        "timeout", "stream passed its overall deadline; no retry was attempted"
                    )
                batch_times.append(round(max(0.0, now - started), 6))
                text = decoder.decode(chunk)
                process_events(parser.feed(text), now)
            if not done_seen:
                final_text = decoder.decode(b"", final=True)
                process_events(parser.feed(final_text, final=True), self._clock())
        except UnicodeDecodeError as exc:
            raise ResponseError("stream was not valid UTF-8") from exc
        except (TimeoutError, urllib.error.URLError, OSError) as exc:
            raise self._mapped_transport_error(exc, "stream") from exc
        finally:
            try:
                response.close()
            except (TimeoutError, urllib.error.URLError, OSError) as exc:
                raise self._mapped_transport_error(exc, "stream") from exc
        content = "".join(content_parts)
        reasoning = "".join(reasoning_parts)
        result = {
            "ok": not malformed_events and done_seen,
            "operation": "stream",
            "http_status": status,
            "requested_model": selected_model,
            **self._metadata(headers),
            "event_count": event_count,
            "delta_count": delta_count,
            "malformed_event_count": malformed_events,
            "arrival_bursts": arrival_bursts,
            # The first MAX_PRINTED_TIMES of each; the counts above are complete.
            "batch_times": batch_times[:MAX_PRINTED_TIMES],
            "event_times": event_times[:MAX_PRINTED_TIMES],
            "delta_times": delta_times[:MAX_PRINTED_TIMES],
            "times_truncated": max(len(batch_times), len(event_times), len(delta_times))
            > MAX_PRINTED_TIMES,
            "first_delta_time": delta_times[0] if delta_times else None,
            "last_delta_time": delta_times[-1] if delta_times else None,
            "done_seen": done_seen,
            "premature_eof": not done_seen,
            # From delta arrival times only; `arrival_bursts` is not evidence of streaming.
            "stream_classification": stream_verdict(delta_times),
            "headers_time": headers_time,
            "delta_spread_seconds": (
                round(delta_times[-1] - delta_times[0], 6) if delta_times else None
            ),
            "distinct_delta_arrivals": len(set(delta_times)),
            "finish_reason": finish_reason,
            "cap_reached_before_answer": finish_reason == "length" and content == "",
            "content_present": bool(content),
            "content_length": len(content),
            "reasoning_present": bool(reasoning),
            "reasoning_length": len(reasoning),
            "usage": usage,
        }
        if show_content:
            result["content"] = self._safe(content, limit=MAX_STREAM_BYTES)
            result["reasoning_content"] = self._safe(reasoning, limit=MAX_STREAM_BYTES)
        return result

    def diagnose(self) -> dict[str, Any]:
        checks = []
        operations = (
            ("health-liveness", lambda: self.health("liveness")),
            ("health-readiness", lambda: self.health("readiness")),
            ("models", self.list_models),
        )
        for name, operation in operations:
            try:
                checks.append(operation())
            except ClientError as error:
                checks.append(
                    {
                        "ok": False,
                        "operation": name,
                        "http_status": error.http_status,
                        "error": error.as_dict(),
                    }
                )
        discovery_proven = bool(checks[-1]["ok"])
        return {
            "ok": all(check["ok"] for check in checks),
            "operation": "diagnose",
            "checks": checks,
            "health_checked": True,
            "discovery_proven": discovery_proven,
            "inference_attempted": False,
        }


class _ArgumentParser(argparse.ArgumentParser):
    def error(self, message):
        raise UsageError("invalid arguments; use --help for the supported client commands")


def _add_common_options(parser: argparse.ArgumentParser, *, suppress: bool = False) -> None:
    hidden = argparse.SUPPRESS if suppress else None
    parser.add_argument("--base-url", default=hidden, help="controlled API base URL")
    parser.add_argument(
        "--allow-custom-base",
        action="store_true",
        default=argparse.SUPPRESS if suppress else False,
        help="explicitly allow a controlled nonofficial development base",
    )
    parser.add_argument(
        "--timeout",
        type=float,
        default=argparse.SUPPRESS if suppress else DEFAULT_TIMEOUT,
        help=f"request timeout in seconds (maximum {MAX_TIMEOUT:g})",
    )


def _parser() -> argparse.ArgumentParser:
    parser = _ArgumentParser(description=__doc__)
    _add_common_options(parser)
    commands = parser.add_subparsers(dest="command", required=True)
    for name in ("models", "diagnose", "catalog"):
        command = commands.add_parser(name)
        _add_common_options(command, suppress=True)
        if name == "models":
            command.add_argument(
                "--details",
                action="store_true",
                help="add mode, token window and prices from the public catalog",
            )
    for name in ("complete", "stream"):
        command = commands.add_parser(name)
        _add_common_options(command, suppress=True)
        command.add_argument("--model", required=True, help="exact client-scoped model ID")
        command.add_argument(
            "--show-content",
            action="store_true",
            help="include generated content and reasoning in JSON output",
        )
        command.add_argument(
            "--max-tokens",
            type=int,
            default=DEFAULT_PROBE_MAX_TOKENS,
            help=f"token cap of the probe (default {DEFAULT_PROBE_MAX_TOKENS}, "
            f"maximum {MAX_PROBE_MAX_TOKENS})",
        )
    return parser


def _json_write(output: Any, stream: Any) -> None:
    rendered = json.dumps(output, ensure_ascii=True, allow_nan=False, separators=(",", ":"))
    print(rendered, file=stream)


def _setting(
    environ: Mapping[str, str] | None, name: str, default: str | None = None
) -> str | None:
    """Read one named variable: from *environ* when a caller passes one, else the process environment."""
    if environ is not None:
        return environ.get(name, default)
    return os.environ.get(name, default)


def main(
    argv: Sequence[str] | None = None,
    *,
    environ: Mapping[str, str] | None = None,
    transport: Transport | None = None,
    stdout: Any = None,
) -> int:
    output = stdout or sys.stdout
    operation = "unknown"
    try:
        arguments = _parser().parse_args(argv)
        operation = arguments.command
        # The public catalog takes no credential, so that one command runs without a key
        # and never reads the variable.
        api_key = None if operation == "catalog" else _setting(environ, "KUBETEE_API_KEY")
        if api_key is None and operation != "catalog":
            raise ConfigError("KUBETEE_API_KEY must be set to a client-scoped key")
        client = GatewayClient(
            api_key,
            base_url=arguments.base_url or _setting(environ, "KUBETEE_BASE_URL", DEFAULT_BASE_URL),
            allow_custom_base=arguments.allow_custom_base,
            transport=transport,
            timeout=arguments.timeout,
        )
        if operation == "catalog":
            result = client.catalog()
        elif operation == "models":
            result = client.list_models(details=arguments.details)
        elif operation == "diagnose":
            result = client.diagnose()
        elif operation == "complete":
            result = client.complete(
                arguments.model,
                show_content=arguments.show_content,
                max_tokens=arguments.max_tokens,
            )
        else:
            result = client.stream(
                arguments.model,
                show_content=arguments.show_content,
                max_tokens=arguments.max_tokens,
            )
        _json_write(result, output)
        return 0 if result.get("ok", True) else 1
    except (UsageError, ConfigError) as error:
        _json_write({"ok": False, "operation": operation, "error": error.as_dict()}, output)
        return 2
    except ClientError as error:
        _json_write({"ok": False, "operation": operation, "error": error.as_dict()}, output)
        return 1
    except Exception:  # noqa: BLE001 -- the public CLI must redact unexpected exception details.
        error = ClientError("internal", "client operation failed without a retry")
        _json_write({"ok": False, "operation": operation, "error": error.as_dict()}, output)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
