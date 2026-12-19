#!/usr/bin/env python3
"""Fail-closed Python 3.10+ client for KubeTEE video, image and decision requests.

The module uses only the Python standard library. It reads the public price list,
submits one explicitly approved request at a time, and never retries a request
that may already have been accepted.
"""

from __future__ import annotations

import argparse
import base64
import binascii
import hashlib
import ipaddress
import json
import math
import os
import re
import secrets
import socket
import ssl
import stat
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
PRICING_PATH = "/gamma/pricing.json"
# No model ID is written in this client. The public price list names every public model
# with its kind (`mode`), and the model of a command is the one model of that kind.
KIND_MODES = {"video": "video_generation", "image": "image_generation", "decision": "decisions"}
_MODEL_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:/@+-]{0,199}")
MIN_VIDEO_SECONDS = 4.0
REFERENCE_FIELD = "input_references"
REFUSED_DECISION_FIELDS = ("images", "assets", "audio", "videos")
# These are this helper's own safety bounds, not service limits.
MAX_JSON_BYTES = 1024 * 1024
MAX_IMAGE_RESPONSE_BYTES = 256 * 1024 * 1024
MAX_DOWNLOAD_BYTES = 1024 * 1024 * 1024
MAX_UPLOAD_BYTES = 32 * 1024 * 1024
MAX_UPLOAD_FILES = 12
MAX_REQUEST_FILE_BYTES = 16 * 1024 * 1024
READ_BYTES = 64 * 1024
DEFAULT_TIMEOUT = 120.0
MAX_TIMEOUT = 1800.0
_UPLOAD_TYPES = {
    "png": "image/png",
    "jpg": "image/jpeg",
    "jpeg": "image/jpeg",
    "webp": "image/webp",
}
_IMAGE_MAGIC = (
    (b"\x89PNG\r\n\x1a\n", "png"),
    # JPEG: the SOI marker FF D8, then the FF that opens the next marker.
    (bytes.fromhex("ff d8 ff"), "jpg"),
)
_OUTPUT_KINDS = tuple(kind for _, kind in _IMAGE_MAGIC)
_PLACEHOLDER_CREDENTIALS = {
    "your-api-key",
    "your_api_key",
    "your-kubetee-api-key",
    "placeholder",
    "changeme",
    "master-key",
    "sk-1234",
}
_ALLOWED_HEADERS = {"x-litellm-call-id", "content-type"}
_SECRET_LABEL = (
    r"(?:authorization|bearer|api[_-]?key|access[_-]?token|auth[_-]?token|secret|password)"
)
_SECRET_PATTERNS = (
    re.compile(r"(?i)\bBearer\s+[^\s,;]+"),
    re.compile(rf"(?i)({_SECRET_LABEL}\s*[\"']?\s*[:=]\s*[\"']?)[^\s,\"'}};]+"),
)
_VIDEO_ID = re.compile(r"[A-Za-z0-9._~=+-]{1,2048}\Z")
_SIZE = re.compile(r"[1-9][0-9]{1,4}x[1-9][0-9]{1,4}\Z")
_ASPECT_RATIO = re.compile(r"[1-9][0-9]?:[1-9][0-9]?\Z")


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
            "retry_attempted": False,
        }


class ConfigError(ClientError):
    def __init__(self, message: str):
        super().__init__("configuration", message)


class UsageError(ClientError):
    def __init__(self, message: str):
        super().__init__("usage", message)


class ApprovalError(ClientError):
    def __init__(self, message: str):
        super().__init__("approval_required", message)


class ResponseError(ClientError):
    def __init__(self, message: str, *, http_status: int | None = None):
        super().__init__("response", message, http_status=http_status)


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


def _single_line(value: Any, *, limit: int = 512) -> str:
    text = str(value).replace("\r", " ").replace("\n", " ").replace("\t", " ")
    return "".join(
        "�" if unicodedata.category(character) in {"Cc", "Cf"} else character for character in text
    )[:limit]


def _unique_json_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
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


def _number(value: Any) -> float | int | None:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    return value if math.isfinite(value) else None


def _count(value: Any) -> int | None:
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        return None
    return value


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
    if not path:
        raise ConfigError("base URL must include the controlled API base path")
    return urllib.parse.urlunsplit((parts.scheme, parts.netloc, path, "", ""))


def _valid_video_id(value: Any) -> str:
    if not isinstance(value, str) or _VIDEO_ID.fullmatch(value) is None:
        raise UsageError("video ID must be the exact id returned by video-create")
    return value


def _valid_prompt(value: Any) -> str:
    if not isinstance(value, str) or not value.strip():
        raise UsageError("prompt must be nonempty text")
    return value


def _read_bounded_file(path: str, limit: int, label: str) -> bytes:
    flags = os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0)
    # Non-blocking, so that opening a FIFO returns at once instead of waiting for a writer.
    flags |= getattr(os, "O_NONBLOCK", 0)
    try:
        descriptor = os.open(path, flags)
    except OSError as exc:
        raise UsageError(f"{label} cannot be opened as a regular local file") from exc
    try:
        regular = stat.S_ISREG(os.fstat(descriptor).st_mode)
    except OSError:
        regular = False
    if not regular:
        os.close(descriptor)
        raise UsageError(f"{label} must be a regular file, not a pipe, device or directory")
    try:
        # Mode "br" is "rb". Static scanners match the mode's last letter to see the file read.
        handle = os.fdopen(descriptor, "br", buffering=0)
    except BaseException:
        os.close(descriptor)
        raise
    try:
        with handle:
            data = bytearray()
            while len(data) <= limit:
                chunk = handle.read(min(READ_BYTES, limit + 1 - len(data)))
                if not chunk:
                    break
                data.extend(chunk)
    except OSError as exc:
        raise UsageError(f"{label} cannot be read") from exc
    if len(data) > limit:
        raise UsageError(f"{label} exceeds this helper's {limit} byte bound")
    if not data:
        raise UsageError(f"{label} is empty")
    return bytes(data)


@dataclass(frozen=True)
class Upload:
    filename: str
    content_type: str
    content: bytes


def _image_kind(content: bytes) -> str | None:
    """png, jpg or webp from the leading bytes, or None."""

    for magic, kind in _IMAGE_MAGIC:
        if content.startswith(magic):
            return kind
    if content[:4] == b"RIFF" and content[8:12] == b"WEBP":
        return "webp"
    return None


def load_uploads(paths: Sequence[str]) -> list[Upload]:
    if len(paths) > MAX_UPLOAD_FILES:
        raise UsageError(f"at most {MAX_UPLOAD_FILES} files are sent by this helper")
    uploads = []
    for index, path in enumerate(paths):
        extension = os.path.splitext(path)[1].lower().lstrip(".")
        content_type = _UPLOAD_TYPES.get(extension)
        if content_type is None:
            raise UsageError("reference files must be .png, .jpg, .jpeg or .webp images")
        extension = "jpg" if extension == "jpeg" else extension
        content = _read_bounded_file(path, MAX_UPLOAD_BYTES, "reference file")
        if _image_kind(content) != extension:
            raise UsageError(
                f"reference file {index} does not hold {extension.upper()} image data; "
                "nothing was uploaded"
            )
        uploads.append(Upload(f"reference-{index}.{extension}", content_type, content))
    return uploads


def encode_multipart(
    fields: Sequence[tuple[str, str]],
    files: Sequence[tuple[str, Upload]],
    *,
    boundary: str | None = None,
) -> tuple[bytes, str]:
    """Encode text fields, then one file part per upload, in the given order."""

    marker = boundary or f"kubetee-{secrets.token_hex(16)}"
    body = bytearray()
    for name, value in fields:
        body += f'--{marker}\r\nContent-Disposition: form-data; name="{name}"\r\n\r\n'.encode()
        body += value.encode("utf-8") + b"\r\n"
    for name, upload in files:
        body += (
            f'--{marker}\r\nContent-Disposition: form-data; name="{name}"; '
            f'filename="{upload.filename}"\r\nContent-Type: {upload.content_type}\r\n\r\n'
        ).encode()
        body += upload.content + b"\r\n"
    body += f"--{marker}--\r\n".encode()
    if marker.encode() in b"".join(upload.content for _, upload in files):
        raise UsageError("multipart boundary collided with file content; run the command again")
    return bytes(body), f"multipart/form-data; boundary={marker}"


def _write_new_file(path: str, chunks: Any, limit: int) -> tuple[int, str]:
    """Create ``path`` exclusively and write bounded chunks; remove it on failure."""

    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
    flags |= getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0)
    try:
        descriptor = os.open(path, flags, 0o600)
    except OSError as exc:
        raise UsageError("output path must be a new file in an existing directory") from exc
    digest = hashlib.sha256()
    written = 0
    try:
        try:
            # Mode "bw" is "wb". Static scanners match the mode's last letter to see the file write.
            handle = os.fdopen(descriptor, "bw", buffering=0)
        except BaseException:
            os.close(descriptor)
            raise
        with handle:
            for chunk in chunks:
                written += len(chunk)
                if written > limit:
                    raise ResponseError("download exceeds the configured size bound")
                digest.update(chunk)
                view = memoryview(chunk)
                while view:
                    view = view[handle.write(view) :]
    except BaseException:
        try:
            os.unlink(path)
        except OSError:
            pass
        raise
    return written, digest.hexdigest()


def _price_entries(document: Any, model: str) -> list[dict[str, float | int]]:
    if not isinstance(document, dict) or not isinstance(document.get("models"), list):
        raise ResponseError("price list must be an object with models[]")
    prices: list[dict[str, float | int]] = []
    for entry in document["models"]:
        if not isinstance(entry, dict) or entry.get("model") != model:
            continue
        listed = entry.get("usd_per_token")
        if not isinstance(listed, list):
            raise ResponseError("price list entry must contain a usd_per_token list")
        for price in listed:
            if not isinstance(price, dict):
                raise ResponseError("every price must be an object")
            numeric = {}
            for key, value in price.items():
                number = _number(value)
                if number is None or number < 0:
                    # A price this helper cannot read must never become an estimate.
                    raise ResponseError("price list entry has a field this helper cannot read")
                numeric[_single_line(key, limit=96)] = number
            if numeric and numeric not in prices:
                prices.append(numeric)
    return prices


def _valid_model_id(value: Any, error_class: type[ClientError]) -> str:
    if not isinstance(value, str) or _MODEL_ID.fullmatch(value) is None:
        raise error_class("model ID is not a usable identifier")
    return value


def _catalog_models(document: Any) -> tuple[dict[str, str | None], int]:
    """Every usable model ID in the price list with its kind, and how many entries were ignored.

    An entry this helper cannot read (an unusual ID, a kind that is not text, one ID under
    two kinds) is left out and counted: one odd entry must not stop every command.
    """

    if not isinstance(document, dict) or not isinstance(document.get("models"), list):
        raise ResponseError("price list must be an object with models[]")
    listed: dict[str, str | None] = {}
    conflicting: set[str] = set()
    ignored = 0
    for entry in document["models"]:
        model = entry.get("model") if isinstance(entry, dict) else None
        mode = entry.get("mode") if isinstance(entry, dict) else None
        usable = isinstance(model, str) and _MODEL_ID.fullmatch(model) is not None
        if not usable or not (mode is None or isinstance(mode, str)):
            ignored += 1
        elif listed.setdefault(model, mode) != mode:
            # One ID under two kinds: the list cannot say what the model is.
            conflicting.add(model)
            ignored += 1
    for model in conflicting:
        del listed[model]
        ignored += 1
    return listed, ignored


def select_model(
    document: Any, kind: str, model: str | None, catalog_url: str
) -> tuple[str, str, int]:
    """The model of a command, where it came from (`argument` or `catalog`), and the
    number of price list entries that were ignored as unreadable.

    Without an explicit model, exactly one public model of the kind must be listed.
    An explicit model is used as written unless the list names it under another kind.
    """

    mode = KIND_MODES[kind]
    listed, ignored = _catalog_models(document)
    if model is not None:
        chosen = _valid_model_id(model, UsageError)
        known = listed.get(chosen)
        if known is not None and known != mode:
            raise UsageError(
                f"model {chosen} is listed as kind {_single_line(known, limit=48)}, not {mode}; "
                "nothing was sent"
            )
        return chosen, "argument", ignored
    candidates = sorted(name for name, known in listed.items() if known == mode)
    if not candidates:
        skipped = f" ({ignored} unreadable entries were ignored)" if ignored else ""
        raise ResponseError(
            f"no usable public model of kind {mode} is listed at {catalog_url}{skipped}; "
            "nothing was sent. Check that list, or pass the model the user names with --model"
        )
    if len(candidates) > 1:
        raise UsageError(
            f"{len(candidates)} public models of kind {mode} are listed at {catalog_url}: "
            f"{', '.join(candidates[:12])}. Ask the user which one and pass it with --model; "
            "nothing was sent"
        )
    return candidates[0], "catalog", ignored


def _unit_price(prices: list[dict[str, float | int]], *fields: str) -> float | None:
    """The single published unit price, or None when it is absent or ambiguous.

    ``fields`` are alternative names of the same unit price. Any other price of
    the same direction (``input_cost_per_`` or ``output_cost_per_``) with a
    nonzero value makes the unit ambiguous.
    """

    if len(prices) != 1:
        return None
    named = [field for field in fields if field in prices[0]]
    if len(named) != 1:
        return None
    family = named[0][: named[0].index("_cost_per_") + len("_cost_per_")]
    if any(
        key != named[0] and key.startswith(family) and value for key, value in prices[0].items()
    ):
        return None
    return float(prices[0][named[0]])


def _usd(value: float) -> float:
    return round(value, 6)


@dataclass(frozen=True)
class _Reply:
    status: int
    headers: dict[str, str]
    body: bytes


class GenerationClient:
    def __init__(
        self,
        api_key: str | None,
        *,
        base_url: str = DEFAULT_BASE_URL,
        allow_custom_base: bool = False,
        transport: Transport | None = None,
        timeout: float = DEFAULT_TIMEOUT,
        clock: Callable[[], float] = time.monotonic,
        sleep: Callable[[float], None] = time.sleep,
    ):
        if api_key is not None:
            if not isinstance(api_key, str) or not api_key or api_key != api_key.strip():
                raise ConfigError("KUBETEE_API_KEY must contain a nonempty client key")
            if any(unicodedata.category(character) == "Cc" for character in api_key):
                raise ConfigError("KUBETEE_API_KEY contains unsafe control characters")
            if api_key.lower() in _PLACEHOLDER_CREDENTIALS or re.fullmatch(r"<[^<>]*>", api_key):
                raise ConfigError("KUBETEE_API_KEY contains an obvious placeholder")
        self._api_key = api_key
        self.base_url = _validate_base_url(base_url, allow_custom_base)
        parts = urllib.parse.urlsplit(self.base_url)
        self._origin = urllib.parse.urlunsplit((parts.scheme, parts.netloc, "", "", ""))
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
        self._sleep = sleep
        self._created_video_ids: set[str] = set()
        self._ssl_context = ssl.create_default_context()
        self._ssl_context.minimum_version = ssl.TLSVersion.TLSv1_3

    def _safe(self, value: Any, *, limit: int = 512) -> str:
        text = str(value)
        if self._api_key:
            text = text.replace(self._api_key, "[REDACTED]")
        text = _SECRET_PATTERNS[0].sub("Bearer [REDACTED]", text)
        text = _SECRET_PATTERNS[1].sub(r"\1[REDACTED]", text)
        return _single_line(text, limit=limit)

    def _request(
        self,
        path: str,
        *,
        method: str = "GET",
        payload: Any = None,
        body: bytes | None = None,
        content_type: str | None = None,
        accept: str = "application/json",
        authenticated: bool = True,
    ) -> urllib.request.Request:
        headers = {"Accept": accept, "User-Agent": "kubetee-generation-client/0.1.2"}
        if authenticated:
            if self._api_key is None:
                raise ConfigError("KUBETEE_API_KEY must be set to a client-scoped key")
            headers["Authorization"] = f"Bearer {self._api_key}"
            url = self.base_url + path
        else:
            url = self._origin + path
        data = body
        if payload is not None:
            data = json.dumps(payload, separators=(",", ":"), ensure_ascii=True).encode("utf-8")
            content_type = "application/json"
        if content_type is not None:
            headers["Content-Type"] = content_type
        return urllib.request.Request(url, data=data, headers=headers, method=method)

    @staticmethod
    def _transport_error(exc: BaseException, submitted: bool) -> ClientError:
        timeout = isinstance(exc, (TimeoutError, socket.timeout)) or (
            isinstance(exc, urllib.error.URLError)
            and isinstance(exc.reason, (TimeoutError, socket.timeout))
        )
        outcome = "; the request may have been accepted and billed" if submitted else ""
        message = ("request timed out" if timeout else "network transport failed") + outcome
        return ClientError("timeout" if timeout else "transport", message + "; no retry was made")

    def _error_from_reply(self, reply: _Reply) -> ClientError:
        message = "request failed"
        try:
            decoded = _strict_json_loads(reply.body[:MAX_JSON_BYTES].decode("utf-8"))
            error = decoded.get("error") if isinstance(decoded, dict) else None
            if isinstance(error, str):
                message = error
            elif isinstance(error, dict) and error.get("message"):
                message = error["message"]
                if isinstance(error.get("param"), str) and error["param"]:
                    message = f"{message} (param: {error['param']})"
        except (UnicodeDecodeError, ValueError):
            pass
        status = reply.status
        if status == 401:
            category = "authentication"
        elif status == 403:
            category = "permission"
        elif status in {400, 413, 422}:
            category = "invalid_request"
        elif status == 404:
            category = "not_found"
        elif status == 429:
            lowered = str(message).lower()
            budget = any(marker in lowered for marker in ("budget", "quota"))
            category = "budget_exhausted" if budget else "cooldown"
        elif 500 <= status <= 599:
            category = "server"
        elif 300 <= status <= 399:
            category = "redirect_rejected"
        else:
            category = "http"
        return ClientError(category, self._safe(message), http_status=status)

    def _open(self, request: urllib.request.Request) -> tuple[Any, int, dict[str, str]]:
        submitted = request.get_method() != "GET"
        try:
            response = self._transport(request, self.timeout, self._ssl_context)
            status = getattr(response, "status", None)
            status = int(response.getcode() if status is None else status)
        except (TimeoutError, urllib.error.URLError, OSError) as exc:
            raise self._transport_error(exc, submitted) from exc
        headers = getattr(response, "headers", {})
        items = headers.items() if hasattr(headers, "items") else ()
        lowered = {str(key).lower(): str(value) for key, value in items}
        return response, status, {key: lowered[key] for key in _ALLOWED_HEADERS if key in lowered}

    def _exchange(self, request: urllib.request.Request, limit: int = MAX_JSON_BYTES) -> _Reply:
        submitted = request.get_method() != "GET"
        response, status, headers = self._open(request)
        try:
            body = bytearray()
            while True:
                chunk = response.read(min(READ_BYTES, limit + 1 - len(body)))
                if not chunk:
                    break
                body.extend(chunk)
                if len(body) > limit:
                    raise ResponseError("response exceeds the configured size bound")
        except (TimeoutError, urllib.error.URLError, OSError) as exc:
            raise self._transport_error(exc, submitted) from exc
        finally:
            response.close()
        reply = _Reply(status, headers, bytes(body))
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

    def _call_id(self, reply: _Reply) -> str:
        return self._safe(reply.headers.get("x-litellm-call-id") or "unknown", limit=128)

    # --- prices -----------------------------------------------------------

    def price(self, kind: str, model: str | None = None) -> dict[str, Any]:
        """Select the model of this kind and read its current public prices.

        One request, without a credential: the same document names the model and its
        prices, so the ID and the price shown to the user always belong together.
        """

        if kind not in KIND_MODES:
            raise UsageError("kind must be video, image or decision")
        request = self._request(PRICING_PATH, authenticated=False)
        reply = self._exchange(request)
        document = self._json_object(reply)
        selected, source, ignored = select_model(document, kind, model, request.full_url)
        prices = _price_entries(document, selected)
        return {
            "ok": True,
            "operation": "price",
            "http_status": reply.status,
            "kind": kind,
            "model": selected,
            # `catalog`: the one public model of this kind. `argument`: given with --model.
            "model_source": source,
            "price_list": request.full_url,
            # Entries of the list that could not be read and were left out.
            "catalog_entries_ignored": ignored,
            "listed": bool(prices),
            "currency": self._safe(document.get("currency", "unknown"), limit=16),
            "prices": prices,
            "usd_per_second": _unit_price(
                prices, "output_cost_per_video_per_second", "output_cost_per_second"
            ),
            "usd_per_image": _unit_price(prices, "output_cost_per_image"),
            "usd_per_input_token": _unit_price(prices, "input_cost_per_token"),
        }

    def _approved_model(
        self, kind: str, model: str | None, approved_model: str | None
    ) -> dict[str, Any]:
        """The model a charged request may use, from one keyless read of the price list.

        A model resolved from the list is used only when the caller passes the same ID
        back as approved: a charged request never names a model the user was not shown.
        """

        return self._require_shown(self.price(kind, model), model, approved_model)

    @staticmethod
    def _require_shown(
        price: dict[str, Any], model: str | None, approved_model: str | None
    ) -> dict[str, Any]:
        if model is not None and approved_model is not None and approved_model != model:
            raise UsageError("--model and --approved-model name different models; nothing was sent")
        if model is None and approved_model != price["model"]:
            raise ApprovalError(
                f"this request would use model {price['model']}; show it to the user and pass "
                f"--approved-model {price['model']} once they agree. Nothing was sent"
            )
        if not price["listed"]:
            # The user cannot have been told what this costs.
            raise UsageError(
                f"model {price['model']} has no price in the public price list at "
                f"{price['price_list']}, so its cost cannot be shown; nothing was sent. "
                "Use a model that list prices"
            )
        return price

    def video_quote(self, seconds: float, model: str | None = None) -> dict[str, Any]:
        duration = _valid_seconds(seconds)
        price = self.price("video", model)
        unit = price["usd_per_second"]
        return {
            **price,
            "operation": "video-quote",
            "seconds": duration,
            "estimated_cost_usd": None if unit is None else _usd(unit * duration),
            "submitted": False,
        }

    # --- video ------------------------------------------------------------

    def _video_result(self, operation: str, reply: _Reply) -> dict[str, Any]:
        value = self._json_object(reply)
        if value.get("object") != "video" or not isinstance(value.get("status"), str):
            raise ResponseError("video response must be an object:video with a status")
        return self._video_fields(operation, reply, value)

    def _video_fields(self, operation: str, reply: _Reply, value: dict[str, Any]) -> dict[str, Any]:
        error = value.get("error")
        if isinstance(error, dict):
            error = {"message": self._safe(error.get("message") or "video job failed")}
        elif error is not None:
            error = {"message": self._safe(error)}
        usage = value.get("usage") if isinstance(value.get("usage"), dict) else {}
        try:
            video_id = _valid_video_id(value.get("id"))
        except UsageError as exc:
            raise ResponseError("video response id is not usable") from exc
        return {
            "ok": value["status"] != "failed",
            "operation": operation,
            "http_status": reply.status,
            "call_id": self._call_id(reply),
            "video_id": video_id,
            "status": self._safe(value["status"], limit=64),
            "progress": _number(value.get("progress")),
            "seconds": self._safe(value["seconds"], limit=32) if value.get("seconds") else None,
            "size": self._safe(value["size"], limit=32) if value.get("size") else None,
            "created_at": _count(value.get("created_at")),
            "completed_at": _count(value.get("completed_at")),
            "expires_at": _count(value.get("expires_at")),
            "duration_seconds": _number(usage.get("duration_seconds")),
            "error": error,
        }

    def video_create(
        self,
        prompt: str,
        seconds: float,
        *,
        approved_cost_usd: float | None = None,
        approve_unpublished_price: bool = False,
        references: Sequence[Upload] = (),
        size: str | None = None,
        aspect_ratio: str | None = None,
        model: str | None = None,
        approved_model: str | None = None,
    ) -> dict[str, Any]:
        text = _valid_prompt(prompt)
        duration = _valid_seconds(seconds)
        if size is not None and _SIZE.fullmatch(size) is None:
            raise UsageError("size must look like WIDTHxHEIGHT")
        if aspect_ratio is None and not references:
            # Without it the service accepts and charges the job, then rejects it.
            raise UsageError("text-to-video needs an explicit --aspect-ratio such as 16:9 or 1:1")
        if aspect_ratio is not None and _ASPECT_RATIO.fullmatch(aspect_ratio) is None:
            raise UsageError("aspect ratio must look like 16:9")
        quote = self._require_shown(self.video_quote(duration, model), model, approved_model)
        estimate = quote["estimated_cost_usd"]
        if estimate is None:
            if not approve_unpublished_price:
                raise ApprovalError(
                    "no single per-second price is published for this model; the user must "
                    "accept an unknown cost with --approve-unpublished-price"
                )
        elif approved_cost_usd is None or abs(approved_cost_usd - estimate) > 5e-7:
            raise ApprovalError(
                f"the user must approve the current estimate of {estimate:.6f} USD "
                "with --approved-cost-usd; nothing was submitted"
            )
        fields = [("model", quote["model"]), ("prompt", text), ("seconds", f"{duration:g}")]
        if size is not None:
            fields.append(("size", size))
        if aspect_ratio is not None:
            fields.append(("aspect_ratio", aspect_ratio))
        body, content_type = encode_multipart(
            fields, [(REFERENCE_FIELD, upload) for upload in references]
        )
        reply = self._exchange(
            self._request("/videos", method="POST", body=body, content_type=content_type)
        )
        result = self._video_result("video-create", reply)
        self._created_video_ids.add(result["video_id"])
        result.update(
            {
                "submitted": True,
                "model": quote["model"],
                "model_source": quote["model_source"],
                "requested_seconds": duration,
                "estimated_cost_usd": estimate,
                "reference_count": len(references),
            }
        )
        return result

    def video_status(self, video_id: str) -> dict[str, Any]:
        path = "/videos/" + urllib.parse.quote(_valid_video_id(video_id), safe="")
        try:
            reply = self._exchange(self._request(path))
        except ClientError as error:
            if error.category != "invalid_request":
                raise
            if video_id in self._created_video_ids:
                # This client created the job and the ID is the service's own, so a
                # rejected status request is the job's rejection, not a mistyped ID.
                return self._rejected_job(video_id, error.http_status, error.message)
            # For an ID supplied from outside, a rejected request cannot be told apart
            # from a mistyped or truncated ID. Never call that a charged failure.
            raise ClientError(
                "invalid_request",
                f"{error.message}; the status request was rejected: check that the video ID "
                "is exact and complete before anything else. This request charged nothing "
                "and does not show that the job failed",
                http_status=error.http_status,
            ) from error
        value = self._json_object(reply)
        if "status" not in value and value.get("error"):
            # A successful reply that carries the job's own error in place of the job:
            # the service resolved the ID and reports that it rejected the job.
            detail = value["error"]
            message = detail.get("message") if isinstance(detail, dict) else detail
            return self._rejected_job(video_id, reply.status, message or "video job failed")
        return self._video_result("video-status", reply)

    def _rejected_job(self, video_id: str, status: int | None, message: Any) -> dict[str, Any]:
        return {
            "ok": False,
            "operation": "video-status",
            "http_status": status,
            "video_id": video_id,
            "status": "failed",
            "rejected_after_acceptance": True,
            "error": {"message": self._safe(message)},
        }

    def video_wait(self, video_id: str, *, interval: float, max_wait: float) -> dict[str, Any]:
        if not (math.isfinite(interval) and math.isfinite(max_wait) and interval >= 5 <= max_wait):
            raise UsageError("interval and max wait must be at least 5 seconds")
        started = self._clock()
        polls = 0
        while True:
            result = self.video_status(video_id)
            polls += 1
            done = result["status"] in {"completed", "failed"}
            if done or self._clock() - started + interval > max_wait:
                result.update({"operation": "video-wait", "polls": polls, "timed_out": not done})
                result["ok"] = result["status"] == "completed"
                return result
            self._sleep(interval)

    def video_download(self, video_id: str, output: str, *, max_bytes: int) -> dict[str, Any]:
        path = "/videos/" + urllib.parse.quote(_valid_video_id(video_id), safe="") + "/content"
        response, status, headers = self._open(self._request(path, accept="*/*"))
        try:
            if not 200 <= status <= 299:
                raise self._error_from_reply(_Reply(status, headers, response.read(MAX_JSON_BYTES)))
            head = bytearray()

            def chunks():
                while chunk := response.read(READ_BYTES):
                    if len(head) < 12:
                        head.extend(chunk[: 12 - len(head)])
                    yield chunk

            written, digest = _write_new_file(output, chunks(), max_bytes)
        except (TimeoutError, urllib.error.URLError, OSError) as exc:
            raise self._transport_error(exc, False) from exc
        finally:
            response.close()
        if not written:
            os.unlink(output)
            raise ResponseError("video content was empty", http_status=status)
        return {
            "ok": True,
            "operation": "video-download",
            "http_status": status,
            "video_id": video_id,
            "bytes": written,
            "sha256": digest,
            "content_type": self._safe(headers.get("content-type", "unknown"), limit=96),
            "looks_like_mp4": bytes(head[4:8]) == b"ftyp",
        }

    # --- images -----------------------------------------------------------

    def _image_result(
        self,
        operation: str,
        reply: _Reply,
        output_dir: str,
        prefix: str,
        count: int,
        selected: dict[str, Any],
    ) -> dict[str, Any]:
        value = self._json_object(reply)
        data = value.get("data")
        if not isinstance(data, list) or not data:
            raise ResponseError("image response must contain nonempty data[]")
        # Only the names of the requested images were checked before the request was sent,
        # so an image beyond the requested count is never written.
        skipped = max(0, len(data) - count)
        decoded = []
        for item in data[:count]:
            encoded = item.get("b64_json") if isinstance(item, dict) else None
            if not isinstance(encoded, str) or not encoded:
                raise ResponseError("every image must be returned as b64_json")
            try:
                content = base64.b64decode(encoded, validate=True)
            except (binascii.Error, ValueError) as exc:
                raise ResponseError("image b64_json is not valid base64") from exc
            kind = next((name for magic, name in _IMAGE_MAGIC if content.startswith(magic)), None)
            if kind is None:
                raise ResponseError("decoded image is neither PNG nor JPEG")
            decoded.append((content, kind))
        images = []
        for index, (content, kind) in enumerate(decoded):
            path = os.path.join(output_dir, f"{prefix}-{index}.{kind}")
            written, digest = _write_new_file(path, [content], len(content))
            images.append({"path": path, "format": kind, "bytes": written, "sha256": digest})
        usage = value.get("usage") if isinstance(value.get("usage"), dict) else {}
        return {
            "ok": True,
            "operation": operation,
            "http_status": reply.status,
            "call_id": self._call_id(reply),
            "model": selected["model"],
            "model_source": selected["model_source"],
            "response_bytes": len(reply.body),
            "image_count": len(images),
            "images": images,
            "extra_images_skipped": skipped,
            "usage": {key: _count(usage.get(key)) for key in ("input_tokens", "output_tokens")},
        }

    @staticmethod
    def _image_arguments(
        prompt: str, count: int, size: str | None, output_dir: str, prefix: str, approved: bool
    ) -> str:
        text = _valid_prompt(prompt)
        if isinstance(count, bool) or not isinstance(count, int) or not 1 <= count <= 8:
            raise UsageError("image count must be between 1 and 8 in this helper")
        if size is not None and _SIZE.fullmatch(size) is None:
            raise UsageError("size must look like WIDTHxHEIGHT")
        if not os.path.isdir(output_dir):
            raise UsageError("output directory must already exist")
        # The extension is known only after decoding, so every name the client could
        # write must be free before the billable request is sent.
        for index in range(count):
            for kind in _OUTPUT_KINDS:
                if os.path.lexists(os.path.join(output_dir, f"{prefix}-{index}.{kind}")):
                    raise UsageError(
                        f"{prefix}-{index}.{kind} already exists in the output directory; "
                        "nothing was sent. Use an empty directory or another --prefix"
                    )
        if not approved:
            raise ApprovalError("a billable image request needs --approve-billable from the user")
        return text

    def image_generate(
        self,
        prompt: str,
        output_dir: str,
        *,
        approve_billable: bool = False,
        count: int = 1,
        size: str | None = None,
        prefix: str = "image",
        max_response_bytes: int = MAX_IMAGE_RESPONSE_BYTES,
        model: str | None = None,
        approved_model: str | None = None,
    ) -> dict[str, Any]:
        text = self._image_arguments(prompt, count, size, output_dir, prefix, approve_billable)
        selected = self._approved_model("image", model, approved_model)
        payload: dict[str, Any] = {"model": selected["model"], "prompt": text, "n": count}
        if size is not None:
            payload["size"] = size
        request = self._request("/images/generations", method="POST", payload=payload)
        reply = self._exchange(request, max_response_bytes)
        return self._image_result("image-generate", reply, output_dir, prefix, count, selected)

    def image_edit(
        self,
        prompt: str,
        images: Sequence[Upload],
        output_dir: str,
        *,
        approve_billable: bool = False,
        count: int = 1,
        size: str | None = None,
        prefix: str = "edit",
        max_response_bytes: int = MAX_IMAGE_RESPONSE_BYTES,
        model: str | None = None,
        approved_model: str | None = None,
    ) -> dict[str, Any]:
        text = self._image_arguments(prompt, count, size, output_dir, prefix, approve_billable)
        if not images:
            raise UsageError("an edit needs at least one input image")
        selected = self._approved_model("image", model, approved_model)
        fields = [("model", selected["model"]), ("prompt", text), ("n", str(count))]
        if size is not None:
            fields.append(("size", size))
        body, content_type = encode_multipart(fields, [("image", upload) for upload in images])
        request = self._request(
            "/images/edits", method="POST", body=body, content_type=content_type
        )
        reply = self._exchange(request, max_response_bytes)
        return self._image_result("image-edit", reply, output_dir, prefix, count, selected)

    # --- decisions --------------------------------------------------------

    def decide(
        self,
        route: str,
        body: Any,
        *,
        approve_billable: bool = False,
        model: str | None = None,
        approved_model: str | None = None,
    ) -> dict[str, Any]:
        checked = decision_payload(route, body)
        if not approve_billable:
            raise ApprovalError(
                "a billable decision request needs --approve-billable from the user"
            )
        written = checked.get("model")
        if written is not None and model is not None and written != model:
            raise UsageError("the request file and --model name different models; nothing was sent")
        explicit = model if model is not None else written
        selected = self._approved_model("decision", explicit, approved_model)
        payload = {**checked, "model": selected["model"]}
        reply = self._exchange(self._request(f"/{route}", method="POST", payload=payload))
        value = self._json_object(reply)
        answers = value.get("answers")
        expected = dict if route == "systemone" else list
        if not isinstance(answers, expected) or not answers:
            raise ResponseError(f"{route} response must contain nonempty answers")
        usage = value.get("usage") if isinstance(value.get("usage"), dict) else {}
        # Only the coverage marker is read from provenance; nothing else is reported.
        provenance = value.get("provenance")
        coverage = provenance.get("coverage") if isinstance(provenance, dict) else None
        result = {
            "ok": True,
            "operation": "decide",
            "route": route,
            "http_status": reply.status,
            "call_id": self._call_id(reply),
            "model": selected["model"],
            "model_source": selected["model_source"],
            # The service's own name for the model; it need not equal the requested ID.
            "response_model": (
                self._safe(value["model"], limit=128) if value.get("model") else None
            ),
            "question_count": len(payload["questions"]),
            "answer_count": len(answers),
            "answers": answers,
            "usage": {key: _count(usage.get(key)) for key in ("input_tokens", "output_tokens")},
            "coverage": self._safe(coverage, limit=64) if isinstance(coverage, str) else None,
        }
        result["partial_coverage"] = result["coverage"] == "partial"
        return result


def _valid_seconds(value: Any) -> float:
    number = _number(value)
    if number is None or number < MIN_VIDEO_SECONDS:
        raise UsageError(f"seconds must be a number of at least {MIN_VIDEO_SECONDS:g}")
    return float(number)


def _has_image_part(value: Any) -> bool:
    if isinstance(value, dict):
        return value.get("type") == "input_image" or any(map(_has_image_part, value.values()))
    return isinstance(value, list) and any(map(_has_image_part, value))


def decision_payload(route: str, body: Any) -> dict[str, Any]:
    """Validate a text-only decision request. The caller sets the model."""

    if route not in {"systemone", "decisions"}:
        raise UsageError("route must be systemone or decisions")
    if not isinstance(body, dict):
        raise UsageError("decision request must be a JSON object")
    if any(body.get(field) for field in REFUSED_DECISION_FIELDS):
        raise UsageError("this decision model is text only; remove images, assets, audio, videos")
    if body.get("stream"):
        # A streamed reply is charged but is not the JSON object this client reads.
        raise UsageError("decision requests are not streamed; remove stream or set it to false")
    if body.get("model") is not None:
        _valid_model_id(body["model"], UsageError)
    subject, wanted, kinds = (
        ("state", dict, {"noul", "choice", "score"})
        if route == "systemone"
        else ("input", list, {"predicate", "choice", "score"})
    )
    # Only the documented keys are sent. The routes also take media fields, refused above
    # because this client is text only, and the decisions route takes prompt-cache fields,
    # refused here because this client does not account for their effect on a paid request.
    unknown = sorted(
        str(key) for key in body if key not in {subject, "questions", "model", "stream"}
    )
    if unknown:
        listed = ", ".join(_single_line(key, limit=48) for key in unknown[:8])
        raise UsageError(
            f"{route} request takes only {subject}, questions and model; remove: {listed}"
        )
    if body.get(subject) in (None, "", [], {}):
        raise UsageError(f"{route} request needs a nonempty {subject}")
    if _has_image_part(body.get(subject)):
        raise UsageError("this decision model is text only; remove input_image parts")
    questions = body.get("questions")
    if not isinstance(questions, wanted) or not questions:
        shape = "an object of named questions" if wanted is dict else "a list of questions"
        raise UsageError(f"{route} questions must be {shape}")
    for question in questions.values() if isinstance(questions, dict) else questions:
        if not isinstance(question, dict) or question.get("type") not in kinds:
            raise UsageError(f"{route} question types are: {', '.join(sorted(kinds))}")
    # `stream` is not a field of either route: a false value is accepted and left out.
    return {
        key: value
        for key, value in body.items()
        if key != "stream" and not (key == "model" and value is None)
    }


class _ArgumentParser(argparse.ArgumentParser):
    def error(self, message):
        raise UsageError("invalid arguments; use --help for the supported client commands")


def _add_model_options(command: argparse.ArgumentParser) -> None:
    command.add_argument("--model", help="exact model ID chosen by the user")
    command.add_argument(
        "--approved-model",
        help="the model ID the price step printed, once the user agreed to it",
    )


def _parser() -> argparse.ArgumentParser:
    parser = _ArgumentParser(description=__doc__)
    parser.add_argument("--base-url", default=None, help="controlled API base URL")
    parser.add_argument(
        "--allow-custom-base",
        action="store_true",
        help="explicitly allow a controlled loopback development base",
    )
    parser.add_argument(
        "--timeout",
        type=float,
        default=DEFAULT_TIMEOUT,
        help=f"request timeout in seconds (maximum {MAX_TIMEOUT:g})",
    )
    commands = parser.add_subparsers(dest="command", required=True)

    price = commands.add_parser("price", help="read current public prices; no key is sent")
    price.add_argument("--kind", required=True, choices=("video", "image", "decision"))
    price.add_argument("--model", help="exact model ID; default: the one public model of the kind")

    quote = commands.add_parser("video-quote", help="estimate a video's cost; nothing is submitted")
    quote.add_argument("--seconds", required=True, type=float)
    quote.add_argument("--model", help="exact model ID; default: the one public video model")

    create = commands.add_parser("video-create", help="submit one approved video job")
    create.add_argument("--prompt", required=True)
    create.add_argument("--seconds", required=True, type=float)
    create.add_argument("--approved-cost-usd", type=float)
    create.add_argument("--approve-unpublished-price", action="store_true")
    create.add_argument("--reference", action="append", default=[], help="local image file")
    create.add_argument("--size", help="WIDTHxHEIGHT")
    create.add_argument("--aspect-ratio")
    _add_model_options(create)

    status = commands.add_parser("video-status", help="read one job's state")
    status.add_argument("--id", required=True)

    wait = commands.add_parser("video-wait", help="poll one job until it ends or time runs out")
    wait.add_argument("--id", required=True)
    wait.add_argument("--interval", type=float, default=15.0)
    wait.add_argument("--max-wait", type=float, default=1800.0)

    download = commands.add_parser("video-download", help="save a completed video to a new file")
    download.add_argument("--id", required=True)
    download.add_argument("--output", required=True)
    download.add_argument("--max-bytes", type=int, default=MAX_DOWNLOAD_BYTES)

    for name in ("image-generate", "image-edit"):
        image = commands.add_parser(name, help="one approved image request")
        image.add_argument("--prompt", required=True)
        image.add_argument("--output-dir", required=True)
        image.add_argument("--approve-billable", action="store_true")
        image.add_argument("--count", type=int, default=1)
        image.add_argument("--size", help="WIDTHxHEIGHT")
        image.add_argument("--prefix", default="image" if name == "image-generate" else "edit")
        image.add_argument("--max-response-bytes", type=int, default=MAX_IMAGE_RESPONSE_BYTES)
        _add_model_options(image)
        if name == "image-edit":
            image.add_argument("--image", action="append", default=[], help="local image file")

    decide = commands.add_parser("decide", help="one approved text-only decision request")
    decide.add_argument("--route", required=True, choices=("systemone", "decisions"))
    decide.add_argument("--request-file", required=True, help="local JSON request body")
    decide.add_argument("--approve-billable", action="store_true")
    _add_model_options(decide)
    return parser


def _run(client: GenerationClient, arguments: argparse.Namespace) -> dict[str, Any]:
    command = arguments.command
    if command == "price":
        return client.price(arguments.kind, arguments.model)
    if command == "video-quote":
        return client.video_quote(arguments.seconds, arguments.model)
    if command == "video-create":
        return client.video_create(
            arguments.prompt,
            arguments.seconds,
            approved_cost_usd=arguments.approved_cost_usd,
            approve_unpublished_price=arguments.approve_unpublished_price,
            references=load_uploads(arguments.reference),
            size=arguments.size,
            aspect_ratio=arguments.aspect_ratio,
            model=arguments.model,
            approved_model=arguments.approved_model,
        )
    if command == "video-status":
        return client.video_status(arguments.id)
    if command == "video-wait":
        return client.video_wait(
            arguments.id, interval=arguments.interval, max_wait=arguments.max_wait
        )
    if command == "video-download":
        if arguments.max_bytes < 1:
            raise UsageError("max bytes must be positive")
        return client.video_download(arguments.id, arguments.output, max_bytes=arguments.max_bytes)
    if command in {"image-generate", "image-edit"}:
        if not re.fullmatch(r"[A-Za-z0-9_-]{1,64}", arguments.prefix):
            raise UsageError("prefix must be 1 to 64 letters, digits, hyphens or underscores")
        if arguments.max_response_bytes < 1:
            raise UsageError("max response bytes must be positive")
        options = {
            "approve_billable": arguments.approve_billable,
            "count": arguments.count,
            "size": arguments.size,
            "prefix": arguments.prefix,
            "max_response_bytes": arguments.max_response_bytes,
            "model": arguments.model,
            "approved_model": arguments.approved_model,
        }
        if command == "image-generate":
            return client.image_generate(arguments.prompt, arguments.output_dir, **options)
        return client.image_edit(
            arguments.prompt, load_uploads(arguments.image), arguments.output_dir, **options
        )
    raw = _read_bounded_file(arguments.request_file, MAX_REQUEST_FILE_BYTES, "request file")
    try:
        body = _strict_json_loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, ValueError) as exc:
        raise UsageError("request file must be strict UTF-8 JSON") from exc
    return client.decide(
        arguments.route,
        body,
        approve_billable=arguments.approve_billable,
        model=arguments.model,
        approved_model=arguments.approved_model,
    )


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

    def write(value: Any) -> None:
        rendered = json.dumps(value, ensure_ascii=True, allow_nan=False, separators=(",", ":"))
        print(rendered, file=output)

    try:
        arguments = _parser().parse_args(argv)
        operation = arguments.command
        client = GenerationClient(
            _setting(environ, "KUBETEE_API_KEY"),
            base_url=arguments.base_url or _setting(environ, "KUBETEE_BASE_URL", DEFAULT_BASE_URL),
            allow_custom_base=arguments.allow_custom_base,
            transport=transport,
            timeout=arguments.timeout,
        )
        result = _run(client, arguments)
        write(result)
        return 0 if result.get("ok", True) else 1
    except (UsageError, ConfigError, ApprovalError) as error:
        write({"ok": False, "operation": operation, "error": error.as_dict()})
        return 2
    except ClientError as error:
        write({"ok": False, "operation": operation, "error": error.as_dict()})
        return 1
    except Exception:  # noqa: BLE001 -- the public CLI must redact unexpected exception details.
        error = ClientError("internal", "client operation failed without a retry")
        write({"ok": False, "operation": operation, "error": error.as_dict()})
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
