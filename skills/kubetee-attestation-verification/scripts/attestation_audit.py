"""Collect and structurally guard bounded PUBLIC KubeTEE AMD SEV-SNP evidence.

The input guard and report-coverage checker do not perform cryptographic
attestation. Only the separately built Rust verifier can produce an
attestation verdict.
"""

from __future__ import annotations

import argparse
import errno
import hashlib
import http.client
import json
import math
import os
import re
import socket
import ssl
import stat
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Callable
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

PROTOCOL = "kubetee.attestation.v2"
SNP_SCHEMA = "kubetee.snp-evidence/1"
SNP_RUNTIME = "kata-qemu-snp-runtime-rs"
EVIDENCE_URL = "https://llm.kubetee.ai/v1/attestation?nonce={nonce}"
REFERENCE_URL = "https://kubetee.ai/.well-known/tee-measurements.json"
REGISTRY_URL = "https://kubetee.ai/.well-known/tee-measurements-registry.json"
PUBLIC_MAX_BYTES = 4 * 1024 * 1024
TLS_LEAF_MAX_BYTES = 1024 * 1024
STATE_MAX_BYTES = 256 * 1024
STATE_NONCE_CAP = 32
STATE_SCHEMA = "kubetee.public-snp-state/1"
STATE_LOCK_TIMEOUT_SECONDS = 10.0
STATE_LOCK_POLL_SECONDS = 0.05
# u64 revisions need at most 20 digits. The larger token allowance retains
# finite generic JSON numbers while bounding conversion well below Python's
# integer-digit failure threshold; numeric *values* are validated separately.
JSON_NUMERIC_MAX_CHARS = 128
TIMEOUT_SECONDS = 20
NONCE_RE = re.compile(r"[0-9a-f]{64}\Z")
RFC3339_RE = re.compile(
    r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}"
    r"(?:\.[0-9]+)?(?:Z|[+-][0-9]{2}:[0-9]{2})\Z"
)
KEYSET_DIGEST_RE = re.compile(r"keyset_digest sha256:[0-9a-f]{64}\Z")
SNP_IDENTITY_PASS_RE = re.compile(
    r"PASS snp-machine-identity chip_id allowlisted chip_id=[0-9a-f]{128}\Z"
)
PRESENT_EAR_PASS_RE = re.compile(
    r"PASS trustee-ear ES256 pinned-jwks issuer\+profile\+time\+AR4SI "
    r"submodules=[1-9][0-9]*\+SNP-chip-id\+launch-measurement\Z"
)
TLS_KEY_CUSTODY_PASS = "PASS tls-key-custody the connection key is the quote-bound per-boot key"
REQUIRED_CHECKS = frozenset(
    {
        "protocol-label",
        "amd-chain",
        "request-binding",
        "deployment-config",
        "reference-signature",
        "reference-measurement",
        "snp-machine-identity",
        "registry-anti-rollback",
        "key-possession",
        "tls-key-custody",
    }
)
ABSENT_EAR = "SKIP trustee-ear optional appraisal absent"
SNP_ONLY_REGISTRY_SKIP = "SKIP registry-match (no TDX backend relay in this SNP envelope)"


class AuditError(Exception):
    """An input, transport, structural guard, or coverage failure."""


def fresh_nonce() -> str:
    """Return a cryptographically random fresh request nonce, without a credential."""

    # token_hex uses the operating system CSPRNG through the secrets module.
    import secrets

    return secrets.token_hex(32)


def _require_nonce(nonce: str, label: str = "nonce") -> None:
    if not isinstance(nonce, str) or NONCE_RE.fullmatch(nonce) is None:
        raise AuditError(f"{label} must be exactly 64 lowercase hexadecimal characters")


class NoRedirect(urllib.request.HTTPRedirectHandler):
    """Turn every HTTP redirect into an error instead of following it."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None

    def _reject_redirect(self, req, fp, code, msg, headers):
        raise urllib.error.HTTPError(req.full_url, code, "redirect refused", headers, fp)

    http_error_301 = _reject_redirect
    http_error_302 = _reject_redirect
    http_error_303 = _reject_redirect
    http_error_307 = _reject_redirect
    http_error_308 = _reject_redirect


def build_tls_context() -> ssl.SSLContext:
    """Build the validated public TLS 1.3-only context used by both fetch paths."""

    if not ssl.HAS_TLSv1_3:
        raise AuditError("Python's OpenSSL runtime does not support TLS 1.3")
    context = ssl.create_default_context()
    context.minimum_version = ssl.TLSVersion.TLSv1_3
    context.maximum_version = ssl.TLSVersion.TLSv1_3
    context.check_hostname = True
    context.verify_mode = ssl.CERT_REQUIRED
    return context


class Deadline:
    """One monotonic budget shared by every public capture network segment."""

    def __init__(self, seconds: float = TIMEOUT_SECONDS, *, clock=time.monotonic) -> None:
        if isinstance(seconds, bool):
            raise AuditError("overall deadline must be positive and finite")
        try:
            duration = float(seconds)
        except (TypeError, ValueError) as exc:
            raise AuditError("overall deadline must be positive and finite") from exc
        self._clock = clock
        self._end = float(clock()) + duration
        if duration <= 0 or not math.isfinite(self._end):
            raise AuditError("overall deadline must be positive and finite")

    def remaining(self) -> float:
        remaining = self._end - float(self._clock())
        if remaining <= 0 or not math.isfinite(remaining):
            raise AuditError("overall capture deadline expired")
        return remaining


def _set_response_timeout(response: Any, seconds: float) -> None:
    """Set the real urllib response socket timeout before each trickle read."""

    candidates = [response]
    seen: set[int] = set()
    while candidates:
        current = candidates.pop()
        if id(current) in seen:
            continue
        seen.add(id(current))
        sock = getattr(current, "_sock", None)
        if sock is not None:
            sock.settimeout(seconds)
            return
        attributes = getattr(current, "__dict__", {})
        if isinstance(attributes, dict):
            for attribute in ("fp", "raw", "response", "_response"):
                nested = attributes.get(attribute)
                if nested is not None:
                    candidates.append(nested)


class HttpFetcher:
    """Fetch bounded untouched bytes over validated HTTPS without redirects."""

    def __init__(self, opener: Any | None = None, *, clock=time.monotonic) -> None:
        self._clock = clock
        self._opener = opener or urllib.request.build_opener(
            NoRedirect(),
            urllib.request.HTTPSHandler(context=build_tls_context()),
        )

    def fetch(
        self,
        url: str,
        *,
        max_bytes: int = PUBLIC_MAX_BYTES,
        timeout: float = TIMEOUT_SECONDS,
        deadline: Deadline | None = None,
    ) -> bytes:
        parsed = urllib.parse.urlsplit(url)
        if (
            parsed.scheme != "https"
            or not parsed.hostname
            or parsed.username is not None
            or parsed.password is not None
            or parsed.fragment
        ):
            raise AuditError("public evidence transport requires a clean absolute HTTPS URL")
        if not isinstance(max_bytes, int) or isinstance(max_bytes, bool) or max_bytes < 1:
            raise AuditError("byte limit must be a positive integer")
        request = urllib.request.Request(
            url,
            method="GET",
            headers={
                "Accept": "application/json, application/octet-stream",
                "User-Agent": "kubetee-public-snp-audit/1",
            },
        )
        budget = deadline or Deadline(timeout, clock=self._clock)
        opening_timeout = timeout if deadline is None else budget.remaining()
        try:
            response = self._opener.open(request, timeout=opening_timeout)
            with response:
                _set_response_timeout(response, budget.remaining())
                if response.status != 200:
                    raise AuditError(f"public endpoint returned HTTP {response.status}")
                if response.geturl() != url:
                    raise AuditError("public endpoint changed URL; redirects are not accepted")
                content_length = response.headers.get("Content-Length")
                if content_length is not None:
                    try:
                        declared = int(content_length, 10)
                    except ValueError as exc:
                        raise AuditError(
                            "public endpoint returned an invalid Content-Length"
                        ) from exc
                    if declared < 0 or declared > max_bytes:
                        raise AuditError(f"public response exceeds the {max_bytes}-byte limit")
                chunks: list[bytes] = []
                total = 0
                while True:
                    # Check the shared budget and set the real socket before every trickle read.
                    _set_response_timeout(response, budget.remaining())
                    # Read at most one byte beyond the remaining allowance to detect overflow.
                    chunk = response.read(min(65536, max_bytes - total + 1))
                    if not chunk:
                        break
                    chunks.append(chunk)
                    total += len(chunk)
                    if total > max_bytes:
                        raise AuditError(f"public response exceeds the {max_bytes}-byte limit")
                body = b"".join(chunks)
            budget.remaining()
            return body
        except AuditError:
            raise
        except urllib.error.HTTPError as exc:
            raise AuditError(
                f"public endpoint returned HTTP {exc.code}; redirects are not followed"
            ) from exc
        except (urllib.error.URLError, TimeoutError, OSError, ssl.SSLError) as exc:
            raise AuditError(f"validated HTTPS fetch failed: {type(exc).__name__}") from exc


def _evidence_request(nonce: str) -> tuple[str, int, bytes]:
    """Return host, port and exact GET bytes for the fixed public evidence URL."""

    parsed = urllib.parse.urlsplit(EVIDENCE_URL.format(nonce=nonce))
    host = parsed.hostname or ""
    target = f"{parsed.path}?{parsed.query}"
    request = (
        f"GET {target} HTTP/1.1\r\n"
        f"Host: {host}\r\n"
        "Accept: application/json, application/octet-stream\r\n"
        "Accept-Encoding: identity\r\n"
        "User-Agent: kubetee-public-snp-audit/1\r\n"
        "Connection: close\r\n"
        "\r\n"
    ).encode("ascii")
    return host, parsed.port or 443, request


def fetch_evidence_with_leaf(
    nonce: str,
    *,
    deadline: Deadline,
    max_bytes: int = PUBLIC_MAX_BYTES,
    leaf_max_bytes: int = TLS_LEAF_MAX_BYTES,
    context: ssl.SSLContext | None = None,
    connection_factory: Callable[..., Any] | None = None,
) -> tuple[bytes, bytes]:
    """GET the evidence and read the server's TLS leaf on ONE validated TLS 1.3 connection.

    The gateway can serve each connection from a different attested guest with
    its own TLS key, so only the leaf of the connection that carried the
    evidence can be compared with that evidence's quote-bound key.
    """

    _require_nonce(nonce)
    host, port, request = _evidence_request(nonce)
    tls_context = context or build_tls_context()
    connect = connection_factory or socket.create_connection
    raw_socket: Any = None
    try:
        raw_socket = connect((host, port), timeout=deadline.remaining())
        raw_socket.settimeout(deadline.remaining())
        with tls_context.wrap_socket(raw_socket, server_hostname=host) as tls_socket:
            tls_socket.settimeout(deadline.remaining())
            if tls_socket.version() != "TLSv1.3":
                raise AuditError("public TLS connection did not negotiate TLS 1.3")
            leaf = tls_socket.getpeercert(binary_form=True)
            if not isinstance(leaf, bytes) or not leaf or len(leaf) > leaf_max_bytes:
                raise AuditError("TLS leaf is missing, malformed, or exceeds its byte limit")
            tls_socket.settimeout(deadline.remaining())
            tls_socket.sendall(request)
            chunks: list[bytes] = []
            response = http.client.HTTPResponse(tls_socket, method="GET")
            try:
                tls_socket.settimeout(deadline.remaining())
                response.begin()
                if response.status != 200:
                    raise AuditError(
                        f"public endpoint returned HTTP {response.status}; "
                        "redirects are not followed"
                    )
                content_length = response.getheader("Content-Length")
                if content_length is not None:
                    try:
                        declared = int(content_length, 10)
                    except ValueError as exc:
                        raise AuditError(
                            "public endpoint returned an invalid Content-Length"
                        ) from exc
                    if declared < 0 or declared > max_bytes:
                        raise AuditError(f"public response exceeds the {max_bytes}-byte limit")
                total = 0
                while True:
                    # Check the shared budget before every trickle read.
                    tls_socket.settimeout(deadline.remaining())
                    chunk = response.read(min(65536, max_bytes - total + 1))
                    if not chunk:
                        break
                    chunks.append(chunk)
                    total += len(chunk)
                    if total > max_bytes:
                        raise AuditError(f"public response exceeds the {max_bytes}-byte limit")
            finally:
                response.close()
        deadline.remaining()
        return b"".join(chunks), leaf
    except AuditError:
        raise
        # Certificate/hostname failures intentionally have no insecure fallback.
    except (http.client.HTTPException, TimeoutError, OSError, ssl.SSLError) as exc:
        raise AuditError(
            f"validated same-connection evidence capture failed: {type(exc).__name__}"
        ) from exc
    finally:
        close = getattr(raw_socket, "close", None)
        if close is not None:
            close()


def _json_object(text: str, label: str) -> dict[str, Any]:
    def unique_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        result: dict[str, Any] = {}
        for key, value in pairs:
            if key in result:
                raise AuditError(f"{label} contains duplicate JSON key {key!r}")
            result[key] = value
        return result

    def reject_constant(value: str) -> None:
        raise AuditError(f"{label} contains non-JSON numeric constant {value}")

    def check_representation(value: str) -> None:
        if len(value) > JSON_NUMERIC_MAX_CHARS:
            raise AuditError(
                f"{label} exceeds the {JSON_NUMERIC_MAX_CHARS}-character "
                "JSON numeric representation limit"
            )

    def parse_integer(value: str) -> int:
        check_representation(value)
        try:
            return int(value, 10)
        except ValueError as exc:
            raise AuditError(f"{label} contains an invalid JSON integer") from exc

    def parse_decimal(value: str) -> float:
        check_representation(value)
        try:
            number = float(value)
        except (ValueError, OverflowError) as exc:
            raise AuditError(f"{label} contains an invalid JSON decimal") from exc
        if not math.isfinite(number):
            raise AuditError(f"{label} contains a non-finite JSON number")
        return number

    try:
        document = json.loads(
            text,
            object_pairs_hook=unique_object,
            parse_int=parse_integer,
            parse_float=parse_decimal,
            parse_constant=reject_constant,
        )
    except AuditError:
        raise
    except (json.JSONDecodeError, UnicodeError) as exc:
        raise AuditError(f"{label} is not valid strict JSON: {exc}") from exc
    except (ValueError, OverflowError) as exc:
        raise AuditError(f"{label} contains an invalid JSON numeric value") from exc
    except RecursionError as exc:
        raise AuditError(f"{label} exceeds the strict JSON parser nesting capacity") from exc
    if not isinstance(document, dict):
        raise AuditError(f"{label} must be a JSON object")
    return document


def _read_bounded_text(path: str | Path, max_bytes: int, *, private: bool = False) -> str:
    """Read a regular file through anchored descriptors and prove no overflow."""

    if isinstance(max_bytes, bool) or not isinstance(max_bytes, int) or max_bytes < 1:
        raise AuditError("byte limit must be a positive integer")
    parent_name, leaf = _split_parent_leaf(path)
    parent_fd = -1
    descriptor = -1
    try:
        parent_fd = _open_directory(parent_name)
        if private:
            parent_info = os.fstat(parent_fd)
            if parent_info.st_uid != os.getuid() or parent_info.st_mode & 0o022:
                raise AuditError("private state parent must be owner-only writable")
        flags = os.O_RDONLY | os.O_NOFOLLOW | getattr(os, "O_NONBLOCK", 0)
        descriptor = os.open(leaf, flags, dir_fd=parent_fd)
        info = os.fstat(descriptor)
        if not stat.S_ISREG(info.st_mode):
            raise AuditError("input must be a regular file reached without symlinks")
        if private and (info.st_uid != os.getuid() or info.st_mode & 0o077):
            raise AuditError("private state file must be owner-only with mode 0600")
        if info.st_size > max_bytes:
            raise AuditError(f"input exceeds the {max_bytes}-byte limit")
        chunks: list[bytes] = []
        total = 0
        while True:
            chunk = os.read(descriptor, min(65536, max_bytes - total + 1))
            if not chunk:
                break
            total += len(chunk)
            if total > max_bytes:
                raise AuditError(f"input exceeds the {max_bytes}-byte limit")
            chunks.append(chunk)
        try:
            return b"".join(chunks).decode("utf-8", errors="strict")
        except UnicodeDecodeError as exc:
            raise AuditError("input is not valid UTF-8") from exc
    except AuditError:
        raise
    except OSError as exc:
        if isinstance(exc, NotADirectoryError) or exc.errno == errno.ELOOP:
            raise AuditError("input must be a regular file reached without symlinks") from exc
        raise AuditError(f"cannot read input: {type(exc).__name__}") from exc
    finally:
        if descriptor >= 0:
            os.close(descriptor)
        if parent_fd >= 0:
            os.close(parent_fd)


def load_json(path: str | Path, *, max_bytes: int = PUBLIC_MAX_BYTES) -> dict[str, Any]:
    """Load a bounded duplicate-free JSON object from a symlink-free regular file."""

    return _json_object(_read_bounded_text(path, max_bytes), str(path))


def _aware_time(value: Any, label: str) -> datetime:
    if not isinstance(value, str) or RFC3339_RE.fullmatch(value) is None:
        raise AuditError(f"{label} must be a strict RFC3339 timestamp string")
    candidate = value[:-1] + "+00:00" if value.endswith("Z") else value
    try:
        parsed = datetime.fromisoformat(candidate)
    except ValueError as exc:
        raise AuditError(f"{label} is not a valid RFC3339 timestamp") from exc
    if parsed.tzinfo is None or parsed.utcoffset() is None:
        raise AuditError(f"{label} must have an explicit timezone")
    return parsed


def _object_at(document: dict[str, Any], path: tuple[str, ...]) -> dict[str, Any]:
    value: Any = document
    for key in path:
        if not isinstance(value, dict):
            raise AuditError(".".join(path) + " must be a JSON object")
        value = value.get(key)
    if not isinstance(value, dict):
        raise AuditError(".".join(path) + " must be a JSON object")
    return value


def _expect(document: dict[str, Any], path: tuple[str, ...], expected: str) -> None:
    value: Any = document
    for key in path:
        if not isinstance(value, dict) or key not in value:
            raise AuditError(".".join(path) + " is missing")
        value = value[key]
    if value != expected or not isinstance(value, str):
        raise AuditError(".".join(path) + f" must be exactly {expected!r}")


def validate_evidence(
    evidence: Any,
    *,
    expected_nonce: str,
    previous_nonce: str | None = None,
    now: datetime,
    reference: Any,
    registry: Any,
) -> dict[str, bool]:
    """Validate only the caller-facing SNP/v2 contract; verify NO signatures."""

    if not isinstance(evidence, dict):
        raise AuditError("evidence must be a JSON object")
    if not isinstance(reference, dict):
        raise AuditError("reference must be a JSON object")
    if not isinstance(registry, dict):
        raise AuditError("registry must be a JSON object")
    _require_nonce(expected_nonce, "expected nonce")
    if previous_nonce is not None:
        _require_nonce(previous_nonce, "previous nonce")
        if previous_nonce == expected_nonce:
            raise AuditError("fresh nonce must be distinct from the historical previous nonce")
    if not isinstance(now, datetime) or now.tzinfo is None or now.utcoffset() is None:
        raise AuditError("comparison time must be a timezone-aware datetime")

    _expect(evidence, ("nonce",), expected_nonce)
    for field in ("spec_version", "report_data_input", ("bindings", "version")):
        path = (field,) if isinstance(field, str) else field
        _expect(evidence, path, PROTOCOL)
    _expect(evidence, ("tee",), "snp")
    _expect(evidence, ("tee_type",), "snp")
    _expect(evidence, ("runtime_class",), SNP_RUNTIME)
    _expect(evidence, ("evidence", "snp", "schema"), SNP_SCHEMA)

    snp = _object_at(evidence, ("evidence", "snp"))
    if not snp:
        raise AuditError("evidence.snp must not be empty")
    evidence_container = _object_at(evidence, ("evidence",))
    for container_name, container in (("root", evidence), ("evidence", evidence_container)):
        for alias in ("backend", "tdx", "attestation_evidence"):
            if alias in container:
                raise AuditError(f"unexpected recognized relay alias {container_name}.{alias}")

    keyset = _object_at(evidence, ("keyset",))
    expiry = _aware_time(keyset.get("not_after"), "keyset.not_after")
    if expiry <= now:
        raise AuditError("keyset.not_after must be strictly in the future at the comparison time")

    appraisal = evidence.get("appraisal")
    if appraisal is None:
        ear_present = False
    elif not isinstance(appraisal, dict):
        raise AuditError("appraisal must be an object when present")
    elif "ear_token" not in appraisal:
        ear_present = False
    elif not isinstance(appraisal["ear_token"], str):
        raise AuditError("appraisal.ear_token must be a string when present")
    else:
        ear_present = True
    return {"no_tdx_relay": True, "ear_present": ear_present}


def _directory_flags() -> int:
    if os.name != "posix":
        raise AuditError("secure descriptor-anchored capture and state require POSIX")
    return os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW


def _open_directory(path: str | Path) -> int:
    """Open every path component without following a symlink."""

    text = os.fspath(path)
    if not text:
        text = "."
    descriptor = os.open(os.sep if os.path.isabs(text) else ".", _directory_flags())
    try:
        for component in text.split(os.sep):
            if component in ("", "."):
                continue
            next_descriptor = os.open(component, _directory_flags(), dir_fd=descriptor)
            os.close(descriptor)
            descriptor = next_descriptor
        if not stat.S_ISDIR(os.fstat(descriptor).st_mode):
            raise AuditError("directory path component is not a directory")
        return descriptor
    except BaseException:
        os.close(descriptor)
        raise


def _split_parent_leaf(path: str | Path) -> tuple[str, str]:
    normalized = os.path.normpath(os.fspath(path))
    parent, leaf = os.path.split(normalized)
    if not leaf or leaf in (".", "..") or os.sep in leaf:
        raise AuditError("selected path must name one directory entry")
    return parent or ".", leaf


def _open_capture_output(path: str | Path) -> tuple[int, int, str, bool]:
    parent_name, leaf = _split_parent_leaf(path)
    parent_fd = _open_directory(parent_name)
    created = False
    output_fd = -1
    try:
        try:
            output_fd = os.open(leaf, _directory_flags(), dir_fd=parent_fd)
        except FileNotFoundError:
            os.mkdir(leaf, mode=0o700, dir_fd=parent_fd)
            output_fd = os.open(leaf, _directory_flags(), dir_fd=parent_fd)
            created = True
        if os.listdir(output_fd):
            raise AuditError("capture output directory must be absent or empty")
        return output_fd, parent_fd, leaf, created
    except BaseException:
        if output_fd >= 0:
            os.close(output_fd)
        os.close(parent_fd)
        raise


def _same_open_directory(parent_fd: int, name: str, descriptor: int) -> bool:
    try:
        current = os.stat(name, dir_fd=parent_fd, follow_symlinks=False)
        opened = os.fstat(descriptor)
    except OSError:
        return False
    return stat.S_ISDIR(current.st_mode) and (current.st_dev, current.st_ino) == (
        opened.st_dev,
        opened.st_ino,
    )


def _remove_created_capture(
    output_fd: int,
    created: list[tuple[str, int, int]],
    parent_fd: int,
    output_name: str,
    created_output: bool,
) -> None:
    for name, device, inode in reversed(created):
        try:
            current = os.stat(name, dir_fd=output_fd, follow_symlinks=False)
            if stat.S_ISREG(current.st_mode) and (
                inode == 0 or (current.st_dev, current.st_ino) == (device, inode)
            ):
                os.unlink(name, dir_fd=output_fd)
        except OSError:
            pass
    if created_output and not os.listdir(output_fd):
        try:
            current = os.stat(output_name, dir_fd=parent_fd, follow_symlinks=False)
            opened = os.fstat(output_fd)
            if (current.st_dev, current.st_ino) == (opened.st_dev, opened.st_ino):
                os.rmdir(output_name, dir_fd=parent_fd)
        except OSError:
            pass


def _capture_stream(descriptor: int, name: str) -> Any:
    del name
    return os.fdopen(descriptor, "wb")


def _json_bytes(document: Any) -> bytes:
    return (json.dumps(document, indent=2, sort_keys=True) + "\n").encode("utf-8")


def collect(
    output_directory: str | Path,
    *,
    nonce: str | None = None,
    fetcher: Any | None = None,
    evidence_capturer: Callable[..., Any] | None = None,
    stream_factory: Callable[[int, str], Any] = _capture_stream,
    clock: Callable[[], float] = time.monotonic,
) -> dict[str, Any]:
    """Collect public bytes after securely anchoring the output directory."""

    selected_nonce = fresh_nonce() if nonce is None else nonce
    _require_nonce(selected_nonce)
    try:
        output_fd, parent_fd, output_name, created_output = _open_capture_output(output_directory)
    except AuditError:
        raise
    except OSError as exc:
        raise AuditError(f"cannot open capture output directory: {type(exc).__name__}") from exc
    created: list[tuple[str, int, int]] = []
    evidence_url = EVIDENCE_URL.format(nonce=selected_nonce)
    try:
        budget = Deadline(TIMEOUT_SECONDS, clock=clock)
        transport = fetcher or HttpFetcher(clock=clock)
        # Evidence and leaf come from one connection; never a second handshake.
        capture_evidence = evidence_capturer or fetch_evidence_with_leaf
        result = capture_evidence(selected_nonce, deadline=budget)
        budget.remaining()
        if not isinstance(result, tuple) or len(result) != 2:
            raise AuditError("same-connection capture must return evidence and TLS leaf bytes")
        evidence, leaf = result
        if not isinstance(evidence, bytes) or len(evidence) > PUBLIC_MAX_BYTES:
            raise AuditError("evidence is malformed or exceeds its byte limit")
        if not isinstance(leaf, bytes) or not leaf or len(leaf) > TLS_LEAF_MAX_BYTES:
            raise AuditError("TLS leaf is missing, malformed, or exceeds its byte limit")
        captures = {
            "evidence.json": evidence,
            "reference.json": transport.fetch(
                REFERENCE_URL,
                max_bytes=PUBLIC_MAX_BYTES,
                timeout=budget.remaining(),
                deadline=budget,
            ),
            "registry.json": transport.fetch(
                REGISTRY_URL,
                max_bytes=PUBLIC_MAX_BYTES,
                timeout=budget.remaining(),
                deadline=budget,
            ),
            "tls_leaf.der": leaf,
        }
        budget.remaining()
    except BaseException as exc:
        _remove_created_capture(output_fd, created, parent_fd, output_name, created_output)
        os.close(output_fd)
        os.close(parent_fd)
        if isinstance(exc, AuditError):
            raise
        if isinstance(exc, (OSError, TimeoutError)):
            raise AuditError(f"public capture failed: {type(exc).__name__}") from exc
        raise

    request = {
        "schema": "kubetee.public-snp-request/1",
        "nonce": selected_nonce,
        "evidence_url": evidence_url,
        "network": (
            "evidence GET and TLS leaf on one validated TLS 1.3 connection; "
            "reference and registry over validated HTTPS"
        ),
    }
    files = dict(captures)
    files["request.json"] = _json_bytes(request)
    manifest = {
        "schema": "kubetee.public-snp-capture/1",
        "files": [
            {
                "path": name,
                "size": len(body),
                "sha256": hashlib.sha256(body).hexdigest(),
            }
            for name, body in sorted(files.items())
        ],
        "note": "manifest.json is excluded from its own file list",
    }
    pending = sorted(files.items()) + [("manifest.json", _json_bytes(manifest))]
    try:
        for name, body in pending:
            flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW
            descriptor = os.open(name, flags, 0o600, dir_fd=output_fd)
            # Register immediately; even an fstat/write/close error must trigger rollback.
            created.append((name, 0, 0))
            info = os.fstat(descriptor)
            created[-1] = (name, info.st_dev, info.st_ino)
            with stream_factory(descriptor, name) as stream:
                if stream.write(body) != len(body):
                    raise OSError("short capture write")
        if not _same_open_directory(parent_fd, output_name, output_fd):
            raise AuditError("capture output path changed during collection")
    except BaseException as exc:
        _remove_created_capture(output_fd, created, parent_fd, output_name, created_output)
        created.clear()
        if isinstance(exc, AuditError):
            raise
        if isinstance(exc, OSError):
            raise AuditError(
                "failed to write capture without replacing existing files: " + type(exc).__name__
            ) from exc
        raise
    finally:
        for descriptor in (output_fd, parent_fd):
            try:
                os.close(descriptor)
            except OSError:
                pass
    return manifest


def _validate_ear_policy(
    ear_present: bool,
    ear_jwks: Any,
    ear_issuer: str | None,
    ear_profile: str | None,
) -> None:
    supplied = any(value is not None for value in (ear_jwks, ear_issuer, ear_profile))
    if not ear_present:
        if supplied:
            raise AuditError("EAR policy inputs require evidence with an EAR")
        return
    keys = ear_jwks.get("keys") if isinstance(ear_jwks, dict) else None
    if (
        not isinstance(keys, list)
        or not keys
        or any(not isinstance(key, dict) or not key for key in keys)
    ):
        raise AuditError("EAR policy requires a nonempty separately pinned JWKS object")
    for label, value in (("issuer", ear_issuer), ("profile", ear_profile)):
        if not isinstance(value, str) or not value or value.strip() != value:
            raise AuditError(f"EAR policy requires an exact nonempty {label}")


def check_verdict(
    report: str,
    *,
    no_tdx_guard_passed: bool,
    ear_present: bool,
    ear_jwks: Any = None,
    ear_issuer: str | None = None,
    ear_profile: str | None = None,
) -> set[str]:
    """Check exact verifier coverage; Python performs no EAR verification."""

    if not isinstance(report, str):
        raise AuditError("verifier output must be text")
    if type(ear_present) is not bool:
        raise AuditError("ear_present must be the explicit evidence guard result")
    _validate_ear_policy(ear_present, ear_jwks, ear_issuer, ear_profile)
    passed: set[str] = set()
    verdicts: list[str] = []
    ear_outcomes: list[str] = []
    registry_skips = 0
    keyset_digests = 0
    for line in report.splitlines():
        if not line:
            raise AuditError("unexpected blank line in verifier output")
        if line.startswith("FAIL ") or line == "FAIL" or line == "VERDICT FAIL":
            raise AuditError("verifier output contains a FAIL check")
        if line == "VERDICT PASS":
            verdicts.append(line)
            continue
        if line.startswith("PASS "):
            parts = line.split(" ", 2)
            if len(parts) < 3 or not re.fullmatch(r"[a-z0-9-]+", parts[1]):
                raise AuditError("malformed PASS line in verifier output")
            name = parts[1]
            if name == "trustee-ear":
                if PRESENT_EAR_PASS_RE.fullmatch(line) is None:
                    raise AuditError("trustee-ear has an invalid pinned-verifier PASS shape")
                ear_outcomes.append(line)
            elif name == "snp-machine-identity":
                if SNP_IDENTITY_PASS_RE.fullmatch(line) is None:
                    raise AuditError(
                        "snp-machine-identity must pin an allowlisted CHIP_ID; "
                        "UNPINNED legacy output is not accepted"
                    )
            elif name == "registry-signature":
                if line != "PASS registry-signature ed25519":
                    raise AuditError("registry-signature has an invalid pinned-verifier shape")
            elif name == "tls-key-custody":
                if line != TLS_KEY_CUSTODY_PASS:
                    raise AuditError("tls-key-custody has an invalid pinned-verifier PASS shape")
            elif name not in REQUIRED_CHECKS:
                raise AuditError(f"unexpected extra PASS check {name}")
            if name in passed:
                raise AuditError(f"duplicate PASS check {name}")
            passed.add(name)
            continue
        if line == ABSENT_EAR:
            ear_outcomes.append(line)
            continue
        if line == SNP_ONLY_REGISTRY_SKIP:
            if no_tdx_guard_passed is not True:
                raise AuditError("registry-match SKIP requires the successful no-TDX input guard")
            registry_skips += 1
            if registry_skips > 1:
                raise AuditError("duplicate SKIP for registry-match")
            continue
        if line.startswith("SKIP "):
            name = line.split(" ", 2)[1]
            raise AuditError(f"unexpected SKIP for {name}")
        if KEYSET_DIGEST_RE.fullmatch(line):
            keyset_digests += 1
            continue
        raise AuditError("unexpected or forged status line in verifier output")
    if verdicts != ["VERDICT PASS"]:
        raise AuditError(
            "verifier output must contain exactly one overall VERDICT PASS and no FAIL"
        )
    expected_ear_count = 1
    if len(ear_outcomes) != expected_ear_count:
        raise AuditError("trustee-ear must have exactly one outcome matching the evidence")
    if ear_present:
        if PRESENT_EAR_PASS_RE.fullmatch(ear_outcomes[0]) is None:
            raise AuditError("trustee-ear PASS is required when evidence contains an EAR")
    elif ear_outcomes != [ABSENT_EAR]:
        raise AuditError("trustee-ear absent SKIP is required only when evidence has no EAR")
    if registry_skips != 1:
        raise AuditError("SNP registry-match must contain exactly one guarded SKIP")
    if keyset_digests != 1:
        raise AuditError("verifier output must contain exactly one keyset_digest line")
    missing = sorted(REQUIRED_CHECKS - passed)
    if missing:
        raise AuditError("missing required PASS checks: " + ", ".join(missing))
    return passed & REQUIRED_CHECKS


def _registry_version(registry: Any) -> int:
    if not isinstance(registry, dict):
        raise AuditError("registry must be a JSON object")
    version = registry.get("version")
    if type(version) is not int or not 0 <= version <= 2**64 - 1:
        raise AuditError("signed registry version must be a nonnegative u64 integer")
    return version


def _validate_state(state: Any, *, nonce_cap: int = STATE_NONCE_CAP) -> dict[str, Any]:
    if not isinstance(state, dict) or set(state) != {
        "schema",
        "max_registry_version",
        "accepted",
    }:
        raise AuditError("audit state must exactly match the production state schema")
    if state.get("schema") != STATE_SCHEMA:
        raise AuditError("audit state schema is missing or unsupported")
    maximum = state["max_registry_version"]
    if type(maximum) is not int or not 0 <= maximum <= 2**64 - 1:
        raise AuditError("audit state registry floor must be a nonnegative u64 integer")
    accepted = state["accepted"]
    if not isinstance(accepted, list) or len(accepted) > nonce_cap:
        raise AuditError("audit state accepted nonce history is invalid or over its cap")
    expected_fields = {
        "accepted_at",
        "nonce",
        "registry_version",
        "request_sha256",
        "evidence_sha256",
        "reference_sha256",
        "registry_sha256",
        "report_sha256",
    }
    seen: set[str] = set()
    previous_time: datetime | None = None
    previous_version = -1
    for entry in accepted:
        if not isinstance(entry, dict) or set(entry) != expected_fields:
            raise AuditError("accepted state entry must exactly match the production schema")
        nonce = entry["nonce"]
        _require_nonce(nonce, "accepted nonce")
        if nonce in seen:
            raise AuditError("audit state contains duplicate accepted nonces")
        seen.add(nonce)
        version = entry["registry_version"]
        if type(version) is not int or not 0 <= version <= maximum:
            raise AuditError("accepted registry revision is negative, invalid, or above the floor")
        if version < previous_version:
            raise AuditError("accepted registry revisions must be nondecreasing")
        previous_version = version
        accepted_at = _aware_time(entry["accepted_at"], "accepted_at")
        if previous_time is not None and accepted_at < previous_time:
            raise AuditError("accepted timestamps must be nondecreasing")
        previous_time = accepted_at
        for field in expected_fields - {"accepted_at", "nonce", "registry_version"}:
            value = entry[field]
            if not isinstance(value, str) or re.fullmatch(r"sha256:[0-9a-f]{64}", value) is None:
                raise AuditError(f"accepted {field} must be a SHA-256 digest")
    return state


def _open_private_parent(path: str | Path) -> tuple[int, str]:
    parent_name, leaf = _split_parent_leaf(path)
    parent_fd = _open_directory(parent_name)
    try:
        info = os.fstat(parent_fd)
        if info.st_uid != os.getuid() or info.st_mode & 0o022:
            raise AuditError("state parent directory must be owner-only writable")
        return parent_fd, leaf
    except BaseException:
        os.close(parent_fd)
        raise


@contextmanager
def _exclusive_state_lock(path: str | Path):
    """Serialize one complete acceptance using a stable private lock sidecar."""

    if os.name != "posix":
        raise AuditError("exclusive audit state transactions require POSIX flock support")
    try:
        import fcntl
    except ImportError as exc:
        raise AuditError("exclusive audit state transactions require POSIX flock support") from exc
    if not callable(getattr(fcntl, "flock", None)):
        raise AuditError("exclusive audit state transactions require POSIX flock support")

    parent_fd = -1
    descriptor = -1
    try:
        try:
            parent_fd, leaf = _open_private_parent(path)
            descriptor = os.open(
                f"{leaf}.lock",
                os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | getattr(os, "O_NONBLOCK", 0),
                0o600,
                dir_fd=parent_fd,
            )
            info = os.fstat(descriptor)
            if (
                not stat.S_ISREG(info.st_mode)
                or info.st_uid != os.getuid()
                or stat.S_IMODE(info.st_mode) != 0o600
            ):
                raise AuditError("audit state lock must be owner-owned regular mode 0600")
            deadline = time.monotonic() + STATE_LOCK_TIMEOUT_SECONDS
            while True:
                try:
                    fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
                    break
                except OSError as exc:
                    if exc.errno not in (errno.EACCES, errno.EAGAIN):
                        raise AuditError(f"cannot lock audit state: {type(exc).__name__}") from exc
                    remaining = deadline - time.monotonic()
                    if remaining <= 0:
                        raise AuditError("timed out waiting for the exclusive audit state lock")
                    time.sleep(min(STATE_LOCK_POLL_SECONDS, remaining))
        except AuditError:
            raise
        except OSError as exc:
            raise AuditError(f"cannot open audit state lock: {type(exc).__name__}") from exc
        yield
    finally:
        if descriptor >= 0:
            try:
                os.close(descriptor)
            except OSError:
                pass
        if parent_fd >= 0:
            try:
                os.close(parent_fd)
            except OSError:
                pass


def _write_state_atomic(
    path: str | Path,
    state: dict[str, Any],
    *,
    replace: bool,
    stream_factory: Callable[[int, str], Any] = _capture_stream,
) -> None:
    """Fully write/fsync a private temp file before one same-directory rename."""

    parent_fd, leaf = _open_private_parent(path)
    import secrets

    temporary = f".{leaf}.{secrets.token_hex(8)}.tmp"
    descriptor = -1
    temporary_identity: tuple[int, int] | None = None
    try:
        if not replace:
            try:
                os.stat(leaf, dir_fd=parent_fd, follow_symlinks=False)
            except FileNotFoundError:
                pass
            else:
                raise AuditError("initial audit state already exists; refusing to replace it")
        descriptor = os.open(
            temporary,
            os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
            0o600,
            dir_fd=parent_fd,
        )
        info = os.fstat(descriptor)
        temporary_identity = (info.st_dev, info.st_ino)
        body = _json_bytes(state)
        if len(body) > STATE_MAX_BYTES:
            raise AuditError("audit state exceeds its byte limit")
        with stream_factory(descriptor, temporary) as stream:
            if stream.write(body) != len(body):
                raise OSError("short audit state write")
            stream.flush()
            os.fsync(stream.fileno())
        os.fsync(parent_fd)
        if replace:
            # This is the commit point; no checked fallible operation follows it.
            os.replace(temporary, leaf, src_dir_fd=parent_fd, dst_dir_fd=parent_fd)
        else:
            # Atomic no-clobber bootstrap: renameat2(RENAME_NOREPLACE) is not stdlib.
            os.link(
                temporary,
                leaf,
                src_dir_fd=parent_fd,
                dst_dir_fd=parent_fd,
                follow_symlinks=False,
            )
            os.unlink(temporary, dir_fd=parent_fd)
        temporary_identity = None
    except BaseException as exc:
        if temporary_identity is not None:
            try:
                current = os.stat(temporary, dir_fd=parent_fd, follow_symlinks=False)
                if (current.st_dev, current.st_ino) == temporary_identity:
                    os.unlink(temporary, dir_fd=parent_fd)
            except OSError:
                pass
        if isinstance(exc, AuditError):
            raise
        if isinstance(exc, OSError):
            raise AuditError(f"failed to persist audit state: {type(exc).__name__}") from exc
        raise
    finally:
        try:
            os.close(parent_fd)
        except OSError:
            pass


def init_state(
    state_path: str | Path,
    registry: Any,
    *,
    stream_factory: Callable[[int, str], Any] = _capture_stream,
) -> dict[str, Any]:
    """Bootstrap an operator floor; this is explicitly not an accepted attestation."""

    state = {
        "schema": STATE_SCHEMA,
        "max_registry_version": _registry_version(registry),
        "accepted": [],
    }
    _validate_state(state)
    _write_state_atomic(state_path, state, replace=False, stream_factory=stream_factory)
    return state


def load_state(state_path: str | Path) -> dict[str, Any]:
    text = _read_bounded_text(state_path, STATE_MAX_BYTES, private=True)
    return _validate_state(_json_object(text, "audit state"))


def _document_with_bytes(path: str | Path, label: str) -> tuple[dict[str, Any], bytes]:
    text = _read_bounded_text(path, PUBLIC_MAX_BYTES)
    return _json_object(text, label), text.encode("utf-8")


def _digest(body: bytes) -> str:
    return "sha256:" + hashlib.sha256(body).hexdigest()


def _accepted_timestamp(now: datetime) -> str:
    return now.astimezone(timezone.utc).isoformat(timespec="microseconds").replace("+00:00", "Z")


def verify_audit_inputs(
    *,
    request_path: str | Path,
    evidence_path: str | Path,
    reference_path: str | Path,
    registry_path: str | Path,
    report_path: str | Path,
    now: datetime,
    ear_jwks: Any = None,
    ear_issuer: str | None = None,
    ear_profile: str | None = None,
) -> tuple[str, int, dict[str, str]]:
    """Bind a report to exact bounded inputs, returning only acceptance metadata."""

    request, request_raw = _document_with_bytes(request_path, "capture request")
    evidence, evidence_raw = _document_with_bytes(evidence_path, "evidence")
    reference, reference_raw = _document_with_bytes(reference_path, "reference")
    registry, registry_raw = _document_with_bytes(registry_path, "registry")
    report_raw = _read_bounded_text(report_path, PUBLIC_MAX_BYTES).encode("utf-8")
    report = report_raw.decode("utf-8")
    _expect(request, ("schema",), "kubetee.public-snp-request/1")
    _require_nonce(request.get("nonce"), "request nonce")
    nonce = request["nonce"]
    _expect(evidence, ("nonce",), nonce)
    _expect(request, ("evidence_url",), EVIDENCE_URL.format(nonce=nonce))
    guard = validate_evidence(
        evidence,
        expected_nonce=nonce,
        now=now,
        reference=reference,
        registry=registry,
    )
    check_verdict(
        report,
        no_tdx_guard_passed=guard["no_tdx_relay"],
        ear_present=guard["ear_present"],
        ear_jwks=ear_jwks,
        ear_issuer=ear_issuer,
        ear_profile=ear_profile,
    )
    return (
        nonce,
        _registry_version(registry),
        {
            "request_sha256": _digest(request_raw),
            "evidence_sha256": _digest(evidence_raw),
            "reference_sha256": _digest(reference_raw),
            "registry_sha256": _digest(registry_raw),
            "report_sha256": _digest(report_raw),
        },
    )


def accept_audit(
    state_path: str | Path,
    *,
    request_path: str | Path,
    evidence_path: str | Path,
    reference_path: str | Path,
    registry_path: str | Path,
    report_path: str | Path,
    now: datetime,
    ear_jwks: Any = None,
    ear_issuer: str | None = None,
    ear_profile: str | None = None,
    nonce_cap: int = STATE_NONCE_CAP,
    stream_factory: Callable[[int, str], Any] = _capture_stream,
) -> dict[str, Any]:
    """Persist only a covered report bound to this request/evidence and current state."""

    with _exclusive_state_lock(state_path):
        if type(nonce_cap) is not int or not 1 <= nonce_cap <= STATE_NONCE_CAP:
            raise AuditError("accepted nonce cap must be between 1 and the documented maximum")
        try:
            current = load_state(state_path)
        except AuditError as exc:
            raise AuditError(f"cannot use prior initialized audit state: {exc}") from exc
        nonce, version, digests = verify_audit_inputs(
            request_path=request_path,
            evidence_path=evidence_path,
            reference_path=reference_path,
            registry_path=registry_path,
            report_path=report_path,
            now=now,
            ear_jwks=ear_jwks,
            ear_issuer=ear_issuer,
            ear_profile=ear_profile,
        )
        previous_floor = current["max_registry_version"]
        if version < previous_floor:
            raise AuditError("signed registry version is below the accepted monotonic floor")
        if nonce in {entry["nonce"] for entry in current["accepted"]}:
            raise AuditError("nonce replay: this request nonce was already accepted")
        if current["accepted"]:
            latest_time = _aware_time(current["accepted"][-1]["accepted_at"], "accepted_at")
            if now < latest_time:
                raise AuditError("accepted timestamp precedes the latest persisted acceptance")
        entry = {
            "accepted_at": _accepted_timestamp(now),
            "nonce": nonce,
            "registry_version": version,
            **digests,
        }
        updated = {
            "schema": STATE_SCHEMA,
            "max_registry_version": max(previous_floor, version),
            "accepted": [*current["accepted"], entry][-nonce_cap:],
        }
        _validate_state(updated, nonce_cap=nonce_cap)
        _write_state_atomic(state_path, updated, replace=True, stream_factory=stream_factory)
        return updated


def _parse_now(value: str | None) -> datetime:
    if value is None:
        return datetime.now(timezone.utc)
    return _aware_time(value, "comparison time")


def _add_audit_paths(command: argparse.ArgumentParser) -> None:
    command.add_argument("--request", type=Path, required=True)
    command.add_argument("--evidence", type=Path, required=True)
    command.add_argument("--reference", type=Path, required=True)
    command.add_argument("--registry", type=Path, required=True)
    command.add_argument("--report", type=Path, required=True)
    command.add_argument("--now", help="strict RFC3339 comparison time; defaults to current UTC")
    command.add_argument("--ear-jwks", type=Path, help="separately pinned local AS JWKS")
    command.add_argument("--ear-issuer", help="exact externally pinned issuer")
    command.add_argument("--ear-profile", help="exact externally pinned EAT profile")


def _argument_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)

    capture = commands.add_parser("collect", help="collect public bytes without credentials")
    capture.add_argument("output_directory", type=Path)
    capture.add_argument("--nonce", help="64 lowercase hex; generated freshly when omitted")

    guard = commands.add_parser(
        "guard", help="structural v2/SNP guard, NOT attestation verification"
    )
    guard.add_argument("evidence", type=Path)
    guard.add_argument("--reference", type=Path, required=True)
    guard.add_argument("--registry", type=Path, required=True)
    guard.add_argument("--expected-nonce", required=True)
    guard.add_argument("--now", help="strict RFC3339 comparison time; defaults to current UTC")

    verdict = commands.add_parser("verdict", help="bound report coverage; never writes state")
    _add_audit_paths(verdict)

    initialize = commands.add_parser("init-state", help="bootstrap an operator registry floor")
    initialize.add_argument("state", type=Path)
    initialize.add_argument("--registry", type=Path, required=True)

    query = commands.add_parser("state", help="read-only accepted-state summary")
    query.add_argument("state", type=Path)
    query.add_argument("--revision", action="store_true", help="print only the current floor")

    accept = commands.add_parser("accept", help="record one covered verifier report")
    accept.add_argument("state", type=Path)
    _add_audit_paths(accept)
    return parser


def _audit_cli_kwargs(arguments: argparse.Namespace) -> dict[str, Any]:
    return {
        "request_path": arguments.request,
        "evidence_path": arguments.evidence,
        "reference_path": arguments.reference,
        "registry_path": arguments.registry,
        "report_path": arguments.report,
        "now": _parse_now(arguments.now),
        "ear_jwks": load_json(arguments.ear_jwks) if arguments.ear_jwks else None,
        "ear_issuer": arguments.ear_issuer,
        "ear_profile": arguments.ear_profile,
    }


def main(argv: list[str] | None = None) -> int:
    arguments = _argument_parser().parse_args(argv)
    try:
        if arguments.command == "collect":
            result = collect(arguments.output_directory, nonce=arguments.nonce)
            print(f"COLLECT PASS files={len(result['files'])}")
            if arguments.nonce is None:
                request = load_json(arguments.output_directory / "request.json")
                _require_nonce(request.get("nonce"), "request nonce")
                print(f"NONCE {request['nonce']}")
        elif arguments.command == "guard":
            evidence = load_json(arguments.evidence)
            reference = load_json(arguments.reference)
            registry = load_json(arguments.registry)
            validate_evidence(
                evidence,
                expected_nonce=arguments.expected_nonce,
                now=_parse_now(arguments.now),
                reference=reference,
                registry=registry,
            )
            print("INPUT-GUARD PASS structure only; signatures and attestation are NOT verified")
        elif arguments.command == "init-state":
            initialized = init_state(arguments.state, load_json(arguments.registry))
            print(
                "STATE-INIT "
                f"max_registry_version={initialized['max_registry_version']} "
                "accepted_entries=0; bootstrap is not an accepted attestation"
            )
        elif arguments.command == "state":
            current = load_state(arguments.state)
            if arguments.revision:
                print(current["max_registry_version"])
            else:
                print(
                    f"STATE accepted_entries={len(current['accepted'])} "
                    f"max_registry_version={current['max_registry_version']}"
                )
        elif arguments.command == "verdict":
            verify_audit_inputs(**_audit_cli_kwargs(arguments))
            print("RESULT-COVERAGE PASS required runtime verdict checks present; state unchanged")
        else:
            accepted = accept_audit(arguments.state, **_audit_cli_kwargs(arguments))
            print(
                f"ACCEPT accepted_entries={len(accepted['accepted'])} "
                f"max_registry_version={accepted['max_registry_version']}"
            )
    except AuditError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    except OSError as exc:
        print(f"error: local descriptor operation failed: {type(exc).__name__}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
