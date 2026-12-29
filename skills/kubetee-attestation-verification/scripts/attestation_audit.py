"""Collect and structurally guard bounded PUBLIC KubeTEE AMD SEV-SNP evidence.

The input guard and report-coverage checker do not perform cryptographic
attestation. Only the separately built Rust verifier can produce an
attestation verdict.
"""

from __future__ import annotations

import argparse
import base64
import errno
import hashlib
import json
import math
import os
import re
import socket
import ssl
import stat
import sys
import threading
import time
import urllib.parse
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
STATE_SCHEMA = "kubetee.public-snp-state/3"
# An unreleased 0.3.0 candidate wrote /2 without the reference-version floor,
# and its init-state took the registry floor from an unauthenticated
# registry. Nothing reads it: its floors cannot be trusted.
UNRELEASED_STATE_SCHEMA = "kubetee.public-snp-state/2"
# The 0.2.0 helper's state, which init-state --previous-state carries forward.
PREVIOUS_STATE_SCHEMA = "kubetee.public-snp-state/1"
# 0.2.0's collect wrote kubetee.public-snp-capture/1 and read the leaf in a
# separate handshake; verdict and accept refuse its captures.
CAPTURE_SCHEMA = "kubetee.public-snp-capture/2"
CAPTURE_NOTE = "manifest.json is excluded from its own file list"
CAPTURE_FILES = (
    "evidence.json",
    "reference.json",
    "registry.json",
    "request.json",
    "tls_leaf.der",
)
MANIFEST_MAX_BYTES = 64 * 1024
REQUEST_SCHEMA = "kubetee.public-snp-request/1"
# collect writes this request.json network field and verdict and accept
# require it; 0.2.0 wrote another one, because it read the leaf in a separate
# handshake.
REQUEST_NETWORK = (
    "evidence GET and TLS leaf on one validated TLS 1.3 connection; "
    "reference and registry over validated HTTPS"
)
REQUEST_FIELDS = frozenset({"schema", "nonce", "evidence_url", "network"})
OTHER_CAPTURE = "collect a new capture with this version"
OTHER_MANIFEST = (
    "capture manifest does not match what this version's collect writes; " + OTHER_CAPTURE
)
OTHER_REQUEST = (
    "capture request.json does not match what this version's collect writes; " + OTHER_CAPTURE
)
STATE_LOCK_TIMEOUT_SECONDS = 10.0
STATE_LOCK_POLL_SECONDS = 0.05
# u64 revisions need at most 20 digits. The larger token allowance retains
# finite generic JSON numbers while bounding conversion well below Python's
# integer-digit failure threshold; numeric *values* are validated separately.
JSON_NUMERIC_MAX_CHARS = 128
TIMEOUT_SECONDS = 20
# HTTP/1.x response framing bounds for the fixed public GETs.
HEADER_MAX_BYTES = 64 * 1024
HEADER_MAX_FIELDS = 100
RECEIVE_MAX_BYTES = 64 * 1024
DEADLINE_EXPIRED = "overall capture deadline expired"
NONCE_RE = re.compile(r"[0-9a-f]{64}\Z")
RFC3339_RE = re.compile(
    r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}"
    r"(?:\.[0-9]+)?(?:Z|[+-][0-9]{2}:[0-9]{2})\Z"
)
KEYSET_DIGEST_RE = re.compile(r"keyset_digest sha256:[0-9a-f]{64}\Z")
SHA256_DIGEST_RE = re.compile(r"sha256:[0-9a-f]{64}\Z")
# The pinned verifier's --tls-domain default, whose keyset key it pins.
TLS_DOMAIN = "llm.kubetee.ai"
# Rust's str::trim strips the Unicode White_Space set, which differs from
# Python's str.isspace() (U+001C..U+001F are Python-only white space).
RUST_WHITE_SPACE = (
    "\t\n\x0b\x0c\r \x85\xa0\u1680"
    + "".join(chr(point) for point in range(0x2000, 0x200B))
    + "\u2028\u2029\u202f\u205f\u3000"
)
BASE64_URL_SAFE_RE = re.compile(r"[A-Za-z0-9_-]*\Z")
BASE64_STANDARD_RE = re.compile(r"(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?\Z")
LEAF_DER_ERROR = "tls_leaf.der is not a DER X.509 certificate"
SNP_IDENTITY_PASS_RE = re.compile(
    r"PASS snp-machine-identity chip_id allowlisted chip_id=[0-9a-f]{128}\Z"
)
PRESENT_EAR_PASS_RE = re.compile(
    r"PASS trustee-ear ES256 pinned-jwks issuer\+profile\+time\+AR4SI "
    r"submodules=[1-9][0-9]*\+SNP-chip-id\+launch-measurement\Z"
)
TLS_KEY_CUSTODY_PASS = "PASS tls-key-custody the connection key is the quote-bound per-boot key"
# The pinned verifier's two reference-measurement PASS lines (lib.rs
# reference_measurement_pass); a release entry names an image_ref that its
# registry.rs is_release_image_ref accepted.
CURRENT_TUPLE_PASS = "PASS reference-measurement launch_measurement+host_data+report_version"
RELEASE_ENTRY_PASS_RE = re.compile(
    r"PASS reference-measurement signed release entry "
    r"ghcr\.io/kubetee-ai/litellm-database:[A-Za-z0-9._+-]+@sha256:[0-9a-f]{64} "
    r"launch_measurement\+host_data\+report_version\Z"
)
REQUIRED_CHECKS = frozenset(
    {
        "protocol-label",
        "amd-chain",
        "amd-signing-key",
        "amd-revocation",
        "request-binding",
        "deployment-config",
        "reference-signature",
        "reference-anti-rollback",
        "reference-measurement",
        "snp-machine-identity",
        "snp-guest-policy",
        "snp-vmpl",
        "snp-tcb-minimum",
        "registry-signature",
        "registry-anti-rollback",
        "key-possession",
        "tls-key-custody",
    }
)
ABSENT_EAR = "SKIP trustee-ear optional appraisal absent"
# The verifier ran without an EAR policy on evidence that carries a token: it
# checked nothing about that token, and neither does this helper.
UNCHECKED_EAR = "SKIP trustee-ear token present, not checked: no policy given"
# What verdict and accept print then, so that a pass never hides it.
UNCHECKED_EAR_NOTE = "NOTE trustee-ear token present, not checked: no EAR policy was given"
SNP_ONLY_REGISTRY_SKIP = "SKIP registry-match (no TDX backend relay in this SNP envelope)"
# Every check and SKIP name the pinned verifier prints. Only these names are
# ever repeated in an error message; any other text from a report is not.
KNOWN_CHECK_NAMES = REQUIRED_CHECKS | {
    "trustee-ear",
    "registry-match",
    "tdx-quote",
    "tdx-evidence-binding",
    "tdx-machine-identity",
    "backend-deployment-config",
}
PROTOCOL_LABEL_PASS = "PASS protocol-label report_data_input = kubetee.attestation.v2"
REQUEST_BINDING_PASS = (
    "PASS request-binding report_data = SHA-384(tag||framed(pkix,nonce,context))||16-zeros"
)
KEY_POSSESSION_PASS = "PASS key-possession spki-pin+ecdsa-p256-over-quote-report-data"
# The InitData compared with HOST_DATA inside the signed report. Verifiers
# before the pin printed another text for a comparison with an unsigned copy.
DEPLOYMENT_CONFIG_PASS = (
    "PASS deployment-config sha384(vm_config.initdata_toml)[..32] is HOST_DATA of the SNP report"
)
# The pinned verifier's exact PASS lines for the checks whose values the helper
# binds to the captured documents (lib.rs verify). A u64 has at most 20 digits.
_U64 = r"(0|[1-9][0-9]{0,19})"
_SPL = r"(0|[1-9][0-9]{0,2})"
# The AMD lines for a VCEK-signed report. The runbook never passes
# --accept-signing-key, so the VLEK shapes (ark->asvk->vlek, "signing key
# VLEK", an ASVK serial) are not accepted here.
_AMD_PRODUCT = r"(Milan|Genoa|Turin)"
_CRL_TIME = r"([0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z)"
AMD_CHAIN_PASS_RE = re.compile(
    rf"PASS amd-chain ark->ask->vcek \+ report-signature \({_AMD_PRODUCT}, signing key VCEK\)\Z"
)
AMD_SIGNING_KEY_PASS = "PASS amd-signing-key VCEK (accepted: VCEK)"
# The CRL number is decimal when it fits a u64, else 0x and up to 20 octets.
AMD_REVOCATION_PASS_RE = re.compile(
    rf"PASS amd-revocation ARK-{_AMD_PRODUCT} CRL number "
    rf"(?:{_U64}|0x[0-9a-f]{{18,40}}) thisUpdate {_CRL_TIME} nextUpdate {_CRL_TIME}: "
    r"ARK [0-9a-f]{2,40} and ASK [0-9a-f]{2,40} not revoked\Z"
)
REGISTRY_SIGNATURE_PASS = "PASS registry-signature ed25519"
REFERENCE_SIGNATURE_PASS = "PASS reference-signature ed25519"
REGISTRY_ROLLBACK_PASS_RE = re.compile(
    rf"PASS registry-anti-rollback chain-links revision {_U64} "
    rf"transition [0-9a-f]{{64}} floor Some\({_U64}\)\Z"
)
REFERENCE_ROLLBACK_PASS_RE = re.compile(
    rf"PASS reference-anti-rollback version {_U64} status active "
    rf"not_before ([0-9T:.+Z-]{{20,40}}) floor Some\({_U64}\)\Z"
)
GUEST_POLICY_PASS_RE = re.compile(
    r"PASS snp-guest-policy 0x([0-9a-f]{16}) equals the signed guest_policy; "
    r"debug and migrate_ma disabled\Z"
)
VMPL_PASS = "PASS snp-vmpl 0 equals the signed vmpl"
TCB_PASS_RE = re.compile(
    rf"PASS snp-tcb-minimum reported_tcb bootloader={_SPL} tee={_SPL} snp={_SPL} "
    rf"microcode={_SPL} >= signed minimum bootloader={_SPL} tee={_SPL} snp={_SPL} "
    rf"microcode={_SPL}; committed_tcb, launch_tcb and current_tcb also meet it\Z"
)
# The signed reference fields the helper checks before any verifier run.
REFERENCE_SCHEMA = "kubetee.tee-measurements/2"
POLICY_SMT = 1 << 16
POLICY_MIGRATE_MA = 1 << 18
POLICY_DEBUG = 1 << 19
POLICY_FIELDS = frozenset(
    {
        "debug_allowed",
        "migrate_ma_allowed",
        "smt_allowed",
        "guest_abi_major",
        "guest_abi_minor",
        "guest_policy",
    }
)
TCB_FIELDS = ("bootloader", "tee", "snp", "microcode")
# Every TCB version the AMD report signature covers; each is held to the minimum.
TCB_VERSIONS = ("reported_tcb", "committed_tcb", "launch_tcb", "current_tcb")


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
            raise AuditError(DEADLINE_EXPIRED)
        return remaining


UNCLEAN_URL = "public evidence transport requires a clean absolute HTTPS URL"
_URL_RE = re.compile(r"[!-~]+\Z")
_HOST_RE = re.compile(r"[a-z0-9](?:[a-z0-9.-]*[a-z0-9])?\Z")
_TARGET_RE = re.compile(r"/[!-~]*\Z")
_STATUS_LINE_RE = re.compile(rb"HTTP/1\.[01] ([0-9]{3})(?: [\t\x20-\x7e\x80-\xff]*)?")
_FIELD_NAME_RE = re.compile(rb"[!#$%&'*+\-.^_`|~0-9A-Za-z]+")
_FIELD_VALUE_RE = re.compile(rb"[\t\x20-\x7e\x80-\xff]*")
_CONTENT_LENGTH_RE = re.compile(rb"[0-9]{1,19}")


def _get_request(url: str) -> tuple[str, int, bytes]:
    """Return host, port and the exact credential-free GET bytes for one clean HTTPS URL."""

    if not isinstance(url, str) or _URL_RE.match(url) is None:
        raise AuditError(UNCLEAN_URL)
    try:
        parsed = urllib.parse.urlsplit(url)
        port = parsed.port or 443
    except ValueError as exc:
        raise AuditError(UNCLEAN_URL) from exc
    host = parsed.hostname or ""
    target = (parsed.path or "/") + (f"?{parsed.query}" if parsed.query else "")
    if (
        parsed.scheme != "https"
        or _HOST_RE.match(host) is None
        or parsed.username is not None
        or parsed.password is not None
        or parsed.fragment
        or _TARGET_RE.match(target) is None
    ):
        raise AuditError(UNCLEAN_URL)
    authority = host if port == 443 else f"{host}:{port}"
    request = (
        f"GET {target} HTTP/1.1\r\n"
        f"Host: {authority}\r\n"
        "Accept: application/json, application/octet-stream\r\n"
        "Accept-Encoding: identity\r\n"
        "User-Agent: kubetee-public-snp-audit/1\r\n"
        "Connection: close\r\n"
        "\r\n"
    ).encode("ascii")
    return host, port, request


def _resolve_within(host: str, port: int, deadline: Deadline) -> list[Any]:
    """Resolve on a daemon thread so a stalled lookup cannot outlast the shared budget."""

    outcome: list[Any] = []
    finished = threading.Event()

    def lookup() -> None:
        try:
            outcome.append(socket.getaddrinfo(host, port, type=socket.SOCK_STREAM))
        except (OSError, UnicodeError) as exc:
            outcome.append(exc)
        finally:
            finished.set()

    wait = deadline.remaining()
    threading.Thread(target=lookup, name="kubetee-audit-resolve", daemon=True).start()
    if not finished.wait(wait):
        raise AuditError(DEADLINE_EXPIRED)
    deadline.remaining()
    result = outcome[0] if outcome else None
    if isinstance(result, BaseException):
        raise AuditError(f"cannot resolve the public endpoint: {type(result).__name__}")
    if not isinstance(result, list) or not result:
        raise AuditError("cannot resolve the public endpoint")
    return result


def _connect_within(host: str, port: int, deadline: Deadline) -> socket.socket:
    """Connect to the first reachable address; every attempt waits only the remaining budget."""

    failure = "no address"
    for family, kind, protocol, _, address in _resolve_within(host, port, deadline):
        try:
            connection = socket.socket(family, kind, protocol)
        except OSError as exc:
            failure = type(exc).__name__
            continue
        try:
            connection.settimeout(deadline.remaining())
            connection.connect(address)
        except BaseException as exc:
            connection.close()
            if isinstance(exc, TimeoutError):
                raise AuditError(DEADLINE_EXPIRED) from exc
            if isinstance(exc, OSError):
                failure = type(exc).__name__
                continue
            raise
        return connection
    raise AuditError(f"cannot connect to the public endpoint: {failure}")


def _receive(connection: Any, deadline: Deadline, limit: int) -> bytes:
    """Receive once, waiting no longer than what remains of the shared budget."""

    connection.settimeout(deadline.remaining())
    try:
        return connection.recv(limit)
    except TimeoutError as exc:
        # The socket timeout was the remaining shared budget, so the budget is spent.
        raise AuditError(DEADLINE_EXPIRED) from exc


def _response_head(
    connection: Any, deadline: Deadline, max_bytes: int
) -> tuple[int, dict[bytes, list[bytes]], bytearray]:
    """Read and strictly parse one status line and header section; keep early body bytes.

    The receive that ends the header can also carry body bytes, so each
    receive asks for at most max_bytes + 2: the final terminator byte and no
    more than the max_bytes + 1 body bytes the body reader itself allows.
    """

    limit = min(RECEIVE_MAX_BYTES, max_bytes + 2)
    buffer = bytearray()
    end = -1
    while end < 0:
        # The CRLF CRLF can still begin in the last three bytes received, so
        # a head of exactly HEADER_MAX_BYTES stays acceptable however the
        # terminator is segmented; only a longer buffer cannot end in time.
        if len(buffer) > HEADER_MAX_BYTES + 3:
            raise AuditError(
                f"public response header section exceeds the {HEADER_MAX_BYTES}-byte limit"
            )
        chunk = _receive(connection, deadline, limit)
        if not chunk:
            raise AuditError("public endpoint closed the connection before the header ended")
        start = max(0, len(buffer) - 3)
        buffer += chunk
        end = buffer.find(b"\r\n\r\n", start)
    if end > HEADER_MAX_BYTES:
        raise AuditError(
            f"public response header section exceeds the {HEADER_MAX_BYTES}-byte limit"
        )
    status_line, *field_lines = bytes(buffer[:end]).split(b"\r\n")
    status = _STATUS_LINE_RE.fullmatch(status_line)
    if status is None:
        raise AuditError("public endpoint returned a malformed HTTP status line")
    if len(field_lines) > HEADER_MAX_FIELDS:
        raise AuditError(f"public response exceeds the {HEADER_MAX_FIELDS}-field header limit")
    fields: dict[bytes, list[bytes]] = {}
    for line in field_lines:
        name, separator, value = line.partition(b":")
        value = value.strip(b" \t")
        if (
            not separator
            or _FIELD_NAME_RE.fullmatch(name) is None
            or _FIELD_VALUE_RE.fullmatch(value) is None
        ):
            raise AuditError("public response contains a malformed header field")
        fields.setdefault(name.lower(), []).append(value)
    return int(status.group(1)), fields, buffer[end + 4 :]


def _declared_length(fields: dict[bytes, list[bytes]], max_bytes: int) -> int | None:
    """Accept only identity bytes framed by one Content-Length or by the TLS close."""

    if b"transfer-encoding" in fields:
        raise AuditError(
            "public response uses Transfer-Encoding; only a Content-Length "
            "or connection-close body is accepted"
        )
    encodings = fields.get(b"content-encoding")
    if encodings is not None and [value.lower() for value in encodings] != [b"identity"]:
        raise AuditError(
            "public response uses a Content-Encoding; only identity bytes are accepted"
        )
    lengths = fields.get(b"content-length")
    if lengths is None:
        return None
    if len(lengths) != 1 or _CONTENT_LENGTH_RE.fullmatch(lengths[0]) is None:
        raise AuditError("public endpoint returned an invalid Content-Length")
    declared = int(lengths[0])
    if declared > max_bytes:
        raise AuditError(f"public response exceeds the {max_bytes}-byte limit")
    return declared


def _response_body(
    connection: Any, deadline: Deadline, body: bytearray, declared: int | None, max_bytes: int
) -> bytes:
    """Read exactly the declared length, or to a clean close; never past max_bytes + 1."""

    if declared is not None:
        if len(body) > declared:
            raise AuditError("public response body is longer than its declared Content-Length")
        while len(body) < declared:
            chunk = _receive(connection, deadline, min(RECEIVE_MAX_BYTES, declared - len(body)))
            if not chunk:
                raise AuditError("public response body ended before its declared Content-Length")
            body += chunk
        return bytes(body)
    while len(body) <= max_bytes:
        chunk = _receive(connection, deadline, min(RECEIVE_MAX_BYTES, max_bytes - len(body) + 1))
        if not chunk:
            return bytes(body)
        body += chunk
    raise AuditError(f"public response exceeds the {max_bytes}-byte limit")


def _read_response(connection: Any, *, deadline: Deadline, max_bytes: int) -> bytes:
    """Read one bounded HTTP/1.x 200 response with one raw receive per budget check.

    No buffered reader or http.client parser is involved: a trickled header or
    body cannot stretch any wait past the shared budget, and no framing, chunk
    sizes included, can make the reader receive more than max_bytes + 1 body
    bytes. After the header, a Content-Length body is never read past its
    declared length.
    """

    if isinstance(max_bytes, bool) or not isinstance(max_bytes, int) or max_bytes < 1:
        raise AuditError("byte limit must be a positive integer")
    status, fields, body = _response_head(connection, deadline, max_bytes)
    if status != 200:
        raise AuditError(f"public endpoint returned HTTP {status}; redirects are not followed")
    declared = _declared_length(fields, max_bytes)
    result = _response_body(connection, deadline, body, declared, max_bytes)
    # Recheck the budget after the final read, including a final EOF read.
    deadline.remaining()
    return result


def _tls_get(
    url: str,
    *,
    deadline: Deadline,
    max_bytes: int,
    context: ssl.SSLContext,
    leaf_max_bytes: int | None = None,
) -> tuple[bytes, bytes]:
    """Send one GET on ONE validated TLS 1.3 connection; optionally return its leaf."""

    host, port, request = _get_request(url)
    raw = _connect_within(host, port, deadline)
    tls_socket = None
    leaf = b""
    try:
        raw.settimeout(deadline.remaining())
        # A TCP FIN without TLS close_notify is truncation, never a clean end.
        tls_socket = context.wrap_socket(raw, server_hostname=host, suppress_ragged_eofs=False)
        if tls_socket.version() != "TLSv1.3":
            raise AuditError("public TLS connection did not negotiate TLS 1.3")
        if leaf_max_bytes is not None:
            peer = tls_socket.getpeercert(binary_form=True)
            if not isinstance(peer, bytes) or not peer or len(peer) > leaf_max_bytes:
                raise AuditError("TLS leaf is missing, malformed, or exceeds its byte limit")
            leaf = peer
        tls_socket.settimeout(deadline.remaining())
        tls_socket.sendall(request)
        body = _read_response(tls_socket, deadline=deadline, max_bytes=max_bytes)
    except TimeoutError as exc:
        # Every socket timeout above was set from the remaining shared budget.
        raise AuditError(DEADLINE_EXPIRED) from exc
    finally:
        if tls_socket is not None:
            tls_socket.close()
        raw.close()
    deadline.remaining()
    return body, leaf


class HttpFetcher:
    """Fetch bounded untouched bytes over validated HTTPS without redirects."""

    def __init__(self, *, context: ssl.SSLContext | None = None, clock=time.monotonic) -> None:
        self._clock = clock
        self._context = context or build_tls_context()

    def fetch(
        self,
        url: str,
        *,
        max_bytes: int = PUBLIC_MAX_BYTES,
        timeout: float = TIMEOUT_SECONDS,
        deadline: Deadline | None = None,
    ) -> bytes:
        if not isinstance(max_bytes, int) or isinstance(max_bytes, bool) or max_bytes < 1:
            raise AuditError("byte limit must be a positive integer")
        budget = deadline or Deadline(timeout, clock=self._clock)
        try:
            body, _ = _tls_get(url, deadline=budget, max_bytes=max_bytes, context=self._context)
        except AuditError:
            raise
        # Certificate/hostname failures intentionally have no insecure fallback.
        except OSError as exc:
            raise AuditError(f"validated HTTPS fetch failed: {type(exc).__name__}") from exc
        return body


def fetch_evidence_with_leaf(
    nonce: str,
    *,
    deadline: Deadline,
    max_bytes: int = PUBLIC_MAX_BYTES,
    leaf_max_bytes: int = TLS_LEAF_MAX_BYTES,
    context: ssl.SSLContext | None = None,
) -> tuple[bytes, bytes]:
    """GET the evidence and read the server's TLS leaf on ONE validated TLS 1.3 connection.

    The gateway can serve each connection from a different attested guest with
    its own TLS key, so only the leaf of the connection that carried the
    evidence can be compared with that evidence's quote-bound key.
    """

    _require_nonce(nonce)
    tls_context = context or build_tls_context()
    try:
        return _tls_get(
            EVIDENCE_URL.format(nonce=nonce),
            deadline=deadline,
            max_bytes=max_bytes,
            context=tls_context,
            leaf_max_bytes=leaf_max_bytes,
        )
    except AuditError:
        raise
    # Certificate/hostname failures intentionally have no insecure fallback.
    except OSError as exc:
        raise AuditError(
            f"validated same-connection evidence capture failed: {type(exc).__name__}"
        ) from exc


def _json_object(text: str, label: str) -> dict[str, Any]:
    def unique_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        result: dict[str, Any] = {}
        for key, value in pairs:
            if key in result:
                # Never repeat the key: it comes from the document, which is
                # unauthenticated public input at this point.
                raise AuditError(f"{label} contains a duplicate JSON key")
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


def _read_bounded_bytes(path: str | Path, max_bytes: int, *, private: bool = False) -> bytes:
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
            raise AuditError(
                "private state file must be owner-only: owned by this user, "
                "with no group or other permissions"
            )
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
        return b"".join(chunks)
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


def _read_bounded_text(path: str | Path, max_bytes: int, *, private: bool = False) -> str:
    """Read a bounded regular file as strict UTF-8 text."""

    try:
        return _read_bounded_bytes(path, max_bytes, private=private).decode(
            "utf-8", errors="strict"
        )
    except UnicodeDecodeError as exc:
        raise AuditError("input is not valid UTF-8") from exc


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


def _u64(value: Any) -> bool:
    return type(value) is int and 0 <= value <= 2**64 - 1


def _spl(value: Any) -> bool:
    return type(value) is int and 0 <= value <= 255


def _check_reference_header(reference: dict[str, Any], now: datetime) -> int:
    """Check the reference's own schema, status, not_before and version; return the version.

    The pinned verifier checks the same fields after the signature verifies;
    this is the same rule applied to the same bytes, before any verifier run.
    Messages are fixed: they never repeat document content.
    """

    if reference.get("schema") != REFERENCE_SCHEMA:
        raise AuditError(f"reference schema must be exactly {REFERENCE_SCHEMA!r}")
    if reference.get("status") != "active":
        raise AuditError("reference status must be exactly 'active'")
    version = reference.get("version")
    if not _u64(version):
        raise AuditError("reference version must be a nonnegative u64 integer")
    if _aware_time(reference.get("not_before"), "reference not_before") > now:
        raise AuditError("reference not_before must not be after the comparison time")
    return version


def _check_snp_platform(evidence: dict[str, Any], reference: dict[str, Any]) -> None:
    """Hold the report's policy, VMPL and every TCB version to the signed reference.

    The AMD report signature covers these report fields, and the pinned
    verifier makes the same comparisons; this repeats them on the same bytes as
    defense in depth. It authenticates nothing itself.
    """

    report = _object_at(evidence, ("evidence", "snp", "attestation_report"))
    policy = report.get("policy")
    if not _u64(policy):
        raise AuditError("evidence report policy must be a nonnegative u64 integer")
    if policy & POLICY_DEBUG:
        raise AuditError("evidence report policy allows debugging (bit 19 set)")
    if policy & POLICY_MIGRATE_MA:
        raise AuditError("evidence report policy allows a migration agent (bit 18 set)")
    if report.get("vmpl") != 0 or type(report.get("vmpl")) is not int:
        raise AuditError("evidence report vmpl must be exactly 0")

    signed_policy = _object_at(reference, ("snp", "policy"))
    if set(signed_policy) != POLICY_FIELDS:
        raise AuditError("reference snp.policy must have exactly the published policy fields")
    text = signed_policy["guest_policy"]
    if not isinstance(text, str) or re.fullmatch(r"0x[0-9a-f]{16}", text) is None:
        raise AuditError("reference snp.policy.guest_policy must be 0x and 16 lowercase hex digits")
    expected = int(text, 16)
    flags = {
        name: signed_policy[name] for name in ("debug_allowed", "migrate_ma_allowed", "smt_allowed")
    }
    if any(type(value) is not bool for value in flags.values()):
        raise AuditError("reference snp.policy flags must be booleans")
    if flags["debug_allowed"] or flags["migrate_ma_allowed"]:
        raise AuditError("reference snp.policy must not allow debugging or a migration agent")
    abi = (signed_policy["guest_abi_major"], signed_policy["guest_abi_minor"])
    if not all(_spl(value) for value in abi):
        raise AuditError("reference snp.policy ABI fields must be integers 0..255")
    if (
        bool(expected & POLICY_DEBUG) != flags["debug_allowed"]
        or bool(expected & POLICY_MIGRATE_MA) != flags["migrate_ma_allowed"]
        or bool(expected & POLICY_SMT) != flags["smt_allowed"]
        or (expected >> 8) & 0xFF != abi[0]
        or expected & 0xFF != abi[1]
    ):
        raise AuditError("reference snp.policy fields disagree with its guest_policy")
    if policy != expected:
        raise AuditError("evidence report policy is not the signed guest_policy")
    vmpl = reference.get("snp", {}).get("vmpl")
    if type(vmpl) is not int or vmpl != 0:
        raise AuditError("reference snp.vmpl must be exactly 0")

    minimum = _object_at(reference, ("snp", "tcb"))
    if set(minimum) != {"source", *TCB_FIELDS} or not isinstance(minimum["source"], str):
        raise AuditError("reference snp.tcb must have exactly source and the four SPL fields")
    for version in TCB_VERSIONS:
        tcb = _object_at(report, (version,))
        if tcb.get("fmc") is not None:
            raise AuditError(f"evidence {version} has an fmc SPL the reference has no minimum for")
        # Component by component: a higher earlier SPL never excuses a lower later one.
        for name in TCB_FIELDS:
            if not _spl(minimum[name]) or not _spl(tcb.get(name)):
                raise AuditError(f"{version} and reference snp.tcb SPLs must be integers 0..255")
            if tcb[name] < minimum[name]:
                raise AuditError(f"evidence {version} is below the signed snp.tcb minimum")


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
    _check_reference_header(reference, now)
    _check_snp_platform(evidence, reference)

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


def _os_failure(what: str, exc: OSError) -> AuditError:
    """A fixed error for a failed descriptor open: the exception class, never the path.

    O_NOFOLLOW refuses a symlink as ENOTDIR or ELOOP, depending on the
    platform; say so, since the class name alone does not.
    """

    reason = type(exc).__name__
    if exc.errno in (errno.ENOTDIR, errno.ELOOP):
        reason += "; every path component must be a real directory, not a symlink"
    return AuditError(f"cannot open {what}: {reason}")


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
        raise _os_failure("capture output directory", exc) from exc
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
        "schema": REQUEST_SCHEMA,
        "nonce": selected_nonce,
        "evidence_url": evidence_url,
        "network": REQUEST_NETWORK,
    }
    files = dict(captures)
    files["request.json"] = _json_bytes(request)
    manifest = {
        "schema": CAPTURE_SCHEMA,
        "files": [
            {
                "path": name,
                "size": len(body),
                "sha256": hashlib.sha256(body).hexdigest(),
            }
            for name, body in sorted(files.items())
        ],
        "note": CAPTURE_NOTE,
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
) -> bool:
    """Whether the caller gave an EAR policy. A partial one is an error, never none."""

    supplied = any(value is not None for value in (ear_jwks, ear_issuer, ear_profile))
    if not supplied:
        return False
    if not ear_present:
        raise AuditError("EAR policy inputs require evidence with an EAR")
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
    return True


def _check_label(name: str) -> str:
    """A check name safe to repeat in an error: only names the verifier prints."""

    return name if name in KNOWN_CHECK_NAMES else "an unrecognized check"


# Checks whose whole PASS line is pinned, as an exact line or a pattern.
EXACT_PASS_LINES: dict[str, str] = {
    "amd-signing-key": AMD_SIGNING_KEY_PASS,
    "deployment-config": DEPLOYMENT_CONFIG_PASS,
    "key-possession": KEY_POSSESSION_PASS,
    "protocol-label": PROTOCOL_LABEL_PASS,
    "reference-signature": REFERENCE_SIGNATURE_PASS,
    "registry-signature": REGISTRY_SIGNATURE_PASS,
    "request-binding": REQUEST_BINDING_PASS,
    "snp-vmpl": VMPL_PASS,
    "tls-key-custody": TLS_KEY_CUSTODY_PASS,
}
PATTERN_PASS_LINES: dict[str, re.Pattern[str]] = {
    "amd-chain": AMD_CHAIN_PASS_RE,
    "amd-revocation": AMD_REVOCATION_PASS_RE,
    "registry-anti-rollback": REGISTRY_ROLLBACK_PASS_RE,
    "reference-anti-rollback": REFERENCE_ROLLBACK_PASS_RE,
    "snp-guest-policy": GUEST_POLICY_PASS_RE,
    "snp-tcb-minimum": TCB_PASS_RE,
}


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
    ear_policy = _validate_ear_policy(ear_present, ear_jwks, ear_issuer, ear_profile)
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
            elif name in EXACT_PASS_LINES:
                if line != EXACT_PASS_LINES[name]:
                    raise AuditError(f"{name} has an invalid pinned-verifier PASS shape")
            elif name in PATTERN_PASS_LINES:
                if PATTERN_PASS_LINES[name].fullmatch(line) is None:
                    raise AuditError(f"{name} has an invalid pinned-verifier PASS shape")
            elif name == "reference-measurement":
                if line != CURRENT_TUPLE_PASS and RELEASE_ENTRY_PASS_RE.fullmatch(line) is None:
                    raise AuditError(
                        "reference-measurement has an invalid pinned-verifier PASS shape"
                    )
            elif name not in REQUIRED_CHECKS:
                raise AuditError(f"unexpected extra PASS check: {_check_label(name)}")
            if name in passed:
                raise AuditError(f"duplicate PASS check {_check_label(name)}")
            passed.add(name)
            continue
        if line in (ABSENT_EAR, UNCHECKED_EAR):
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
            # The verifier report is not authenticated: name only known checks.
            name = line.split(" ", 2)[1]
            raise AuditError(f"unexpected SKIP for {_check_label(name)}")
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
    if ear_policy:
        if PRESENT_EAR_PASS_RE.fullmatch(ear_outcomes[0]) is None:
            raise AuditError("trustee-ear PASS is required when an EAR policy is given")
    elif ear_present:
        if ear_outcomes != [UNCHECKED_EAR]:
            raise AuditError(
                "trustee-ear must be the exact not-checked SKIP when evidence contains an EAR "
                "and no EAR policy is given"
            )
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


def _pass_line(report: str, pattern: re.Pattern[str]) -> re.Match[str]:
    """The one PASS line check_verdict already required, as a match."""

    matches = [m for m in map(pattern.fullmatch, report.splitlines()) if m is not None]
    if len(matches) != 1:
        raise AuditError("verifier output must contain exactly one pinned PASS line per check")
    return matches[0]


def _check_report_values(
    report: str,
    evidence: dict[str, Any],
    reference: dict[str, Any],
    registry: dict[str, Any],
) -> tuple[int, int]:
    """Bind the values the verifier authenticated to the captured documents.

    accept persists the registry and reference versions, so each must be the
    one the verifier's signature-checked rollback line names: a version the
    verifier did not authenticate is never persisted. The policy and TCB lines
    must name the captured report's own fields and the reference's minimum.
    Returns the registry and reference versions.
    """

    registry_version = _registry_version(registry)
    rollback = _pass_line(report, REGISTRY_ROLLBACK_PASS_RE)
    if int(rollback.group(1)) != registry_version:
        raise AuditError(
            "verifier registry-anti-rollback revision is not the captured registry version"
        )
    reference_version = _check_reference_version(reference)
    fresh = _pass_line(report, REFERENCE_ROLLBACK_PASS_RE)
    if int(fresh.group(1)) != reference_version or fresh.group(2) != reference.get("not_before"):
        raise AuditError(
            "verifier reference-anti-rollback line is not the captured reference version"
        )
    snp_report = _object_at(evidence, ("evidence", "snp", "attestation_report"))
    policy = _pass_line(report, GUEST_POLICY_PASS_RE)
    if int(policy.group(1), 16) != snp_report.get("policy"):
        raise AuditError("verifier snp-guest-policy line is not the captured report policy")
    tcb = _pass_line(report, TCB_PASS_RE)
    values = [int(group) for group in tcb.groups()]
    reported = _object_at(snp_report, ("reported_tcb",))
    minimum = _object_at(reference, ("snp", "tcb"))
    if values != [reported.get(name) for name in TCB_FIELDS] + [
        minimum.get(name) for name in TCB_FIELDS
    ]:
        raise AuditError(
            "verifier snp-tcb-minimum line is not the captured reported_tcb and signed minimum"
        )
    return registry_version, reference_version


def _crl_time(text: str) -> datetime:
    try:
        return datetime.strptime(text, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
    except ValueError as exc:
        raise AuditError("verifier amd-revocation CRL is not current at this time") from exc


def _wall_clock() -> datetime:
    """The system clock, read apart from any caller-chosen comparison time."""

    return datetime.now(timezone.utc)


def _check_amd_revocation(report: str, now: datetime) -> None:
    """Require the CRL the verifier checked to fit the chain and this time.

    The CRL is not a captured file: the verifier fetches it, checks its
    signature against the pinned AMD root key and prints its product and
    window. The helper requires that product to be the one the amd-chain line
    names and the window to contain the helper's own time, so a report made
    with a CRL that has since gone stale is not accepted. The comparison time
    can be set with --now, so the list must also not be stale on the system
    clock: a backdated --now cannot make an expired list current.
    """

    chain = _pass_line(report, AMD_CHAIN_PASS_RE)
    revocation = _pass_line(report, AMD_REVOCATION_PASS_RE)
    if revocation.group(1) != chain.group(1):
        raise AuditError(
            "verifier amd-revocation line is not for the product of the amd-chain line"
        )
    # Group 2 is the decimal CRL number (absent for the 0x form).
    this_update = _crl_time(revocation.group(3))
    next_update = _crl_time(revocation.group(4))
    if not this_update <= now < next_update or next_update <= _wall_clock():
        raise AuditError("verifier amd-revocation CRL is not current at this time")


def _check_reference_version(reference: Any) -> int:
    if not isinstance(reference, dict) or not _u64(reference.get("version")):
        raise AuditError("signed reference version must be a nonnegative u64 integer")
    return reference["version"]


def _registry_version(registry: Any) -> int:
    if not isinstance(registry, dict):
        raise AuditError("registry must be a JSON object")
    version = registry.get("version")
    if type(version) is not int or not 0 <= version <= 2**64 - 1:
        raise AuditError("signed registry version must be a nonnegative u64 integer")
    return version


def _validate_state(
    state: Any, *, nonce_cap: int = STATE_NONCE_CAP, schema: str = STATE_SCHEMA
) -> dict[str, Any]:
    """Validate audit state; PREVIOUS_STATE_SCHEMA is checked exactly as 0.2.0 checked it."""

    top_fields = {"schema", "max_registry_version", "accepted"}
    if schema == STATE_SCHEMA:
        # The 0.2.0 schema kept no reference-version floor.
        top_fields.add("max_reference_version")
    if not isinstance(state, dict):
        raise AuditError("audit state must exactly match the production state schema")
    if state.get("schema") != schema:
        if schema == STATE_SCHEMA and state.get("schema") == UNRELEASED_STATE_SCHEMA:
            raise AuditError(
                "audit state schema kubetee.public-snp-state/2 is from an unreleased 0.3.0 "
                "candidate and is not read; bootstrap a new state (runbook step 4)"
            )
        raise AuditError("audit state schema is missing or unsupported")
    if set(state) != top_fields:
        raise AuditError("audit state must exactly match the production state schema")
    maximum = state["max_registry_version"]
    if not _u64(maximum):
        raise AuditError("audit state registry floor must be a nonnegative u64 integer")
    reference_maximum = state.get("max_reference_version", 0)
    if not _u64(reference_maximum):
        raise AuditError("audit state reference floor must be a nonnegative u64 integer")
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
    if schema == STATE_SCHEMA:
        # The 0.2.0 schema bound no TLS leaf and recorded no reference version.
        expected_fields.update({"tls_leaf_sha256", "reference_version"})
    seen: set[str] = set()
    previous_time: datetime | None = None
    previous_version = -1
    previous_reference_version = -1
    leaf_bound = False
    reference_bound = False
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
        if schema == STATE_SCHEMA:
            reference_version = entry["reference_version"]
            # Entries carried from a 0.2.0 state recorded none and precede every other.
            if reference_version is not None or reference_bound:
                if not _u64(reference_version) or reference_version > reference_maximum:
                    raise AuditError(
                        "accepted reference version is negative, invalid, or above the floor"
                    )
                if reference_version < previous_reference_version:
                    raise AuditError("accepted reference versions must be nondecreasing")
                previous_reference_version = reference_version
                reference_bound = True
        accepted_at = _aware_time(entry["accepted_at"], "accepted_at")
        if previous_time is not None and accepted_at < previous_time:
            raise AuditError("accepted timestamps must be nondecreasing")
        previous_time = accepted_at
        for field in expected_fields - {
            "accepted_at",
            "nonce",
            "registry_version",
            "reference_version",
        }:
            value = entry[field]
            # Entries carried from a 0.2.0 state bound no leaf and precede every other.
            if field == "tls_leaf_sha256" and value is None and not leaf_bound:
                continue
            if not isinstance(value, str) or re.fullmatch(r"sha256:[0-9a-f]{64}", value) is None:
                raise AuditError(f"accepted {field} must be a SHA-256 digest")
        leaf_bound = leaf_bound or entry.get("tls_leaf_sha256") is not None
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
            raise _os_failure("audit state lock", exc) from exc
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

    try:
        parent_fd, leaf = _open_private_parent(path)
    except OSError as exc:
        # For example a parent swapped for a symlink; nothing has been written.
        raise _os_failure("the state parent directory", exc) from exc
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


def _operator_floor(value: Any, label: str) -> int:
    if not _u64(value):
        raise AuditError(f"{label} must be a nonnegative u64 integer")
    return value


def init_state(
    state_path: str | Path,
    *,
    min_revision: int = 0,
    min_reference_version: int = 0,
    stream_factory: Callable[[int, str], Any] = _capture_stream,
) -> dict[str, Any]:
    """Bootstrap operator floors; this is explicitly not an accepted attestation.

    The floors are the operator's own numbers (0 by default). No registry or
    reference is read: a version is persisted only by accept, after the
    pinned verifier authenticated it.
    """

    state = {
        "schema": STATE_SCHEMA,
        "max_registry_version": _operator_floor(min_revision, "registry floor"),
        "max_reference_version": _operator_floor(min_reference_version, "reference floor"),
        "accepted": [],
    }
    _validate_state(state)
    _write_state_atomic(state_path, state, replace=False, stream_factory=stream_factory)
    return state


def _load_previous_state(path: str | Path) -> dict[str, Any]:
    """Read a 0.2.0 state file under the state-file rules; validate it as 0.2.0 did.

    Every error is fixed and echoes no file content.
    """

    try:
        text = _read_bounded_text(path, STATE_MAX_BYTES, private=True)
    except AuditError as exc:
        raise AuditError(f"cannot use previous state: {exc}") from exc
    try:
        document = _json_object(text, "previous state")
    except AuditError:
        # The strict parser's own messages can echo a duplicated key.
        raise AuditError(
            "cannot use previous state: it is not a strict duplicate-free JSON object"
        ) from None
    try:
        return _validate_state(document, schema=PREVIOUS_STATE_SCHEMA)
    except AuditError as exc:
        raise AuditError(f"cannot use previous state: {exc}") from exc


def _is_one_existing_file(first: str | Path, second: str | Path) -> bool:
    """Whether two paths name one existing file by (st_dev, st_ino); no final symlink followed."""

    try:
        one = os.stat(first, follow_symlinks=False)
        two = os.stat(second, follow_symlinks=False)
    except OSError:
        return False
    return (one.st_dev, one.st_ino) == (two.st_dev, two.st_ino)


def init_state_from_previous(
    state_path: str | Path,
    previous_state_path: str | Path,
    *,
    min_revision: int = 0,
    min_reference_version: int = 0,
    stream_factory: Callable[[int, str], Any] = _capture_stream,
) -> tuple[dict[str, Any], int]:
    """Bootstrap state that carries a 0.2.0 state's registry floor and accepted nonces.

    The registry floor is the larger of the old floor and the operator's
    min_revision; no registry is read, so nothing unauthenticated becomes a
    floor. 0.2.0 kept no reference floor: it starts at min_reference_version.
    The old entries keep their nonces for accept's replay check; 0.2.0 bound
    no TLS leaf and recorded no reference version, so their tls_leaf_sha256
    and reference_version are null. The old file is only read, and the new state is
    created only where none exists. All of it runs under the state lock that
    accept takes, which 0.2.0's accept took too, so an accept still running
    cannot commit over the new state. Returns the new state and the old floor.
    """

    with _exclusive_state_lock(state_path):
        # Two spellings of one path, or a hard link, also name the new state.
        if os.path.normpath(os.fspath(previous_state_path)) == os.path.normpath(
            os.fspath(state_path)
        ) or _is_one_existing_file(previous_state_path, state_path):
            raise AuditError("previous state must be a different file from the new state")
        previous = _load_previous_state(previous_state_path)
        floor = previous["max_registry_version"]
        state = {
            "schema": STATE_SCHEMA,
            "max_registry_version": max(_operator_floor(min_revision, "registry floor"), floor),
            "max_reference_version": _operator_floor(min_reference_version, "reference floor"),
            "accepted": [
                dict(entry, tls_leaf_sha256=None, reference_version=None)
                for entry in previous["accepted"]
            ],
        }
        _validate_state(state)
        _write_state_atomic(state_path, state, replace=False, stream_factory=stream_factory)
        return state, floor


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


def _check_capture_manifest(manifest: dict[str, Any], captured: dict[str, bytes]) -> None:
    """Require a manifest of this version's format and each bound input's exact bytes.

    The manifest is local bookkeeping, not authentication: it catches a file
    changed after collect without a matching manifest change. Its schema
    refuses the captures 0.2.0 collected, whose leaf came from a separate
    TLS handshake.
    """

    files = manifest.get("files")
    if (
        set(manifest) != {"schema", "files", "note"}
        or manifest["schema"] != CAPTURE_SCHEMA
        or manifest["note"] != CAPTURE_NOTE
        or not isinstance(files, list)
        or len(files) != len(CAPTURE_FILES)
    ):
        raise AuditError(OTHER_MANIFEST)
    entries: dict[str, dict[str, Any]] = {}
    for entry in files:
        if (
            not isinstance(entry, dict)
            or set(entry) != {"path", "size", "sha256"}
            or entry["path"] not in CAPTURE_FILES
            or entry["path"] in entries
        ):
            raise AuditError(OTHER_MANIFEST)
        entries[entry["path"]] = entry
    for name in CAPTURE_FILES:
        body = captured[name]
        entry = entries[name]
        if (
            type(entry["size"]) is not int
            or entry["size"] != len(body)
            or entry["sha256"] != hashlib.sha256(body).hexdigest()
        ):
            raise AuditError(f"{name} does not match the capture manifest")


def _check_capture_request(request: dict[str, Any]) -> None:
    """Require exactly the request.json fields, schema and network that collect writes.

    0.2.0's request named a separate TLS handshake for the leaf. Every error is
    one fixed message that echoes no request content.
    """

    if (
        set(request) != REQUEST_FIELDS
        or request["schema"] != REQUEST_SCHEMA
        or request["network"] != REQUEST_NETWORK
    ):
        raise AuditError(OTHER_REQUEST)


def decode_pkix_pubkey(value: str) -> bytes:
    """Decode a statement's pkix_pubkey_b64url as the pinned verifier does.

    binding.rs decode_pkix_pubkey at the pin rejects only an empty value, trims
    Unicode white space, pads to a multiple of four, then decodes canonical
    unpadded URL-safe base64 of the value without its trailing "=", else
    canonical padded standard base64; base64 0.23 rejects nonzero trailing bits
    in both. The error is fixed and never echoes the value.
    """

    if value:
        padded = value.strip(RUST_WHITE_SPACE)
        padded += "=" * (-len(padded) % 4)
        body = padded.rstrip("=")
        if BASE64_URL_SAFE_RE.fullmatch(body) and len(body) % 4 != 1:
            raw = base64.urlsafe_b64decode(body + "=" * (-len(body) % 4))
            if base64.urlsafe_b64encode(raw).rstrip(b"=") == body.encode("ascii"):
                return raw
        if BASE64_STANDARD_RE.fullmatch(padded):
            raw = base64.b64decode(padded, validate=True)
            if base64.b64encode(raw) == padded.encode("ascii"):
                return raw
    raise AuditError("evidence pkix_pubkey_b64url is not valid base64")


def _der_element(der: bytes, start: int, end: int) -> tuple[int, int, int]:
    """Return the tag, content start and content end of the DER element at start.

    Only a definite length in its shortest form that ends by `end` is DER: a
    long form needs a nonzero first octet and a value of at least 0x80, which
    also rejects the indefinite form 0x80. The caller compares the one-byte
    tag, so a multi-byte tag can never match.
    """

    if end - start < 2:
        raise AuditError(LEAF_DER_ERROR)
    tag, length = der[start], der[start + 1]
    position = start + 2
    if length & 0x80:
        count = length & 0x7F
        if end - position < count or (count and der[position] == 0):
            raise AuditError(LEAF_DER_ERROR)
        length = int.from_bytes(der[position : position + count], "big")
        position += count
        if length < 0x80:
            raise AuditError(LEAF_DER_ERROR)
    if length > end - position:
        raise AuditError(LEAF_DER_ERROR)
    return tag, position, position + length


def leaf_spki(der: bytes) -> bytes:
    """Return the DER SubjectPublicKeyInfo of a DER X.509 certificate.

    A fixed walk, bounded by TLS_LEAF_MAX_BYTES: Certificate (exactly
    tbsCertificate, signatureAlgorithm and signatureValue), then the
    TBSCertificate fields up to subjectPublicKeyInfo, then that SPKI's
    algorithm and key. It reads at most three levels and never recurses, so
    nesting cannot exhaust the stack. Every failure is one fixed error that
    echoes no leaf bytes.
    """

    if len(der) > TLS_LEAF_MAX_BYTES:
        raise AuditError(LEAF_DER_ERROR)
    tag, start, end = _der_element(der, 0, len(der))
    if tag != 0x30 or end != len(der):
        raise AuditError(LEAF_DER_ERROR)
    tbs_tag, tbs_start, tbs_end = _der_element(der, start, end)
    algorithm_tag, _, algorithm_end = _der_element(der, tbs_end, end)
    signature_tag, _, signature_end = _der_element(der, algorithm_end, end)
    if (tbs_tag, algorithm_tag, signature_tag) != (0x30, 0x30, 0x03) or signature_end != end:
        raise AuditError(LEAF_DER_ERROR)
    tag, _, position = _der_element(der, tbs_start, tbs_end)
    if tag == 0xA0:  # [0] EXPLICIT version, absent for v1
        tag, _, position = _der_element(der, position, tbs_end)
    if tag != 0x02:  # serialNumber
        raise AuditError(LEAF_DER_ERROR)
    for _ in range(4):  # signature, issuer, validity, subject
        tag, _, position = _der_element(der, position, tbs_end)
        if tag != 0x30:
            raise AuditError(LEAF_DER_ERROR)
    spki_tag, spki_start, spki_end = _der_element(der, position, tbs_end)
    if spki_tag != 0x30:
        raise AuditError(LEAF_DER_ERROR)
    algorithm_tag, _, algorithm_end = _der_element(der, spki_start, spki_end)
    key_tag, _, key_end = _der_element(der, algorithm_end, spki_end)
    if (algorithm_tag, key_tag) != (0x30, 0x03) or key_end != spki_end:
        raise AuditError(LEAF_DER_ERROR)
    return der[position:spki_end]


def _check_tls_leaf_key(leaf: bytes, evidence: dict[str, Any]) -> None:
    """Require the stored leaf's key to be the quote-bound key the evidence names.

    The pinned verifier compares SHA-256 of the leaf's DER SPKI with SHA-256 of
    the v2 statement's decoded pkix_pubkey_b64url (tls-key-custody), and with
    the first keyset tls_public_keys spki_sha256 for its TLS domain, any leading
    "sha256:" removed and lowercased (the SPKI pin, binding.rs at the pin). It
    checks only the leaf it is given; this checks the leaf collect stored.
    """

    statement_error = (
        "evidence bindings.report_data_statement must be a JSON object "
        "with a pkix_pubkey_b64url string"
    )
    text = _object_at(evidence, ("bindings",)).get("report_data_statement")
    if not isinstance(text, str):
        raise AuditError(statement_error)
    try:
        statement = _json_object(text, "statement")
    except AuditError:
        raise AuditError(statement_error) from None
    key = statement.get("pkix_pubkey_b64url")
    if not isinstance(key, str):
        raise AuditError(statement_error)
    bound = hashlib.sha256(decode_pkix_pubkey(key)).hexdigest()

    entries = _object_at(evidence, ("keyset",)).get("tls_public_keys")
    if not isinstance(entries, list):
        raise AuditError("evidence keyset.tls_public_keys must be a list")
    pinned = None
    for entry in entries:
        if not (
            isinstance(entry, dict)
            and isinstance(entry.get("domain"), str)
            and isinstance(entry.get("spki_sha256"), str)
        ):
            raise AuditError(
                "evidence keyset.tls_public_keys entries need string domain and spki_sha256"
            )
        if pinned is None and entry["domain"] == TLS_DOMAIN:
            pinned = entry["spki_sha256"]
    if pinned is None:
        raise AuditError(f"evidence keyset names no TLS key for {TLS_DOMAIN}")
    while pinned.startswith("sha256:"):
        pinned = pinned[len("sha256:") :]

    served = hashlib.sha256(leaf_spki(leaf)).hexdigest()
    if served != bound:
        raise AuditError("tls_leaf.der key is not the quote-bound key in the evidence")
    if served != pinned.lower():
        raise AuditError(f"tls_leaf.der key is not the keyset tls_public_keys key for {TLS_DOMAIN}")


def _check_report_keyset_digest(report: str, evidence: dict[str, Any]) -> None:
    """Require the report's keyset_digest line to name this evidence's keyset digest.

    The pinned verifier prints bindings.keyset_digest only after recomputing it
    from the evidence's keyset, so a report run on evidence with another keyset
    names another digest. check_verdict has already required exactly one line.
    """

    digest = _object_at(evidence, ("bindings",)).get("keyset_digest")
    if not isinstance(digest, str) or SHA256_DIGEST_RE.fullmatch(digest) is None:
        raise AuditError(
            "evidence bindings.keyset_digest must be sha256: and 64 lowercase hex digits"
        )
    if f"keyset_digest {digest}" not in report.splitlines():
        raise AuditError("verifier report keyset_digest is not the evidence bindings.keyset_digest")


def verify_audit_inputs(
    *,
    request_path: str | Path,
    evidence_path: str | Path,
    reference_path: str | Path,
    registry_path: str | Path,
    tls_leaf_path: str | Path,
    manifest_path: str | Path,
    report_path: str | Path,
    now: datetime,
    ear_jwks: Any = None,
    ear_issuer: str | None = None,
    ear_profile: str | None = None,
    notes: list[str] | None = None,
) -> tuple[str, int, int, dict[str, str]]:
    """Bind a report to exact bounded inputs, returning only acceptance metadata.

    Returns the nonce, the registry and reference versions the verifier
    authenticated, and the input digests. Appends to notes what the covered
    report left unchecked.
    """

    request, request_raw = _document_with_bytes(request_path, "capture request")
    evidence, evidence_raw = _document_with_bytes(evidence_path, "evidence")
    reference, reference_raw = _document_with_bytes(reference_path, "reference")
    registry, registry_raw = _document_with_bytes(registry_path, "registry")
    leaf = _read_bounded_bytes(tls_leaf_path, TLS_LEAF_MAX_BYTES)
    if not leaf:
        raise AuditError("TLS leaf is missing, malformed, or exceeds its byte limit")
    manifest = _json_object(
        _read_bounded_text(manifest_path, MANIFEST_MAX_BYTES), "capture manifest"
    )
    report_raw = _read_bounded_text(report_path, PUBLIC_MAX_BYTES).encode("utf-8")
    report = report_raw.decode("utf-8")
    _check_capture_manifest(
        manifest,
        {
            "evidence.json": evidence_raw,
            "reference.json": reference_raw,
            "registry.json": registry_raw,
            "request.json": request_raw,
            "tls_leaf.der": leaf,
        },
    )
    _check_capture_request(request)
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
    _check_tls_leaf_key(leaf, evidence)
    check_verdict(
        report,
        no_tdx_guard_passed=guard["no_tdx_relay"],
        ear_present=guard["ear_present"],
        ear_jwks=ear_jwks,
        ear_issuer=ear_issuer,
        ear_profile=ear_profile,
    )
    _check_report_keyset_digest(report, evidence)
    _check_amd_revocation(report, now)
    registry_version, reference_version = _check_report_values(
        report, evidence, reference, registry
    )
    # check_verdict allows this line only for evidence with a token and no policy.
    if notes is not None and UNCHECKED_EAR in report.splitlines():
        notes.append(UNCHECKED_EAR_NOTE)
    return (
        nonce,
        registry_version,
        reference_version,
        {
            "request_sha256": _digest(request_raw),
            "evidence_sha256": _digest(evidence_raw),
            "reference_sha256": _digest(reference_raw),
            "registry_sha256": _digest(registry_raw),
            "tls_leaf_sha256": _digest(leaf),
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
    tls_leaf_path: str | Path,
    manifest_path: str | Path,
    report_path: str | Path,
    now: datetime,
    ear_jwks: Any = None,
    ear_issuer: str | None = None,
    ear_profile: str | None = None,
    notes: list[str] | None = None,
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
        nonce, version, reference_version, digests = verify_audit_inputs(
            request_path=request_path,
            evidence_path=evidence_path,
            reference_path=reference_path,
            registry_path=registry_path,
            tls_leaf_path=tls_leaf_path,
            manifest_path=manifest_path,
            report_path=report_path,
            now=now,
            ear_jwks=ear_jwks,
            ear_issuer=ear_issuer,
            ear_profile=ear_profile,
            notes=notes,
        )
        previous_floor = current["max_registry_version"]
        if version < previous_floor:
            raise AuditError("signed registry version is below the accepted monotonic floor")
        reference_floor = current["max_reference_version"]
        if reference_version < reference_floor:
            raise AuditError("signed reference version is below the accepted monotonic floor")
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
            "reference_version": reference_version,
            **digests,
        }
        updated = {
            "schema": STATE_SCHEMA,
            "max_registry_version": max(previous_floor, version),
            "max_reference_version": max(reference_floor, reference_version),
            "accepted": [*current["accepted"], entry][-nonce_cap:],
        }
        _validate_state(updated, nonce_cap=nonce_cap)
        _write_state_atomic(state_path, updated, replace=True, stream_factory=stream_factory)
        return updated


# --- The gateway's attested configuration -----------------------------------
#
# HOST_DATA in the AMD-signed report is the first 32 bytes of SHA-384 over the
# gateway's exact InitData TOML. The Kata agent policy inside that TOML pins the
# litellm container's argv (a startup script that refuses a config.yaml whose
# SHA-256 is not KUBETEE_CONFIG_SHA256, then serves that file) and its
# environment (the KUBETEE_CONFIG_SHA256 value). kubetee.ai publishes both
# documents per host_data; this check needs no signature over them, because
# the verified report is the trust root.

CONFIG_URL = "https://kubetee.ai/.well-known/tee-gateway-configs/{host_data}/{name}"
CONFIG_DOCUMENTS = ("initdata.toml", "config.yaml")
CONFIG_MAX_BYTES = 1024 * 1024
GATEWAY_ROLE = "litellm"
GATEWAY_CONTAINER = "litellm"
CONFIG_DIGEST_ENV = "KUBETEE_CONFIG_SHA256"
POLICY_DATA_MARKER = "\npolicy_data := "
SERVED_CONFIG = "/run/kubetee-confidential/config.yaml"
# The startup script lines that make KUBETEE_CONFIG_SHA256 binding: it reads
# the mounted file, exits on a digest mismatch and serves only that copy.
CONFIG_STARTUP_LINES = (
    'config = open("/etc/litellm/config.yaml", "rb").read()',
    'if hashlib.sha256(config).hexdigest() != env["KUBETEE_CONFIG_SHA256"]:',
    f'write("{SERVED_CONFIG}", config, 0o444)',
)
# The startup script and the agent policy rules (policy.rego before its
# policy_data block) decide whether the pinned KUBETEE_CONFIG_SHA256 is
# enforced, and no structural check can prove that of arbitrary code. This
# version accepts only the ones it reviewed, by SHA-256 of their exact text:
# the script reads the mounted config, exits on a digest mismatch and starts
# the gateway on the verified copy only; the rules admit a container only with
# its pinned argv and exact environment, and deny exec, file copies and stdin
# writes by default. A gateway release that changes either one is reported as
# not verified until a version of this skill that reviewed it is installed.
# The startup digest covers the whole argv (interpreter, script and every
# argument after it): SHA-256 of its compact JSON array,
# json.dumps(args, separators=(",", ":")), ASCII-escaped.
REVIEWED_STARTUP_SHA256 = frozenset(
    {"c37cecfe63c9fa997d35106a76d79b240943ccb0c5525912d04589f35d88c320"}
)
REVIEWED_POLICY_RULES_SHA256 = frozenset(
    {"340b1b97594e9967fc92113fe46b3605201b84c6d1790ff18e9f36dacb1e5267"}
)
# Requests the rules must deny by default, checked as defense in depth.
DENIED_BY_DEFAULT = (
    "CreateContainerRequest",
    "ExecProcessRequest",
    "CopyFileRequest",
    "WriteStreamRequest",
)
NEVER_ALLOWED_BY_DEFAULT = ("AllowRequestsFailingPolicy", "SetPolicyRequest")
# The per-pod variables the rules admit by pattern; each pattern must be
# anchored to its own name so none can admit another KUBETEE_CONFIG_SHA256.
POD_ENV_PATTERNS = {
    "hostname_regex": "^HOSTNAME=",
    "pod_name_regex": "^POD_NAME=",
    "initdata_env_regex": "^KUBETEE_INITDATA_B64=",
}
IMAGE_REF_RE = re.compile(
    r"ghcr\.io/kubetee-ai/litellm-database:[A-Za-z0-9._+-]+@sha256:[0-9a-f]{64}\Z"
)
HEX64_RE = re.compile(r"[0-9a-f]{64}\Z")
# The exact layout the release chain generates (encode-initdata.py assemble):
# three TOML literal multi-line strings that cannot contain ''' themselves.
_LITERAL = r"'''\n((?:(?!''')[^\x00-\x08\x0b-\x1f\x7f])*)\n'''\n"
INITDATA_RE = re.compile(
    r'algorithm = "sha384"\nversion = "0\.1\.0"\n\n\[data\]\n'
    r'role = "([a-z0-9-]{1,63})"\n'
    r'"aa\.toml" = ' + _LITERAL + r'"cdh\.toml" = ' + _LITERAL + r'"policy\.rego" = ' + _LITERAL,
    re.DOTALL,
)
NOT_VERIFIED = "CONFIG NOT VERIFIED: "
# Privacy settings read from the verified config.yaml: path, documented value,
# and what that value means, in plain words.
PRIVACY_PINS: tuple[tuple[tuple[str, ...], Any, str], ...] = (
    (
        ("general_settings", "store_prompts_in_spend_logs"),
        False,
        "prompts and responses are not written to the spend logs",
    ),
    (
        ("litellm_settings", "turn_off_message_logging"),
        True,
        "message content is kept out of logging callbacks",
    ),
    (
        ("general_settings", "disable_requester_ip_address_logging"),
        True,
        "the caller's IP address is not logged",
    ),
    (
        ("litellm_settings", "cache"),
        False,
        "responses are not cached",
    ),
    (
        ("litellm_settings", "log_raw_request_response"),
        False,
        "raw provider requests and responses are not logged",
    ),
    (
        ("litellm_settings", "json_logs_include_request"),
        False,
        "JSON logs do not include the request",
    ),
    (
        ("litellm_settings", "set_verbose"),
        False,
        "verbose debug logging is off",
    ),
    (
        ("litellm_settings", "success_callback"),
        [],
        "no external logging callback runs on success",
    ),
    (
        ("litellm_settings", "failure_callback"),
        [],
        "no external logging callback runs on failure",
    ),
    (
        ("model_list",),
        [],
        "no model or provider credential is defined in the file (models are database rows)",
    ),
)
# Callbacks are listed by name; the reader judges whether each is acceptable.
CALLBACKS_PATH = ("litellm_settings", "callbacks")
# From gateway release 1.112.2-kubetee.27 the image's privacy module removes MCP
# tool-call arguments and results from usage rows, and the config no longer
# excludes that metadata. The number after "kubetee." starts again with a new
# LiteLLM version, so the LiteLLM version is compared first. For an image before
# that release, or one whose tag does not name its release in this plain form,
# the config exclusion is still required.
MCP_SCRUB_RELEASE = (1, 112, 2, 27)
MCP_EXCLUDE_PIN = (
    ("general_settings", "spend_logs_metadata_fields", "exclude"),
    ["mcp_tool_call_metadata"],
    "MCP tool-call arguments and results are left out of spend-log metadata",
)
_RELEASE_NUMBER = r"(0|[1-9][0-9]{0,5})"
_GATEWAY_RELEASE_RE = re.compile(
    rf":{_RELEASE_NUMBER}\.{_RELEASE_NUMBER}\.{_RELEASE_NUMBER}-kubetee\.{_RELEASE_NUMBER}"
    r"@sha256:[0-9a-f]{64}\Z"
)


def gateway_release(image_ref: str) -> tuple[int, int, int, int] | None:
    """(LiteLLM major, minor, patch, overlay number) a gateway image tag names, or None."""

    match = _GATEWAY_RELEASE_RE.search(image_ref)
    if match is None:
        return None
    major, minor, patch, overlay = (int(number) for number in match.groups())
    return major, minor, patch, overlay


_YAML_KEY_RE = re.compile(r"( *)([A-Za-z0-9_]+):(?: (.*))?\Z")
_YAML_ITEM_RE = re.compile(r"( *)- (.*)\Z")
_YAML_PLAIN_RE = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_./:-]{0,127}\Z")
UNREADABLE = object()


def _report_host_data(evidence: dict[str, Any]) -> str:
    """The 32-byte HOST_DATA of the report the verifier's amd-chain check covered."""

    report = _object_at(evidence, ("evidence", "snp", "attestation_report"))
    value = report.get("host_data")
    if (
        not isinstance(value, list)
        or len(value) != 32
        or any(type(item) is not int or not 0 <= item <= 255 for item in value)
    ):
        raise AuditError("evidence report host_data must be an array of 32 bytes")
    return bytes(value).hex()


def parse_gateway_initdata(initdata: bytes) -> tuple[str, dict[str, Any], str]:
    """(role, policy_data, rules SHA-256) of an InitData in the release chain's exact layout."""

    if len(initdata) > CONFIG_MAX_BYTES:
        raise AuditError("initdata.toml exceeds its byte limit")
    try:
        text = initdata.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise AuditError("initdata.toml is not UTF-8") from exc
    match = INITDATA_RE.fullmatch(text)
    if match is None:
        raise AuditError("initdata.toml is not in the gateway's generated InitData layout")
    role, policy = match.group(1), match.group(4)
    try:
        import tomllib  # Python 3.11+: an independent parse must agree.
    except ImportError:
        tomllib = None
    if tomllib is not None:
        try:
            parsed = tomllib.loads(text)
        except tomllib.TOMLDecodeError as exc:
            raise AuditError("initdata.toml is not valid TOML") from exc
        data = parsed.get("data")
        if (
            parsed.get("algorithm") != "sha384"
            or parsed.get("version") != "0.1.0"
            or not isinstance(data, dict)
            or set(data) != {"role", "aa.toml", "cdh.toml", "policy.rego"}
            or data["role"] != role
            or data["policy.rego"] != policy + "\n"
        ):
            raise AuditError("initdata.toml layout check and TOML parser disagree")
    if policy.count(POLICY_DATA_MARKER) != 1:
        raise AuditError("the agent policy must contain exactly one policy_data block")
    rules, _, data_text = policy.partition(POLICY_DATA_MARKER)
    policy_data = _json_object(data_text, "agent policy_data")
    if not isinstance(policy_data.get("containers"), list):
        raise AuditError("agent policy_data has no containers list")
    _check_policy_rules(rules)
    for key, prefix in POD_ENV_PATTERNS.items():
        pattern = policy_data.get(key)
        if (
            not isinstance(pattern, str)
            or not pattern.startswith(prefix)
            or not pattern.endswith("$")
            or "|" in pattern
        ):
            raise AuditError(f"agent policy_data {key} is not anchored to its own variable")
    return role, policy_data, hashlib.sha256(rules.encode("utf-8")).hexdigest()


def _check_policy_rules(rules: str) -> None:
    defaults: dict[str, list[str]] = {}
    for line in rules.split("\n"):
        match = re.fullmatch(r"default ([A-Za-z]+) := (\S+)", line)
        if match:
            defaults.setdefault(match.group(1), []).append(match.group(2))
    for name in DENIED_BY_DEFAULT:
        if defaults.get(name) != ["false"]:
            raise AuditError(f"the agent policy rules do not deny {name} by default")
    for name in NEVER_ALLOWED_BY_DEFAULT:
        if "true" in defaults.get(name, []):
            raise AuditError(f"the agent policy rules allow {name} by default")


def pinned_gateway(policy_data: dict[str, Any]) -> tuple[str, str, str]:
    """(image reference, pinned config SHA-256, startup script SHA-256) of the litellm container."""

    pinned = []
    for entry in policy_data["containers"]:
        oci = entry.get("OCI") if isinstance(entry, dict) else None
        annotations = oci.get("Annotations") if isinstance(oci, dict) else None
        if (
            isinstance(annotations, dict)
            and annotations.get("io.kubernetes.cri.container-name") == GATEWAY_CONTAINER
        ):
            pinned.append(oci)
    if len(pinned) != 1:
        raise AuditError("the agent policy must pin exactly one litellm container")
    oci = pinned[0]
    image = oci["Annotations"].get("io.kubernetes.cri.image-name")
    if not isinstance(image, str) or IMAGE_REF_RE.fullmatch(image) is None:
        raise AuditError("the litellm container is not pinned to a full image tag and digest")
    process = oci.get("Process")
    env = process.get("Env") if isinstance(process, dict) else None
    args = process.get("Args") if isinstance(process, dict) else None
    if not isinstance(env, list) or not isinstance(args, list):
        raise AuditError("the litellm container has no pinned environment and argv")
    prefix = CONFIG_DIGEST_ENV + "="
    values = [
        item[len(prefix) :] for item in env if isinstance(item, str) and item.startswith(prefix)
    ]
    if len(values) != 1 or HEX64_RE.fullmatch(values[0]) is None:
        raise AuditError(f"the litellm environment must pin exactly one 64-hex {CONFIG_DIGEST_ENV}")
    script = args[4] if len(args) > 6 and isinstance(args[4], str) else ""
    if (
        args[:4] != ["/app/.venv/bin/python", "-I", "-S", "-c"]
        or args[5:7] != ["--config", SERVED_CONFIG]
        or any(
            not isinstance(item, str) or item.startswith(("--config", "-c")) for item in args[7:]
        )
        or any(script.splitlines().count(line) != 1 for line in CONFIG_STARTUP_LINES)
    ):
        raise AuditError(
            "the pinned litellm argv does not check the config digest and serve only that file"
        )
    startup_sha256 = hashlib.sha256(json.dumps(args, separators=(",", ":")).encode()).hexdigest()
    if startup_sha256 not in REVIEWED_STARTUP_SHA256:
        raise AuditError(
            "the pinned litellm startup argv is not one this version reviewed; "
            "install a version of this skill that reviewed this release"
        )
    return image, values[0], startup_sha256


def _reference_image(reference: dict[str, Any], host_data: str) -> str:
    """The image_ref the signed reference names for this host_data."""

    images = set()
    snp_host = reference.get("snp", {}).get("host_data", {})
    if isinstance(snp_host, dict) and (
        snp_host.get("sha384_uncompressed_initdata_toml_prefix32") == host_data
    ):
        images.add(reference.get("provenance", {}).get("image_ref"))
    for entry in reference.get("release_measurements") or []:
        if isinstance(entry, dict) and entry.get("host_data") == host_data:
            images.add(entry.get("image_ref"))
    if len(images) != 1:
        raise AuditError("the signed reference does not name exactly one image for this host_data")
    image = images.pop()
    if not isinstance(image, str) or IMAGE_REF_RE.fullmatch(image) is None:
        raise AuditError("the signed reference image for this host_data is malformed")
    return image


def verify_config_chain(
    initdata: bytes,
    config: bytes,
    *,
    host_data: str,
    expected_image: str,
    served_initdata: str | None,
) -> dict[str, Any]:
    """Check HOST_DATA -> initdata.toml -> KUBETEE_CONFIG_SHA256 -> config.yaml."""

    if HEX64_RE.fullmatch(host_data) is None:
        raise AuditError("host_data must be 64 lowercase hex digits")
    if len(config) > CONFIG_MAX_BYTES:
        raise AuditError("config.yaml exceeds its byte limit")
    initdata_sha384 = hashlib.sha384(initdata).hexdigest()
    if initdata_sha384[:64] != host_data:
        raise AuditError("sha384(initdata.toml)[:32] is not the verified report HOST_DATA")
    role, policy_data, rules_sha256 = parse_gateway_initdata(initdata)
    if role != GATEWAY_ROLE:
        raise AuditError("initdata.toml is not the production gateway's InitData")
    if rules_sha256 not in REVIEWED_POLICY_RULES_SHA256:
        raise AuditError(
            "the agent policy rules are not ones this version reviewed; "
            "install a version of this skill that reviewed this release"
        )
    image, pinned, startup_sha256 = pinned_gateway(policy_data)
    if image != expected_image:
        raise AuditError("the InitData pins another image than the signed reference names")
    config_sha256 = hashlib.sha256(config).hexdigest()
    if config_sha256 != pinned:
        raise AuditError(f"sha256(config.yaml) is not the pinned {CONFIG_DIGEST_ENV}")
    try:
        text = config.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise AuditError("config.yaml is not UTF-8") from exc
    if served_initdata is not None and served_initdata.encode("utf-8") != initdata:
        raise AuditError("the evidence's vm_config.initdata_toml differs from the published one")
    return {
        "host_data": host_data,
        "image_ref": image,
        "initdata_sha384": initdata_sha384,
        "config_sha256": config_sha256,
        "pinned_config_sha256": pinned,
        "rules_sha256": rules_sha256,
        "startup_sha256": startup_sha256,
        "config_text": text,
        "served_initdata_compared": served_initdata is not None,
    }


def _yaml_scalar(text: str) -> Any:
    if text in ("true", "false"):
        return text == "true"
    if text == "[]":
        return []
    if re.fullmatch(r"-?(?:0|[1-9][0-9]{0,17})", text):
        return int(text)
    if _YAML_PLAIN_RE.fullmatch(text) and text not in ("null", "~", "yes", "no", "on", "off"):
        return text
    return UNREADABLE


def _indent(line: str) -> int:
    return len(line) - len(line.lstrip(" "))


def _opens_multiline_node(bare: str) -> bool:
    """Whether a line starts a node that can continue onto lines at any indent.

    Quoted and flow scalars may carry what looks like a key line at the key
    indent while YAML reads it as part of a string or flow collection; block
    scalars, anchors, aliases, tags and explicit keys are likewise outside the
    layout. One such node anywhere makes the whole document unreadable.
    """

    starts = "\"'[]{}|>&*!?%@`,#"
    while bare.startswith("- "):
        bare = bare[2:].lstrip(" ")
    if bare and bare[0] in starts:
        return True
    # A plain key cannot contain ": ", so a value starts after the first one,
    # whatever characters the key holds.
    _, separator, value = bare.partition(": ")
    value = value.lstrip(" ") if separator else ""
    if value in ("", "[]", "{}"):
        return False
    return value[0] in starts


def read_config_value(text: str, path: tuple[str, ...]) -> Any:
    """Read one mapping path from Helm-rendered (toYaml) YAML, or None if absent.

    This is not a YAML parser. It reads plain scalars and block lists of plain
    scalars in the layout the chart renders, and returns UNREADABLE for any
    other form on the way to the value: comments, tabs, anchors, tags, quoted
    or flow keys, merge keys, documents markers, or a repeated key.
    """

    if any(mark in text for mark in ("\r", "\x85", "\u2028", "\u2029", "\ufeff")):
        return UNREADABLE
    lines = text.split("\n")
    for line in lines:
        bare = line.lstrip(" ")
        if (
            "\t" in line
            or bare.startswith("#")
            or line.startswith(("---", "...", "%"))
            or re.match(r"(?:- )?<<\s*:", bare)
            or _opens_multiline_node(bare)
        ):
            return UNREADABLE
    start, end, indent = 0, len(lines), 0
    for depth, key in enumerate(path):
        found = []
        for number in range(start, end):
            line = lines[number]
            if not line.strip():
                continue
            if _indent(line) < indent:
                return UNREADABLE
            if _indent(line) != indent:
                continue
            match = _YAML_KEY_RE.fullmatch(line)
            if match is None and _YAML_ITEM_RE.fullmatch(line) is None:
                return UNREADABLE
            if match is not None and match.group(2) == key:
                found.append((number, match.group(3)))
        if not found:
            return None
        if len(found) > 1:
            return UNREADABLE
        number, inline = found[0]
        block_end = number + 1
        while block_end < end:
            line = lines[block_end]
            if line.strip() and (
                _indent(line) < indent
                or (_indent(line) == indent and _YAML_ITEM_RE.fullmatch(line) is None)
            ):
                break
            block_end += 1
        body = [line for line in lines[number + 1 : block_end] if line.strip()]
        if depth < len(path) - 1:
            if inline is not None or any(_indent(line) == indent for line in body):
                return UNREADABLE
            start, end, indent = number + 1, block_end, indent + 2
            continue
        if inline is not None:
            return _yaml_scalar(inline) if not body else UNREADABLE
        items = []
        for line in body:
            item = _YAML_ITEM_RE.fullmatch(line)
            if item is None or len(item.group(1)) != indent:
                return UNREADABLE
            value = _yaml_scalar(item.group(2))
            if value is UNREADABLE or isinstance(value, (bool, list)):
                return UNREADABLE
            items.append(value)
        return items if items else UNREADABLE
    return UNREADABLE


def _describe(value: Any) -> str:
    if value is UNREADABLE:
        return "<not in a form this check reads>"
    if value is None:
        return "<absent>"
    return json.dumps(value)


def privacy_report(config_text: str, image_ref: str) -> tuple[list[str], int]:
    """Plain-words lines for each privacy pin, and how many differ from the documented value.

    ``image_ref`` is the attested image the signed reference names; it decides
    whether MCP arguments are scrubbed in code or must be excluded by the config.
    """

    release = gateway_release(image_ref)
    scrubs_in_code = release is not None and release >= MCP_SCRUB_RELEASE
    pins = PRIVACY_PINS if scrubs_in_code else (*PRIVACY_PINS, MCP_EXCLUDE_PIN)
    lines, differs = [], 0
    for path, expected, meaning in pins:
        value = read_config_value(config_text, path)
        name = ".".join(path)
        if value is not UNREADABLE and value == expected and type(value) is type(expected):
            lines.append(f"PRIVACY as-documented {name} = {_describe(value)}: {meaning}")
        else:
            differs += 1
            lines.append(
                f"PRIVACY DIFFERS {name} = {_describe(value)} "
                f"(documented {json.dumps(expected)}: {meaning})"
            )
    callbacks = read_config_value(config_text, CALLBACKS_PATH)
    lines.append(
        f"PRIVACY listed {'.'.join(CALLBACKS_PATH)} = {_describe(callbacks)}: "
        "in-process callbacks the gateway loads; judge each name"
    )
    if scrubs_in_code:
        major, minor, patch, overlay = release
        lines.append(
            f"PRIVACY not-in-config MCP tool-call arguments and results: the attested image "
            f"(gateway release {major}.{minor}.{patch}-kubetee.{overlay}) removes them from usage "
            "rows in its privacy module, not through a config setting; this check reads the "
            "config only and does not show it"
        )
    return lines, differs


def _fetch_config_documents(fetcher: Any, host_data: str) -> dict[str, bytes]:
    deadline = Deadline(TIMEOUT_SECONDS)
    return {
        name: fetcher.fetch(
            CONFIG_URL.format(host_data=host_data, name=name),
            max_bytes=CONFIG_MAX_BYTES,
            deadline=deadline,
        )
        for name in CONFIG_DOCUMENTS
    }


def _local_config_documents(directory: str | Path) -> dict[str, bytes]:
    return {
        name: _read_bounded_bytes(Path(directory) / name, CONFIG_MAX_BYTES)
        for name in CONFIG_DOCUMENTS
    }


def config_audit(
    *,
    fetcher: Any = None,
    documents_directory: str | Path | None = None,
    **audit_paths: Any,
) -> dict[str, Any]:
    """Verify the published config against a covered, bound verifier report.

    The report must first pass everything verdict checks; host_data then comes
    from the report the verifier's amd-chain line covered, never from the
    gateway's own vm_config summary.
    """

    _, _, _, digests = verify_audit_inputs(**audit_paths)
    evidence, evidence_raw = _document_with_bytes(audit_paths["evidence_path"], "evidence")
    reference, reference_raw = _document_with_bytes(audit_paths["reference_path"], "reference")
    if (
        _digest(evidence_raw) != digests["evidence_sha256"]
        or _digest(reference_raw) != digests["reference_sha256"]
    ):
        raise AuditError("evidence or reference changed after the bound report check")
    host_data = _report_host_data(evidence)
    expected_image = _reference_image(reference, host_data)
    served = evidence.get("evidence", {}).get("vm_config", {}).get("initdata_toml")
    if served is not None and not isinstance(served, str):
        raise AuditError("evidence vm_config.initdata_toml must be a string when present")
    if documents_directory is not None:
        documents = _local_config_documents(documents_directory)
    else:
        documents = _fetch_config_documents(fetcher or HttpFetcher(), host_data)
    chain = verify_config_chain(
        documents["initdata.toml"],
        documents["config.yaml"],
        host_data=host_data,
        expected_image=expected_image,
        served_initdata=served,
    )
    lines, differs = privacy_report(chain.pop("config_text"), chain["image_ref"])
    return {**chain, "privacy_lines": lines, "privacy_differs": differs}


def _parse_now(value: str | None) -> datetime:
    if value is None:
        return datetime.now(timezone.utc)
    return _aware_time(value, "comparison time")


def _add_audit_paths(command: argparse.ArgumentParser) -> None:
    command.add_argument("--request", type=Path, required=True)
    command.add_argument("--evidence", type=Path, required=True)
    command.add_argument("--reference", type=Path, required=True)
    command.add_argument("--registry", type=Path, required=True)
    command.add_argument(
        "--tls-leaf", type=Path, required=True, help="the tls_leaf.der collect stored"
    )
    command.add_argument(
        "--manifest", type=Path, required=True, help="the manifest.json collect wrote"
    )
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

    initialize = commands.add_parser("init-state", help="bootstrap operator version floors")
    initialize.add_argument("state", type=Path)
    initialize.add_argument(
        "--min-revision",
        type=int,
        default=0,
        help="operator registry floor; no registry is read (default 0)",
    )
    initialize.add_argument(
        "--min-reference-version",
        type=int,
        default=0,
        help="operator measurements-document floor; no reference is read (default 0)",
    )
    initialize.add_argument(
        "--previous-state",
        type=Path,
        help="a 0.2.0 state file whose registry floor and accepted nonces to carry forward",
    )

    query = commands.add_parser("state", help="read-only accepted-state summary")
    query.add_argument("state", type=Path)
    floors = query.add_mutually_exclusive_group()
    floors.add_argument("--revision", action="store_true", help="print only the registry floor")
    floors.add_argument(
        "--reference-version",
        action="store_true",
        help="print only the measurements-document floor",
    )

    configuration = commands.add_parser(
        "config", help="check the published gateway config against a covered report"
    )
    _add_audit_paths(configuration)
    configuration.add_argument(
        "--documents",
        type=Path,
        help="read initdata.toml and config.yaml from this directory instead of kubetee.ai",
    )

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
        "tls_leaf_path": arguments.tls_leaf,
        "manifest_path": arguments.manifest,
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
            floors = {
                "min_revision": arguments.min_revision,
                "min_reference_version": arguments.min_reference_version,
            }
            if arguments.previous_state is None:
                initialized = init_state(arguments.state, **floors)
                print(
                    "STATE-INIT "
                    f"max_registry_version={initialized['max_registry_version']} "
                    f"max_reference_version={initialized['max_reference_version']} "
                    "accepted_entries=0; bootstrap is not an accepted attestation"
                )
            else:
                initialized, previous_floor = init_state_from_previous(
                    arguments.state, arguments.previous_state, **floors
                )
                # Counts and floors only: never a nonce or other state content.
                print(
                    "STATE-INIT "
                    f"max_registry_version={initialized['max_registry_version']} "
                    f"max_reference_version={initialized['max_reference_version']} "
                    f"accepted_entries={len(initialized['accepted'])} "
                    f"previous_max_registry_version={previous_floor} carried; "
                    "bootstrap is not an accepted attestation"
                )
        elif arguments.command == "state":
            current = load_state(arguments.state)
            if arguments.revision:
                print(current["max_registry_version"])
            elif arguments.reference_version:
                print(current["max_reference_version"])
            else:
                print(
                    f"STATE accepted_entries={len(current['accepted'])} "
                    f"max_registry_version={current['max_registry_version']} "
                    f"max_reference_version={current['max_reference_version']}"
                )
        elif arguments.command == "config":
            try:
                result = config_audit(
                    documents_directory=arguments.documents, **_audit_cli_kwargs(arguments)
                )
            except AuditError as exc:
                print(f"error: {NOT_VERIFIED}{exc}", file=sys.stderr)
                return 2
            # Printed only now: every verdict check and every chain link passed.
            print(
                f"CONFIG-DIGEST attested HOST_DATA {result['host_data']} "
                "(from the AMD-signed SNP report the verifier passed)"
            )
            print(
                f"CONFIG-DIGEST recomputed sha384(initdata.toml) {result['initdata_sha384']} "
                "(first 32 bytes match the attested HOST_DATA)"
            )
            print(
                f"CONFIG-DIGEST pinned {CONFIG_DIGEST_ENV} {result['pinned_config_sha256']} "
                "(from the litellm container's environment in the InitData agent policy)"
            )
            print(
                f"CONFIG-DIGEST recomputed sha256(config.yaml) {result['config_sha256']} "
                "(matches the pinned digest)"
            )
            print(
                f"CONFIG-CHAIN PASS image {result['image_ref']} pinned by the InitData "
                "agent policy is the one the signed reference names"
            )
            print(
                f"CONFIG-CHAIN PASS the litellm container's pinned startup refuses a config "
                f"whose sha256 is not {CONFIG_DIGEST_ENV} and serves only that file"
            )
            print(
                f"CONFIG-CHAIN PASS startup argv sha256 {result['startup_sha256']} and agent "
                f"policy rules sha256 {result['rules_sha256']} are ones this version reviewed"
            )
            if result["served_initdata_compared"]:
                print(
                    "CONFIG-CHAIN PASS the evidence's vm_config.initdata_toml is the published one"
                )
            else:
                print("CONFIG-CHAIN SKIP the evidence carries no vm_config.initdata_toml")
            for line in result["privacy_lines"]:
                print(line)
            if result["privacy_differs"]:
                print(
                    f"CONFIG VERIFIED; {result['privacy_differs']} privacy setting(s) "
                    "differ from the documented values"
                )
                return 3
            settings = sum(
                line.startswith("PRIVACY as-documented") for line in result["privacy_lines"]
            )
            print(f"CONFIG VERIFIED; all {settings} privacy settings as documented")
        elif arguments.command == "verdict":
            notes: list[str] = []
            verify_audit_inputs(notes=notes, **_audit_cli_kwargs(arguments))
            for note in notes:
                print(note)
            print("RESULT-COVERAGE PASS required runtime verdict checks present; state unchanged")
        else:
            notes = []
            accepted = accept_audit(arguments.state, notes=notes, **_audit_cli_kwargs(arguments))
            for note in notes:
                print(note)
            print(
                f"ACCEPT accepted_entries={len(accepted['accepted'])} "
                f"max_registry_version={accepted['max_registry_version']} "
                f"max_reference_version={accepted['max_reference_version']}"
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
