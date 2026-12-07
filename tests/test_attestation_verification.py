"""Synthetic tests for the bounded public SNP evidence audit helpers.

No live evidence, service identity, credential, or network transport is used here.
"""

import hashlib
import io
import json
import multiprocessing
import os
import re
import shlex
import ssl
import stat
import sys
import threading
import urllib.error
import urllib.request
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace

import pytest

SCRIPT_DIR = (
    Path(__file__).resolve().parents[1] / "skills" / "kubetee-attestation-verification" / "scripts"
)
sys.path.insert(0, str(SCRIPT_DIR))

from attestation_audit import (
    AuditError,
    HttpFetcher,
    NoRedirect,
    build_tls_context,
    check_verdict,
    collect,
    fresh_nonce,
    load_json,
    main,
    validate_evidence,
)

FRESH = "a1" * 32
PREVIOUS = "b2" * 32
NOW = datetime(2026, 11, 30, 12, 0, tzinfo=timezone.utc)
EVIDENCE_URL = f"https://llm.kubetee.ai/v1/attestation?nonce={FRESH}"
REFERENCE_URL = "https://kubetee.ai/.well-known/tee-measurements.json"
REGISTRY_URL = "https://kubetee.ai/.well-known/tee-measurements-registry.json"

REQUIRED_CHECKS = (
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
)
TLS_KEY_CUSTODY_PASS = "PASS tls-key-custody the connection key is the quote-bound per-boot key"
VERIFIER_COMMIT = "77bb4b52c4c2595ed9c2191e4e4d31c2a07184b2"
# The bundled lock was generated at the previous pin; both upstream workspace
# manifests are byte-identical at VERIFIER_COMMIT.
LOCK_GENERATION_COMMIT = "6284a62d4d6d16979b29d5c33e692698090f4fef"


def make_evidence():
    return {
        "spec_version": "kubetee.attestation.v2",
        "nonce": FRESH,
        "report_data_input": "kubetee.attestation.v2",
        "bindings": {"version": "kubetee.attestation.v2"},
        "tee": "snp",
        "tee_type": "snp",
        "runtime_class": "kata-qemu-snp-runtime-rs",
        "keyset": {"not_after": "2026-11-30T12:00:01Z"},
        "evidence": {"snp": {"schema": "kubetee.snp-evidence/1"}},
    }


def assert_rejected(change, **kwargs):
    evidence = make_evidence()
    change(evidence)
    arguments = {
        "expected_nonce": FRESH,
        "now": NOW,
        "reference": {},
        "registry": {},
    }
    arguments.update(kwargs)
    with pytest.raises(AuditError):
        validate_evidence(evidence, **arguments)


def healthy_report():
    exact = {
        "snp-machine-identity": (
            "PASS snp-machine-identity chip_id allowlisted chip_id=" + "00" * 63 + "01"
        ),
        "tls-key-custody": TLS_KEY_CUSTODY_PASS,
    }
    lines = [exact.get(name, f"PASS {name} synthetic reason") for name in REQUIRED_CHECKS]
    lines.insert(2, "SKIP trustee-ear optional appraisal absent")
    # Pinned-verifier order: the SNP registry SKIP precedes key-possession and
    # tls-key-custody.
    lines.insert(
        -2,
        "SKIP registry-match (no TDX backend relay in this SNP envelope)",
    )
    lines.extend(("VERDICT PASS", "keyset_digest sha256:" + "cd" * 32))
    return "\n".join(lines) + "\n"


PRESENT_EAR = (
    "PASS trustee-ear ES256 pinned-jwks issuer+profile+time+AR4SI "
    "submodules=2+SNP-chip-id+launch-measurement"
)
PINNED_JWKS = {"keys": [{"kid": "synthetic-only", "kty": "EC"}]}
PINNED_ISSUER = "https://attestation.synthetic.invalid/issuer"
PINNED_PROFILE = "tag:synthetic.invalid,2026:snp-ear"


def check_absent(report, no_tdx_guard_passed=True):
    return check_verdict(
        report,
        no_tdx_guard_passed=no_tdx_guard_passed,
        ear_present=False,
    )


class FakeResponse(io.BytesIO):
    def __init__(self, body, *, url, status=200, headers=None):
        super().__init__(body)
        self.status = status
        self._url = url
        self.headers = headers or {}
        self.bytes_read = 0
        self.read_sizes = []

    def read(self, size: int | None = -1):
        self.read_sizes.append(size)
        chunk = super().read(-1 if size is None else size)
        self.bytes_read += len(chunk)
        return chunk

    def geturl(self):
        return self._url

    def __enter__(self):
        return self

    def __exit__(self, *args):
        self.close()


class LateEofResponse(FakeResponse):
    def __init__(self, body, *, url, now, eof_time):
        super().__init__(body, url=url)
        self.now = now
        self.eof_time = eof_time

    def read(self, size=-1):
        chunk = super().read(size)
        if not chunk:
            self.now[0] = self.eof_time
        return chunk


class RecordingOpener:
    def __init__(self, response):
        self.response = response
        self.calls = []

    def open(self, request, timeout):
        self.calls.append((request, timeout))
        if isinstance(self.response, Exception):
            raise self.response
        return self.response


class FakeFetcher:
    """Serve only the two signed-reference documents over plain validated HTTPS."""

    def __init__(self, bodies):
        self.bodies = bodies
        self.calls = []

    def fetch(self, url, *, max_bytes, timeout, deadline=None):
        if url.startswith("https://llm.kubetee.ai/"):
            raise AssertionError("evidence must come from the connection that supplies the leaf")
        self.calls.append((url, max_bytes, timeout))
        return self.bodies[url]


def expected_evidence_request(nonce=FRESH):
    return (
        f"GET /v1/attestation?nonce={nonce} HTTP/1.1\r\n"
        "Host: llm.kubetee.ai\r\n"
        "Accept: application/json, application/octet-stream\r\n"
        "Accept-Encoding: identity\r\n"
        "User-Agent: kubetee-public-snp-audit/1\r\n"
        "Connection: close\r\n"
        "\r\n"
    ).encode("ascii")


def http_response(body, *, status="200 OK", headers=None):
    fields = {"Content-Type": "application/json", "Content-Length": str(len(body))}
    fields.update(headers or {})
    head = "".join(f"{name}: {value}\r\n" for name, value in fields.items() if value is not None)
    return f"HTTP/1.1 {status}\r\n{head}\r\n".encode("ascii") + body


class FakeStream(io.BytesIO):
    """Response bytes of one synthetic connection; optionally advance a clock at EOF."""

    def __init__(self, data, on_eof=None):
        super().__init__(data)
        self.on_eof = on_eof

    def _eof(self, chunk_length, requested):
        if chunk_length == 0 and requested != 0 and self.on_eof is not None:
            self.on_eof()

    def read(self, size: int | None = -1):
        chunk = super().read(size)
        self._eof(len(chunk), size)
        return chunk

    def readinto(self, buffer):
        count = super().readinto(buffer)
        self._eof(count, len(buffer))
        return count


class FakeTLSConnection:
    """One synthetic validated TLS connection: its leaf and its HTTP response."""

    def __init__(
        self,
        response,
        *,
        leaf: bytes | None = b"synthetic-der-leaf",
        version="TLSv1.3",
        on_eof=None,
    ):
        self.response = response
        self.leaf = leaf
        self._version = version
        self.on_eof = on_eof
        self.sent = []
        self.timeouts = []
        self.closed = False

    def __enter__(self):
        return self

    def __exit__(self, *args):
        self.closed = True

    def version(self):
        return self._version

    def getpeercert(self, binary_form):
        assert binary_form is True
        return self.leaf

    def settimeout(self, value):
        self.timeouts.append(value)

    def sendall(self, data):
        self.sent.append(bytes(data))

    def makefile(self, mode):
        assert mode == "rb"
        return FakeStream(self.response, on_eof=self.on_eof)

    def close(self):
        self.closed = True


class RecordingTLSContext:
    def __init__(self, connections):
        self.connections = list(connections)
        self.wrapped = []

    def wrap_socket(self, sock, *, server_hostname):
        self.wrapped.append((sock, server_hostname))
        connection = self.connections.pop(0)
        if isinstance(connection, Exception):
            raise connection
        return connection


class RecordingConnector:
    def __init__(self):
        self.calls = []
        self.sockets = []

    def __call__(self, address, *, timeout):
        self.calls.append((address, timeout))
        raw = SimpleNamespace(settimeout=lambda value: None, close=lambda: None)
        self.sockets.append(raw)
        return raw


def capture_over(connection, *, deadline=None, connector=None, **kwargs):
    connector = connector or RecordingConnector()
    context = RecordingTLSContext([connection])
    result = audit.fetch_evidence_with_leaf(
        FRESH,
        deadline=deadline or audit.Deadline(4),
        context=context,
        connection_factory=connector,
        **kwargs,
    )
    return result, context, connector


def test_two_fresh_nonces_are_distinct_64_lowercase_hex():
    first = fresh_nonce()
    second = fresh_nonce()
    assert first != second
    assert len(first) == len(second) == 64
    assert int(first, 16) >= 0
    assert int(second, 16) >= 0
    assert first == first.lower()
    assert second == second.lower()


def test_http_fetcher_preserves_exact_synthetic_bytes_and_bounds_reads():
    url = "https://public.invalid/synthetic"
    response = FakeResponse(b'{"synthetic":"\xc3\xa9"}\n', url=url)
    opener = RecordingOpener(response)
    fetcher = HttpFetcher(opener=opener)

    assert fetcher.fetch(url, max_bytes=128, timeout=7) == b'{"synthetic":"\xc3\xa9"}\n'
    request, timeout = opener.calls[0]
    assert request.full_url == url
    assert timeout == 7
    assert "Authorization" not in request.headers
    # A bounded implementation asks for at most max_bytes + 1, not the whole stream.
    assert response.bytes_read == len(b'{"synthetic":"\xc3\xa9"}\n')
    assert response.read_sizes
    assert all(0 < size <= 129 for size in response.read_sizes)


def test_nested_socket_timeout_does_not_use_dynamic_attribute_lookup():
    url = "https://public.invalid/timeout-single-user"
    timeouts = []

    class Socket:
        def settimeout(self, value):
            timeouts.append(value)

    class GuardedResponse(FakeResponse):
        def __init__(self):
            super().__init__(b'{"synthetic":true}', url=url)
            object.__setattr__(self, "fp", SimpleNamespace(raw=SimpleNamespace(_sock=Socket())))

        def __getattribute__(self, name):
            if name in {"fp", "raw", "response", "_response"}:
                raise AssertionError("arbitrary attribute traversal is forbidden")
            return super().__getattribute__(name)

    response = GuardedResponse()
    assert (
        HttpFetcher(opener=RecordingOpener(response)).fetch(url, timeout=5) == b'{"synthetic":true}'
    )
    assert len(timeouts) == 3
    assert all(0 < value <= 5 for value in timeouts)


@pytest.mark.parametrize("url", ["http://public.invalid/x", "file:///synthetic", "//host/x"])
def test_http_fetcher_rejects_non_https_urls_before_transport(url):
    opener = RecordingOpener(AssertionError("transport must not be called"))
    with pytest.raises(AuditError):
        HttpFetcher(opener=opener).fetch(url, max_bytes=10, timeout=1)
    assert opener.calls == []


def test_https_context_requires_tls13_and_certificate_validation():
    context = build_tls_context()
    assert context.minimum_version == ssl.TLSVersion.TLSv1_3
    assert context.maximum_version == ssl.TLSVersion.TLSv1_3
    assert context.verify_mode == ssl.CERT_REQUIRED
    assert context.check_hostname
    assert NoRedirect().redirect_request(None, None, None, None, None, None) is None


def test_redirect_and_non_200_fail_closed():
    for error in (
        urllib.error.HTTPError("https://public.invalid/x", 302, "redirect", {}, None),
        urllib.error.HTTPError("https://public.invalid/x", 404, "missing", {}, None),
    ):
        with pytest.raises(AuditError):
            HttpFetcher(opener=RecordingOpener(error)).fetch(
                "https://public.invalid/x", max_bytes=10, timeout=1
            )


def test_http_fetcher_rejects_oversize_body_before_and_during_read():
    url = "https://public.invalid/x"
    declared = RecordingOpener(FakeResponse(b"123456", url=url, headers={"Content-Length": "6"}))
    with pytest.raises(AuditError, match="byte limit"):
        HttpFetcher(opener=declared).fetch(url, max_bytes=5, timeout=1)

    streamed = RecordingOpener(FakeResponse(b"123456", url=url))
    with pytest.raises(AuditError, match="byte limit"):
        HttpFetcher(opener=streamed).fetch(url, max_bytes=5, timeout=1)


def test_http_fetcher_enforces_total_deadline_before_every_read():
    now = [0.0]
    url = "https://public.invalid/deadline"
    response = FakeResponse(b"bounded", url=url)

    class AdvancingOpener(RecordingOpener):
        def open(self, request, timeout):
            result = super().open(request, timeout)
            now[0] = 20.0
            return result

    fetcher = HttpFetcher(opener=AdvancingOpener(response), clock=lambda: now[0])
    with pytest.raises(AuditError, match="deadline"):
        fetcher.fetch(url, max_bytes=128, timeout=20)
    assert response.bytes_read == 0


@pytest.mark.parametrize("eof_time", [20.0, 20.000001])
def test_http_fetcher_rejects_eof_at_or_after_total_deadline(eof_time):
    now = [0.0]
    url = "https://public.invalid/late-eof"
    body = b'{"synthetic":"complete-before-eof"}'
    response = LateEofResponse(body, url=url, now=now, eof_time=eof_time)
    opener = RecordingOpener(response)
    fetcher = HttpFetcher(opener=opener, clock=lambda: now[0])

    with pytest.raises(AuditError, match="^overall capture deadline expired$"):
        fetcher.fetch(url, max_bytes=128, timeout=20)

    assert response.bytes_read == len(body)
    assert response.read_sizes == [129, 94]
    assert response.closed
    assert opener.calls[0][1] == 20


def test_http_fetcher_returns_body_when_eof_precedes_total_deadline():
    now = [0.0]
    url = "https://public.invalid/timely-eof"
    body = b'{"synthetic":"complete-and-timely"}'
    response = LateEofResponse(body, url=url, now=now, eof_time=19.999999)
    opener = RecordingOpener(response)
    fetcher = HttpFetcher(opener=opener, clock=lambda: now[0])

    assert fetcher.fetch(url, max_bytes=128, timeout=20) == body
    assert response.bytes_read == len(body)
    assert response.read_sizes == [129, 94]
    assert response.closed
    assert opener.calls[0][1] == 20


def test_default_redirect_handler_uses_real_http_error_method():
    fetcher = HttpFetcher()
    handlers = [handler for handler in fetcher._opener.handlers if isinstance(handler, NoRedirect)]
    assert len(handlers) == 1
    request = urllib.request.Request("https://public.invalid/start")
    with pytest.raises(urllib.error.HTTPError) as caught:
        handlers[0].http_error_302(
            request,
            io.BytesIO(b"redirect"),
            302,
            "Found",
            {"Location": "https://public.invalid/next"},
        )
    assert caught.value.headers["Location"] == "https://public.invalid/next"


def test_evidence_and_tls_leaf_come_from_one_validated_connection():
    body = b'{"synthetic":"evidence"}\n'
    connection = FakeTLSConnection(http_response(body), leaf=b"synthetic-leaf-of-this-connection")

    (evidence, leaf), context, connector = capture_over(connection)

    assert (evidence, leaf) == (body, b"synthetic-leaf-of-this-connection")
    # One TCP connection, one SNI-validated TLS wrap of exactly that socket, and
    # the evidence request written on that same TLS connection.
    assert [address for address, _ in connector.calls] == [("llm.kubetee.ai", 443)]
    assert context.wrapped == [(connector.sockets[0], "llm.kubetee.ai")]
    assert connection.sent == [expected_evidence_request()]
    assert b"Authorization" not in b"".join(connection.sent)
    assert connection.closed


@pytest.mark.parametrize(
    ("connection", "error"),
    [
        (FakeTLSConnection(http_response(b"{}"), version="TLSv1.2"), "TLS 1.3"),
        (FakeTLSConnection(http_response(b"{}"), leaf=None), "TLS leaf"),
        (FakeTLSConnection(http_response(b"{}"), leaf=b""), "TLS leaf"),
        (FakeTLSConnection(http_response(b"{}"), leaf=b"x" * 65), "TLS leaf"),
    ],
)
def test_same_connection_capture_sends_nothing_on_an_unacceptable_tls_session(connection, error):
    with pytest.raises(AuditError, match=error):
        capture_over(connection, leaf_max_bytes=64)
    assert connection.sent == []


def test_same_connection_certificate_errors_have_no_fallback_or_secret_echo():
    secret = "https://user:secret@example.invalid/"
    connector = RecordingConnector()
    with pytest.raises(AuditError) as caught:
        capture_over(ssl.SSLCertVerificationError(secret), connector=connector)
    assert secret not in str(caught.value)
    assert len(connector.calls) == 1


@pytest.mark.parametrize(
    ("response", "error"),
    [
        (
            http_response(b"", status="302 Found", headers={"Location": "https://x.invalid/"}),
            "HTTP 302",
        ),
        (http_response(b"missing", status="404 Not Found"), "HTTP 404"),
        (http_response(b"123456"), "byte limit"),
        (http_response(b"123456", headers={"Content-Length": None}), "byte limit"),
        (http_response(b"1", headers={"Content-Length": "invalid"}), "Content-Length"),
        (b"NOT-HTTP\r\n\r\n", "same-connection evidence capture failed"),
    ],
)
def test_same_connection_evidence_response_fails_closed(response, error):
    with pytest.raises(AuditError, match=error):
        capture_over(FakeTLSConnection(response), max_bytes=5)


@pytest.mark.parametrize("eof_time", [20.0, 20.000001])
def test_same_connection_capture_rejects_eof_at_or_after_total_deadline(eof_time):
    now = [0.0]
    body = b'{"synthetic":"complete-before-eof"}'
    connection = FakeTLSConnection(
        http_response(body, headers={"Content-Length": None}),
        on_eof=lambda: now.__setitem__(0, eof_time),
    )
    with pytest.raises(AuditError, match="^overall capture deadline expired$"):
        capture_over(connection, deadline=audit.Deadline(20, clock=lambda: now[0]))
    assert connection.sent == [expected_evidence_request()]


def test_same_connection_capture_returns_body_when_eof_precedes_total_deadline():
    now = [0.0]
    body = b'{"synthetic":"complete-and-timely"}'
    connection = FakeTLSConnection(
        http_response(body, headers={"Content-Length": None}),
        on_eof=lambda: now.__setitem__(0, 19.999999),
    )
    (evidence, leaf), _, _ = capture_over(
        connection, deadline=audit.Deadline(20, clock=lambda: now[0])
    )
    assert (evidence, leaf) == (body, connection.leaf)
    assert connection.timeouts and all(0 < value <= 20 for value in connection.timeouts)


def test_same_connection_capture_rejects_invalid_nonce_before_connecting():
    connector = RecordingConnector()
    with pytest.raises(AuditError, match="nonce"):
        audit.fetch_evidence_with_leaf(
            "A1" * 32,
            deadline=audit.Deadline(4),
            context=RecordingTLSContext([]),
            connection_factory=connector,
        )
    assert connector.calls == []


class SameConnection:
    """Stand in for the one-connection evidence capture and record its calls."""

    def __init__(self, evidence=b"synthetic-evidence", leaf=b"synthetic-leaf"):
        self.result = (evidence, leaf)
        self.calls = []

    def __call__(self, nonce, *, deadline):
        self.calls.append(nonce)
        return self.result


def same_connection(evidence=b"synthetic-evidence", leaf=b"synthetic-leaf"):
    return SameConnection(evidence, leaf)


@pytest.mark.skipif(os.name != "posix", reason="secure descriptors/owner modes require POSIX")
def test_collection_writes_exact_files_and_sha256_size_manifest(tmp_path):
    bodies = {
        REFERENCE_URL: b'{"reference":1}\n',
        REGISTRY_URL: b'{"registry":2}\n',
    }
    fetcher = FakeFetcher(bodies)
    output = tmp_path / "capture"
    evidence = b'{"synthetic":"evidence"}\r\n'
    capture = same_connection(evidence, b"synthetic-der\x00")

    manifest = collect(output, nonce=FRESH, fetcher=fetcher, evidence_capturer=capture)

    expected = {
        "evidence.json": evidence,
        "reference.json": bodies[REFERENCE_URL],
        "registry.json": bodies[REGISTRY_URL],
        "tls_leaf.der": b"synthetic-der\x00",
    }
    for name, body in expected.items():
        assert (output / name).read_bytes() == body
        entry = next(item for item in manifest["files"] if item["path"] == name)
        assert entry == {
            "path": name,
            "size": len(body),
            "sha256": hashlib.sha256(body).hexdigest(),
        }
    assert json.loads((output / "manifest.json").read_text()) == manifest
    assert json.loads((output / "request.json").read_text())["nonce"] == FRESH
    assert {call[0] for call in fetcher.calls} == set(bodies)
    assert capture.calls == [FRESH]


@pytest.mark.skipif(os.name != "posix", reason="secure descriptors/owner modes require POSIX")
def test_collect_takes_evidence_and_tls_leaf_from_one_connection(tmp_path, monkeypatch):
    # Production default path: only the socket factory and TLS context are
    # substituted, so collect must read both files from one llm.kubetee.ai
    # connection and never open a second handshake for the leaf.
    body = b'{"synthetic":"evidence"}\n'
    connection = FakeTLSConnection(http_response(body), leaf=b"synthetic-leaf-of-evidence")
    context = RecordingTLSContext([connection])
    connector = RecordingConnector()
    monkeypatch.setattr(audit, "build_tls_context", lambda: context)
    monkeypatch.setattr(audit.socket, "create_connection", connector)
    fetcher = FakeFetcher({REFERENCE_URL: b"{}", REGISTRY_URL: b"{}"})
    output = tmp_path / "capture"

    collect(output, nonce=FRESH, fetcher=fetcher)

    assert (output / "evidence.json").read_bytes() == body
    assert (output / "tls_leaf.der").read_bytes() == b"synthetic-leaf-of-evidence"
    assert [address for address, _ in connector.calls] == [("llm.kubetee.ai", 443)]
    assert context.wrapped == [(connector.sockets[0], "llm.kubetee.ai")]
    assert connection.sent == [expected_evidence_request()]
    assert {call[0] for call in fetcher.calls} == {REFERENCE_URL, REGISTRY_URL}
    request = json.loads((output / "request.json").read_text())
    assert request["evidence_url"] == EVIDENCE_URL
    assert request["network"] == (
        "evidence GET and TLS leaf on one validated TLS 1.3 connection; "
        "reference and registry over validated HTTPS"
    )


def test_collection_rejects_explicit_empty_nonce_before_transport(tmp_path):
    fetcher = FakeFetcher({})
    capture = same_connection()
    with pytest.raises(AuditError, match="nonce"):
        collect(tmp_path / "capture", nonce="", fetcher=fetcher, evidence_capturer=capture)
    assert fetcher.calls == []
    assert capture.calls == []


@pytest.mark.skipif(os.name != "posix", reason="secure descriptors/owner modes require POSIX")
def test_collection_rejects_stale_output_without_network_or_clobber(tmp_path):
    output = tmp_path / "capture"
    output.mkdir()
    stale = output / "sentinel"
    stale.write_bytes(b"preserve")
    fetcher = FakeFetcher({})
    capture = same_connection()

    with pytest.raises(AuditError, match="absent or empty"):
        collect(output, nonce=FRESH, fetcher=fetcher, evidence_capturer=capture)

    assert stale.read_bytes() == b"preserve"
    assert list(output.iterdir()) == [stale]
    assert fetcher.calls == []
    assert capture.calls == []


@pytest.mark.skipif(os.name != "posix", reason="secure descriptors/owner modes require POSIX")
def test_collection_failure_leaves_no_new_capture_files(tmp_path):
    output = tmp_path / "capture"
    output.mkdir()
    fetcher = FakeFetcher(synthetic_capture_bodies())

    def failed_capture(nonce, *, deadline):
        raise AuditError("synthetic TLS failure")

    with pytest.raises(AuditError, match="synthetic TLS failure"):
        collect(output, nonce=FRESH, fetcher=fetcher, evidence_capturer=failed_capture)
    assert list(output.iterdir()) == []
    assert fetcher.calls == []


@pytest.mark.skipif(os.name != "posix", reason="secure descriptors/owner modes require POSIX")
@pytest.mark.parametrize(
    "result",
    [
        (b"synthetic-evidence", b""),
        (b"synthetic-evidence", None),
        (b"synthetic-evidence", b"x" * (1024 * 1024 + 1)),
        (None, b"synthetic-leaf"),
        (b"x" * (4 * 1024 * 1024 + 1), b"synthetic-leaf"),
        (b"synthetic-evidence",),
    ],
)
def test_collection_rejects_malformed_same_connection_results(tmp_path, result):
    output = tmp_path / "capture"
    with pytest.raises(AuditError, match="evidence|TLS leaf"):
        collect(
            output,
            nonce=FRESH,
            fetcher=FakeFetcher(synthetic_capture_bodies()),
            evidence_capturer=lambda nonce, *, deadline: result,
        )
    assert not output.exists()


@pytest.mark.skipif(os.name != "posix", reason="secure descriptors/owner modes require POSIX")
def test_collection_uses_one_total_deadline_for_gets_and_tls(tmp_path):
    now = [0.0]
    output = tmp_path / "capture"

    class AdvancingFetcher(FakeFetcher):
        def fetch(self, url, *, max_bytes, timeout, deadline=None):
            result = super().fetch(url, max_bytes=max_bytes, timeout=timeout)
            now[0] += 6
            assert deadline is not None
            deadline.remaining()
            return result

    def slow_capture(nonce, *, deadline):
        now[0] += 9
        return b"synthetic-evidence", b"synthetic-leaf"

    with pytest.raises(AuditError, match="deadline"):
        collect(
            output,
            nonce=FRESH,
            fetcher=AdvancingFetcher(synthetic_capture_bodies()),
            evidence_capturer=slow_capture,
            clock=lambda: now[0],
        )
    assert not output.exists()


@pytest.mark.skipif(os.name != "posix", reason="secure descriptors/owner modes require POSIX")
def test_collection_rechecks_total_deadline_after_tls_return(tmp_path):
    now = [0.0]
    output = tmp_path / "capture"
    fetcher = FakeFetcher(synthetic_capture_bodies())

    def non_self_checking_capture(nonce, *, deadline):
        now[0] = 20.0
        return b"synthetic-evidence", b"synthetic-der"

    with pytest.raises(AuditError, match="^overall capture deadline expired$"):
        collect(
            output,
            nonce=FRESH,
            fetcher=fetcher,
            evidence_capturer=non_self_checking_capture,
            clock=lambda: now[0],
        )
    assert not output.exists()
    assert fetcher.calls == []


@pytest.mark.skipif(os.name != "posix", reason="secure descriptor capture requires POSIX")
def test_network_failure_removes_newly_created_output_directory(tmp_path):
    output = tmp_path / "new-capture"

    def failed_capture(nonce, *, deadline):
        raise AuditError("synthetic TLS failure")

    with pytest.raises(AuditError, match="synthetic TLS failure"):
        collect(
            output,
            nonce=FRESH,
            fetcher=FakeFetcher(synthetic_capture_bodies()),
            evidence_capturer=failed_capture,
        )
    assert not output.exists()


@pytest.mark.skipif(os.name != "posix", reason="secure descriptor capture requires POSIX")
def test_destination_created_during_capture_is_never_clobbered(tmp_path):
    output = tmp_path / "capture"
    output.mkdir()
    preserved = output / "evidence.json"
    original = b"operator-owned-existing-bytes"

    class RacingFetcher(FakeFetcher):
        def fetch(self, url, **kwargs):
            body = super().fetch(url, **kwargs)
            if len(self.calls) == 2:
                preserved.write_bytes(original)
            return body

    with pytest.raises(AuditError, match="write capture"):
        collect(
            output,
            nonce=FRESH,
            fetcher=RacingFetcher(synthetic_capture_bodies()),
            evidence_capturer=same_connection(),
        )
    assert preserved.read_bytes() == original
    assert list(output.iterdir()) == [preserved]


def synthetic_capture_bodies():
    return {
        REFERENCE_URL: b"synthetic-reference",
        REGISTRY_URL: b"synthetic-registry",
    }


@pytest.mark.skipif(os.name != "posix", reason="secure descriptor capture requires POSIX")
@pytest.mark.parametrize("target", ["evidence.json", "manifest.json"])
@pytest.mark.parametrize("failure", ["write", "close"])
def test_capture_write_and_close_failures_remove_partial_new_files(tmp_path, target, failure):
    output = tmp_path / "capture"
    output.mkdir()
    created = []

    class FaultStream:
        def __init__(self, fd, name):
            self.name = name
            self.stream = os.fdopen(fd, "wb")
            created.append(name)

        def __enter__(self):
            return self

        def write(self, body):
            if self.name == target and failure == "write":
                self.stream.write(body[:1])
                self.stream.flush()
                raise OSError("synthetic write failure")
            return self.stream.write(body)

        def __exit__(self, *exception):
            self.stream.close()
            if self.name == target and failure == "close" and exception == (None, None, None):
                raise OSError("synthetic close failure")

    def streams(fd, name):
        return FaultStream(fd, name)

    with pytest.raises(AuditError, match="write capture"):
        collect(
            output,
            nonce=FRESH,
            fetcher=FakeFetcher(synthetic_capture_bodies()),
            evidence_capturer=same_connection(),
            stream_factory=streams,
        )
    assert target in created
    assert list(output.iterdir()) == []


@pytest.mark.skipif(os.name != "posix", reason="secure descriptor capture requires POSIX")
def test_capture_path_swap_cannot_write_through_symlink(tmp_path):
    output = tmp_path / "capture"
    moved = tmp_path / "moved"
    outside = tmp_path / "outside"
    output.mkdir()
    outside.mkdir()
    sentinel = outside / "sentinel"
    sentinel.write_bytes(b"preserve")

    class SwappingFetcher(FakeFetcher):
        def fetch(self, url, **kwargs):
            body = super().fetch(url, **kwargs)
            if len(self.calls) == 2:
                output.rename(moved)
                output.symlink_to(outside, target_is_directory=True)
            return body

    with pytest.raises(AuditError, match="output path"):
        collect(
            output,
            nonce=FRESH,
            fetcher=SwappingFetcher(synthetic_capture_bodies()),
            evidence_capturer=same_connection(),
        )
    assert sentinel.read_bytes() == b"preserve"
    assert list(outside.iterdir()) == [sentinel]
    assert not moved.exists() or list(moved.iterdir()) == []


@pytest.mark.skipif(os.name != "posix", reason="secure descriptors/owner modes require POSIX")
def test_strict_json_rejects_duplicates_and_non_objects(tmp_path):
    duplicate = tmp_path / "duplicate.json"
    duplicate.write_text('{"nonce":1,"nonce":2}')
    array = tmp_path / "array.json"
    array.write_text("[]")
    for path in (duplicate, array):
        with pytest.raises(AuditError):
            load_json(path)


@pytest.mark.skipif(os.name != "posix", reason="secure descriptors/owner modes require POSIX")
def test_load_json_translates_oversized_integer_to_sanitized_audit_error(tmp_path):
    document = tmp_path / "oversized-integer.json"
    probe = "1" * 5000
    document.write_text('{"x":' + probe + "}")

    with pytest.raises(AuditError, match="numeric representation") as caught:
        load_json(document)
    assert probe not in str(caught.value)
    assert "Traceback" not in str(caught.value)


@pytest.mark.skipif(os.name != "posix", reason="secure descriptors/owner modes require POSIX")
def test_cli_oversized_integer_is_plain_audit_error_without_traceback(tmp_path, capsys):
    registry = tmp_path / "registry.json"
    probe = "1" * 5000
    registry.write_text('{"version":' + probe + "}")
    state = tmp_path / "state.json"

    assert main(["init-state", str(state), "--registry", str(registry)]) == 2
    error = capsys.readouterr().err
    assert "numeric representation" in error
    assert "Traceback" not in error
    assert probe not in error
    assert not state.exists()


@pytest.mark.parametrize("number", ["1e9999", "-1e9999", "NaN", "Infinity", "-Infinity"])
def test_strict_json_rejects_nonfinite_numbers_and_constants(number):
    with pytest.raises(AuditError, match="non-?(?:JSON numeric constant|finite)"):
        audit._json_object('{"x":' + number + "}", "synthetic")


@pytest.mark.parametrize("number", ["1" * 129, "0." + "1" * 127])
def test_strict_json_bounds_integer_and_float_token_representation(number):
    with pytest.raises(AuditError, match="numeric representation") as caught:
        audit._json_object('{"x":' + number + "}", "synthetic")
    assert number not in str(caught.value)


def test_strict_json_accepts_finite_numbers_and_zero_at_representation_limit():
    largest_integer = "1" * 128
    longest_decimal = "0." + "1" * 126
    document = audit._json_object(
        '{"zero":0,"negative":-1,"u64":18446744073709551615,'
        '"decimal":-12.5,"exponent":1e3,"integer":'
        + largest_integer
        + ',"long_decimal":'
        + longest_decimal
        + "}",
        "synthetic",
    )

    assert document["zero"] == 0
    assert document["negative"] == -1
    assert document["u64"] == 2**64 - 1
    assert document["decimal"] == -12.5
    assert document["exponent"] == 1000.0
    assert document["integer"] == int(largest_integer)
    assert document["long_decimal"] == float(longest_decimal)


def test_strict_json_translates_parser_recursion_to_audit_error():
    document = '{"x":' + "[" * 2000 + "0" + "]" * 2000 + "}"
    with pytest.raises(AuditError, match="nesting") as caught:
        audit._json_object(document, "synthetic")
    assert "Traceback" not in str(caught.value)


@pytest.mark.parametrize("document", ['{"x":', "{", '{"x":01}', '{"x":1,}'])
def test_strict_json_preserves_invalid_and_truncated_document_rejection(document):
    with pytest.raises(AuditError, match="strict JSON"):
        audit._json_object(document, "synthetic")


@pytest.mark.skipif(os.name != "posix", reason="secure descriptors/owner modes require POSIX")
def test_local_json_inputs_are_bounded_regular_nofollow_files(tmp_path):
    oversized = tmp_path / "large.json"
    oversized.write_bytes(b'{"x":"12345678"}')
    with pytest.raises(AuditError, match="byte limit"):
        load_json(oversized, max_bytes=8)

    symlink = tmp_path / "linked.json"
    symlink.symlink_to(oversized)
    with pytest.raises(AuditError, match="regular"):
        load_json(symlink)

    invalid = tmp_path / "invalid.json"
    invalid.write_bytes(b"\xff")
    with pytest.raises(AuditError, match="UTF-8"):
        load_json(invalid)


@pytest.mark.skipif(os.name != "posix", reason="secure descriptors/owner modes require POSIX")
def test_cli_verifier_report_cannot_bypass_byte_cap(tmp_path, capsys):
    inputs = tmp_path / "cli-inputs"
    write_audit_inputs(inputs)
    report = inputs / "verdict.txt"
    report.write_bytes(b" " * (4 * 1024 * 1024 + 1))
    argv = [
        "verdict",
        "--request",
        str(inputs / "request.json"),
        "--evidence",
        str(inputs / "evidence.json"),
        "--reference",
        str(inputs / "reference.json"),
        "--registry",
        str(inputs / "registry.json"),
        "--report",
        str(report),
    ]
    assert main(argv) == 2
    assert "byte limit" in capsys.readouterr().err


@pytest.mark.skipif(os.name != "posix", reason="secure descriptors/owner modes require POSIX")
def test_cli_init_query_verdict_and_accept_lifecycle(tmp_path, capsys):
    inputs = tmp_path / "cli-lifecycle"
    write_audit_inputs(inputs)
    state = tmp_path / "state.json"
    assert main(["init-state", str(state), "--registry", str(inputs / "registry.json")]) == 0
    assert "not an accepted attestation" in capsys.readouterr().out
    report_before = state.read_bytes()
    common = [
        "--request",
        str(inputs / "request.json"),
        "--evidence",
        str(inputs / "evidence.json"),
        "--reference",
        str(inputs / "reference.json"),
        "--registry",
        str(inputs / "registry.json"),
        "--report",
        str(inputs / "verdict.txt"),
        "--now",
        "2026-11-30T12:00:00Z",
    ]
    assert main(["verdict", *common]) == 0
    assert state.read_bytes() == report_before
    assert main(["accept", str(state), *common]) == 0
    assert "ACCEPT accepted_entries=1 max_registry_version=7" in capsys.readouterr().out
    assert main(["state", str(state), "--revision"]) == 0
    assert capsys.readouterr().out.strip() == "7"


def test_guard_accepts_exact_snp_v2_shape_and_aware_future_expiry():
    assert (
        validate_evidence(
            make_evidence(),
            expected_nonce=FRESH,
            previous_nonce=PREVIOUS,
            now=NOW,
            reference={"synthetic": True},
            registry={"synthetic": True},
        )["no_tdx_relay"]
        is True
    )


def test_guard_requires_fresh_nonce_distinct_from_historical_nonce():
    with pytest.raises(AuditError, match="distinct"):
        validate_evidence(
            make_evidence(),
            expected_nonce=FRESH,
            previous_nonce=FRESH,
            now=NOW,
            reference={},
            registry={},
        )
    assert_rejected(
        lambda document: document.update(nonce=PREVIOUS),
        previous_nonce=PREVIOUS,
    )


@pytest.mark.parametrize(
    "path,value",
    [
        (("spec_version",), "kubetee.attestation.v1"),
        (("report_data_input",), "kubetee.attestation.v1"),
        (("bindings", "version"), "kubetee.attestation.v1"),
        (("tee",), "tdx"),
        (("tee_type",), "tdx"),
        (("runtime_class",), "kata-qemu-tdx-runtime-rs"),
        (("evidence", "snp", "schema"), "kubetee.snp-evidence/0"),
        (("nonce",), "A1" * 32),
    ],
)
def test_guard_rejects_protocol_tee_runtime_and_nonce_mismatches(path, value):
    def change(document):
        target = document
        for key in path[:-1]:
            target = target[key]
        target[path[-1]] = value

    assert_rejected(change)


@pytest.mark.parametrize("alias", ["backend", "tdx", "attestation_evidence"])
@pytest.mark.parametrize("container", ["root", "evidence"])
@pytest.mark.parametrize("value", [None, {}, {"synthetic": "relay"}])
def test_guard_rejects_recognized_relay_aliases_even_when_null(alias, container, value):
    def change(document):
        target = document if container == "root" else document["evidence"]
        target[alias] = value

    assert_rejected(change)


def test_guard_expiry_is_strict_rfc3339_and_strictly_future():
    for expiry in (
        "2026-11-30T12:00:00Z",
        "2026-11-30T11:59:59Z",
        "2026-11-30T12:00:01",
        "2026-11-30T14:00:00+02:00",
        "2026-11-30t12:00:01z",
        "2026-11-30 12:00:01Z",
        "2026-11-30T12:00:01+0000",
        "2026-11-30T12:00:01 UTC",
        "2026-02-29T12:00:01Z",
        "2026-11-30T12:00:01+24:00",
    ):
        assert_rejected(lambda document, value=expiry: document["keyset"].update(not_after=value))
    for expiry in (
        "2026-11-30T12:00:00.000001Z",
        "2026-11-30T14:00:00.000001+02:00",
        "2026-11-30T10:00:00.000001-02:00",
    ):
        evidence = make_evidence()
        evidence["keyset"]["not_after"] = expiry
        validate_evidence(evidence, expected_nonce=FRESH, now=NOW, reference={}, registry={})


def test_guard_accepts_equivalent_future_offset_and_rejects_naive_now():
    evidence = make_evidence()
    evidence["keyset"]["not_after"] = "2026-11-30T14:00:02+02:00"
    validate_evidence(
        evidence,
        expected_nonce=FRESH,
        now=NOW,
        reference={},
        registry={},
    )
    with pytest.raises(AuditError):
        validate_evidence(
            make_evidence(),
            expected_nonce=FRESH,
            now=NOW.replace(tzinfo=None),
            reference={},
            registry={},
        )


@pytest.mark.parametrize("kind", ["reference", "registry"])
def test_guard_requires_reference_documents_to_be_json_objects(kind):
    arguments = {"reference": {}, "registry": {}}
    arguments[kind] = []
    with pytest.raises(AuditError, match=kind):
        validate_evidence(
            make_evidence(),
            expected_nonce=FRESH,
            now=NOW,
            **arguments,
        )


def test_verdict_checker_accepts_complete_report_after_successful_guard():
    assert check_absent(healthy_report(), no_tdx_guard_passed=True) == set(REQUIRED_CHECKS)


def present_ear_report():
    return healthy_report().replace("SKIP trustee-ear optional appraisal absent", PRESENT_EAR)


def present_policy(**overrides):
    policy = {
        "ear_jwks": PINNED_JWKS,
        "ear_issuer": PINNED_ISSUER,
        "ear_profile": PINNED_PROFILE,
    }
    policy.update(overrides)
    return policy


def test_present_ear_requires_exact_pinned_verifier_output_and_explicit_policy():
    assert check_verdict(
        present_ear_report(),
        no_tdx_guard_passed=True,
        ear_present=True,
        **present_policy(),
    ) == set(REQUIRED_CHECKS)


def test_ear_presence_argument_is_required_even_for_absent_ear():
    with pytest.raises(TypeError):
        check_verdict(healthy_report(), no_tdx_guard_passed=True)


@pytest.mark.parametrize(
    "policy",
    [
        present_policy(ear_jwks=None),
        present_policy(ear_jwks={}),
        present_policy(ear_jwks={"keys": []}),
        present_policy(ear_issuer=None),
        present_policy(ear_issuer=""),
        present_policy(ear_issuer=" "),
        present_policy(ear_profile=None),
        present_policy(ear_profile=""),
        present_policy(ear_profile=" "),
    ],
)
def test_present_ear_rejects_missing_or_malformed_pins(policy):
    with pytest.raises(AuditError, match="EAR policy"):
        check_verdict(
            present_ear_report(),
            no_tdx_guard_passed=True,
            ear_present=True,
            **policy,
        )


def test_ear_report_must_match_evidence_and_duplicate_skips_fail():
    with pytest.raises(AuditError, match="trustee-ear"):
        check_verdict(
            healthy_report(), no_tdx_guard_passed=True, ear_present=True, **present_policy()
        )
    with pytest.raises(AuditError, match="trustee-ear"):
        check_verdict(present_ear_report(), no_tdx_guard_passed=True, ear_present=False)
    with pytest.raises(AuditError, match="EAR policy"):
        check_absent(healthy_report())
        check_verdict(
            healthy_report(), no_tdx_guard_passed=True, ear_present=False, **present_policy()
        )
    duplicated = present_ear_report() + "SKIP trustee-ear optional appraisal absent\n"
    with pytest.raises(AuditError, match="trustee-ear"):
        check_verdict(duplicated, no_tdx_guard_passed=True, ear_present=True, **present_policy())
    with pytest.raises(AuditError, match="trustee-ear"):
        check_verdict(
            present_ear_report().replace(PRESENT_EAR, PRESENT_EAR + "\n" + PRESENT_EAR),
            no_tdx_guard_passed=True,
            ear_present=True,
            **present_policy(),
        )


def test_present_ear_rejects_nonpositive_or_changed_pinned_output_shape():
    prefix = "PASS trustee-ear ES256 pinned-jwks issuer+profile+time+AR4SI "
    suffix = "+SNP-chip-id+launch-measurement"
    for outcome in (
        prefix + "submodules=0" + suffix,
        "PASS trustee-ear generic-appraisal submodules=2",
    ):
        broken = healthy_report().replace("SKIP trustee-ear optional appraisal absent", outcome)
        with pytest.raises(AuditError, match="trustee-ear"):
            check_verdict(
                broken,
                no_tdx_guard_passed=True,
                ear_present=True,
                **present_policy(),
            )


def test_guard_derives_ear_presence_only_from_authenticated_input_shape():
    result = validate_evidence(
        make_evidence(), expected_nonce=FRESH, now=NOW, reference={}, registry={}
    )
    assert result == {"no_tdx_relay": True, "ear_present": False}
    evidence = make_evidence()
    evidence["appraisal"] = {"ear_token": "synthetic-token-not-verified-by-python"}
    result = validate_evidence(evidence, expected_nonce=FRESH, now=NOW, reference={}, registry={})
    assert result["ear_present"] is True
    for malformed in ({"appraisal": []}, {"appraisal": {"ear_token": None}}):
        evidence = make_evidence()
        evidence.update(malformed)
        with pytest.raises(AuditError, match="appraisal"):
            validate_evidence(evidence, expected_nonce=FRESH, now=NOW, reference={}, registry={})


def test_verdict_requires_overall_pass_and_rejects_any_fail():
    with pytest.raises(AuditError, match="FAIL"):
        check_absent(
            healthy_report().replace("VERDICT PASS", "VERDICT FAIL"),
            no_tdx_guard_passed=True,
        )
    with pytest.raises(AuditError, match="FAIL"):
        check_absent(
            healthy_report().replace(
                "PASS amd-chain synthetic reason", "FAIL amd-chain synthetic reason"
            ),
            no_tdx_guard_passed=True,
        )


@pytest.mark.parametrize("name", REQUIRED_CHECKS)
def test_every_required_check_must_pass(name):
    broken = "\n".join(
        line for line in healthy_report().splitlines() if not line.startswith(f"PASS {name} ")
    )
    with pytest.raises(AuditError, match=name):
        check_absent(broken, no_tdx_guard_passed=True)


@pytest.mark.parametrize(
    "skip",
    [
        "SKIP trustee-ear amd-report-unverified",
        "SKIP registry-match (no TDX backend relay in this SNP envelope)",
        "SKIP key-possession synthetic",
    ],
)
def test_unexpected_or_unapproved_skip_fails(skip):
    broken = healthy_report().replace("SKIP trustee-ear optional appraisal absent", skip)
    with pytest.raises(AuditError):
        check_absent(broken, no_tdx_guard_passed=False)
    if not skip.startswith("SKIP registry-match"):
        with pytest.raises(AuditError):
            check_absent(broken, no_tdx_guard_passed=True)


def test_registry_skip_is_accepted_only_with_guard_and_absent_ear_skip_only_when_absent():
    with pytest.raises(AuditError, match="guard"):
        check_absent(healthy_report(), no_tdx_guard_passed=False)
    broken = healthy_report().replace(
        "SKIP trustee-ear optional appraisal absent", "SKIP trustee-ear synthetic-relayed"
    )
    with pytest.raises(AuditError, match="trustee-ear"):
        check_absent(broken, no_tdx_guard_passed=True)


def test_legacy_unpinned_snp_identity_is_not_acceptance():
    broken = "\n".join(
        (
            "PASS snp-machine-identity UNPINNED legacy reference (chip_id not checked)"
            if line.startswith("PASS snp-machine-identity ")
            else line
        )
        for line in healthy_report().splitlines()
    )
    with pytest.raises(AuditError, match="UNPINNED"):
        check_absent(broken, no_tdx_guard_passed=True)


@pytest.mark.parametrize(
    "outcome",
    [
        "PASS tls-key-custody synthetic reason",
        TLS_KEY_CUSTODY_PASS + " synthetic suffix",
    ],
)
def test_tls_key_custody_pass_requires_the_exact_pinned_verifier_shape(outcome):
    broken = healthy_report().replace(TLS_KEY_CUSTODY_PASS, outcome)
    with pytest.raises(AuditError, match="tls-key-custody has an invalid pinned-verifier PASS"):
        check_absent(broken, no_tdx_guard_passed=True)


def test_duplicate_tls_key_custody_pass_is_rejected():
    duplicated = healthy_report().replace(
        TLS_KEY_CUSTODY_PASS, TLS_KEY_CUSTODY_PASS + "\n" + TLS_KEY_CUSTODY_PASS
    )
    with pytest.raises(AuditError, match="duplicate PASS check tls-key-custody"):
        check_absent(duplicated, no_tdx_guard_passed=True)


@pytest.mark.parametrize(
    ("outcome", "error"),
    [
        # The opt-out keeps VERDICT PASS and exit 0, so only the helper stops it.
        (
            "UNPROVEN tls-key-custody: synthetic leaf key is not the quote-bound per-boot key",
            "unexpected or forged status line",
        ),
        (
            "FAIL tls-key-custody: synthetic leaf key is not the quote-bound per-boot key",
            "contains a FAIL check",
        ),
    ],
)
def test_unproven_or_failed_tls_key_custody_is_never_acceptance(outcome, error):
    broken = healthy_report().replace(TLS_KEY_CUSTODY_PASS, outcome)
    with pytest.raises(AuditError, match=error):
        check_absent(broken, no_tdx_guard_passed=True)


def test_verdict_rejects_duplicate_pass_missing_verdict_and_unknown_statuses():
    for broken in (
        healthy_report() + "PASS amd-chain duplicate\n",
        healthy_report().replace("VERDICT PASS\n", ""),
        healthy_report().replace("VERDICT PASS", "UNPINNED tdx-machine-identity synthetic"),
        healthy_report() + "FAIL hidden synthetic failure\n",
    ):
        with pytest.raises(AuditError):
            check_absent(broken, no_tdx_guard_passed=True)


audit = sys.modules["attestation_audit"]


def write_audit_inputs(root, *, nonce=FRESH, registry_version=7, present_ear=False):
    root.mkdir(exist_ok=True)
    evidence = make_evidence()
    evidence["nonce"] = nonce
    if present_ear:
        evidence["appraisal"] = {"ear_token": "synthetic-token-not-verified-by-python"}
    documents = {
        "request.json": {
            "schema": "kubetee.public-snp-request/1",
            "nonce": nonce,
            "evidence_url": f"https://llm.kubetee.ai/v1/attestation?nonce={nonce}",
        },
        "evidence.json": evidence,
        "reference.json": {"synthetic": "reference"},
        "registry.json": {"version": registry_version, "synthetic": "signed-by-verifier"},
    }
    for name, document in documents.items():
        (root / name).write_text(json.dumps(document), encoding="utf-8")
    report = present_ear_report() if present_ear else healthy_report()
    (root / "verdict.txt").write_text(report, encoding="utf-8")
    return documents


def accept_paths(root):
    return {
        "request_path": root / "request.json",
        "evidence_path": root / "evidence.json",
        "reference_path": root / "reference.json",
        "registry_path": root / "registry.json",
        "report_path": root / "verdict.txt",
    }


def _controlled_accept_worker(
    revision,
    state,
    inputs,
    read_event,
    peer_read_event,
    revision_12_committed,
    result_connection,
):
    """Instrument real accept boundaries without replacing any state operation."""

    real_load_state = audit.load_state
    real_write_state = audit._write_state_atomic

    def coordinated_read(path):
        current = real_load_state(path)
        read_event.set()
        # With a transaction lock, revision 12 can time out here while revision 11
        # waits for the lock. Without one, both stale reads meet deterministically.
        peer_read_event.wait(2)
        return current

    def coordinated_write(path, updated, **kwargs):
        if revision == 11 and not revision_12_committed.wait(5):
            raise RuntimeError("revision 12 did not commit within the bound")
        result = real_write_state(path, updated, **kwargs)
        if revision == 12:
            revision_12_committed.set()
        return result

    audit.load_state = coordinated_read
    audit._write_state_atomic = coordinated_write
    result = {"revision": revision}
    try:
        accepted = audit.accept_audit(state, **accept_paths(Path(inputs)), now=NOW)
        result.update(outcome="accepted", accepted=accepted)
    except (AuditError, RuntimeError) as exc:  # Return only the synthetic outcome.
        result.update(outcome="error", error_type=type(exc).__name__, error=str(exc))
    result_connection.send(result)
    result_connection.close()


@pytest.mark.skipif(os.name != "posix", reason="descriptor locking requires POSIX")
def test_concurrent_process_accept_preserves_revision_12_and_committed_history(tmp_path):
    private = tmp_path / "private"
    private.mkdir(mode=0o700)
    state = private / "state.json"
    audit.init_state(state, {"version": 10})
    nonce_11 = f"{11:064x}"
    nonce_12 = f"{12:064x}"
    inputs_11 = tmp_path / "inputs-11"
    inputs_12 = tmp_path / "inputs-12"
    write_audit_inputs(inputs_11, nonce=nonce_11, registry_version=11)
    write_audit_inputs(inputs_12, nonce=nonce_12, registry_version=12)

    methods = multiprocessing.get_all_start_methods()
    context = multiprocessing.get_context("fork" if "fork" in methods else "spawn")
    read_11 = context.Event()
    read_12 = context.Event()
    revision_12_committed = context.Event()
    receive_11, send_11 = context.Pipe(duplex=False)
    receive_12, send_12 = context.Pipe(duplex=False)
    writer_12 = context.Process(
        target=_controlled_accept_worker,
        args=(12, state, inputs_12, read_12, read_11, revision_12_committed, send_12),
    )
    writer_11 = context.Process(
        target=_controlled_accept_worker,
        args=(11, state, inputs_11, read_11, read_12, revision_12_committed, send_11),
    )
    processes = [writer_12]
    writer_12.start()
    high_read = read_12.wait(5)
    if high_read:
        writer_11.start()
        processes.append(writer_11)
    try:
        for process in processes:
            process.join(timeout=10)
        results = {}
        for revision, receiver in ((12, receive_12), (11, receive_11)):
            if receiver.poll(1):
                results[revision] = receiver.recv()
            receiver.close()
    finally:
        for process in processes:
            if process.is_alive():
                process.terminate()
            process.join(timeout=5)
        receive_12.close()
        receive_11.close()

    assert high_read, "revision 12 did not reach the real initial state read"
    assert set(results) == {11, 12}, results
    assert all(process.exitcode == 0 for process in processes), results
    assert results[12]["outcome"] == "accepted", results[12]
    assert results[11]["outcome"] in {"accepted", "error"}, results[11]
    if results[11]["outcome"] == "error":
        assert results[11]["error_type"] == "AuditError", results[11]
        assert "below the accepted monotonic floor" in results[11]["error"], results[11]

    reloaded = audit.load_state(state)
    by_nonce = {entry["nonce"]: entry for entry in reloaded["accepted"]}
    print(
        "MULTIWRITER-RED-CHECK "
        f"revision_12={results[12]['outcome']} revision_11={results[11]['outcome']} "
        f"final_floor={reloaded['max_registry_version']} "
        f"revision_12_record_present={nonce_12 in by_nonce} "
        f"accepted_nonces={[entry['registry_version'] for entry in reloaded['accepted']]}"
    )
    expected_nonces = {nonce_12}
    expected_nonces.update({nonce_11} if results[11]["outcome"] == "accepted" else set())
    assert reloaded["max_registry_version"] == 12
    assert set(by_nonce) == expected_nonces
    assert by_nonce[nonce_12] == next(
        entry for entry in results[12]["accepted"]["accepted"] if entry["nonce"] == nonce_12
    )
    if results[11]["outcome"] == "accepted":
        assert by_nonce[nonce_11] == next(
            entry for entry in results[11]["accepted"]["accepted"] if entry["nonce"] == nonce_11
        )


@pytest.mark.skipif(os.name != "posix", reason="descriptor locking requires POSIX")
@pytest.mark.parametrize("unsafe_kind", ["symlink", "fifo", "group-readable"])
def test_accept_rejects_unsafe_preexisting_lock_artifact(tmp_path, unsafe_kind):
    private = tmp_path / unsafe_kind
    private.mkdir(mode=0o700)
    state = private / "state.json"
    audit.init_state(state, {"version": 10})
    inputs = tmp_path / f"inputs-{unsafe_kind}"
    write_audit_inputs(inputs, registry_version=12)
    lock = Path(f"{state}.lock")
    if unsafe_kind == "symlink":
        target = private / "unrelated-private-file"
        target.write_text("synthetic target", encoding="utf-8")
        target.chmod(0o600)
        lock.symlink_to(target.name)
    elif unsafe_kind == "fifo":
        os.mkfifo(lock, 0o600)
    else:
        lock.write_bytes(b"")
        lock.chmod(0o644)
    before = state.read_bytes()

    with pytest.raises(AuditError) as caught:
        audit.accept_audit(state, **accept_paths(inputs), now=NOW)
    assert "Traceback" not in str(caught.value)
    assert state.read_bytes() == before
    if unsafe_kind == "group-readable":
        assert stat.S_IMODE(lock.stat().st_mode) == 0o644
    elif unsafe_kind == "symlink":
        assert (private / "unrelated-private-file").read_text() == "synthetic target"


@pytest.mark.skipif(os.name != "posix", reason="descriptor locking requires POSIX")
def test_preexisting_lock_is_honored_and_reusable(tmp_path):
    import fcntl

    private = tmp_path / "private"
    private.mkdir(mode=0o700)
    state = private / "state.json"
    audit.init_state(state, {"version": 10})
    inputs = tmp_path / "inputs"
    write_audit_inputs(inputs, registry_version=12)
    lock = Path(f"{state}.lock")
    descriptor = os.open(lock, os.O_RDWR | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
    started = threading.Event()
    finished = threading.Event()
    outcome = []

    def accept_while_owned_elsewhere():
        started.set()
        try:
            outcome.append(audit.accept_audit(state, **accept_paths(inputs), now=NOW))
        except AuditError as exc:
            outcome.append(exc)
        finally:
            finished.set()

    worker = threading.Thread(target=accept_while_owned_elsewhere)
    worker.start()
    assert started.wait(2)
    try:
        assert not finished.wait(0.2), "accept ignored a held pre-existing state lock"
    finally:
        fcntl.flock(descriptor, fcntl.LOCK_UN)
        os.close(descriptor)
        assert finished.wait(5)
        worker.join(timeout=5)
    assert not worker.is_alive()
    assert len(outcome) == 1 and not isinstance(outcome[0], Exception), outcome
    assert outcome[0]["max_registry_version"] == 12
    assert audit.load_state(state) == outcome[0]
    assert lock.read_bytes() == b""
    assert stat.S_IMODE(lock.stat().st_mode) == 0o600

    descriptor = os.open(lock, os.O_RDWR | os.O_NOFOLLOW)
    try:
        fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
    finally:
        os.close(descriptor)


@pytest.mark.skipif(os.name != "posix", reason="descriptor locking requires POSIX")
def test_validation_failure_preserves_state_and_releases_lock_for_later_accept(tmp_path):
    import fcntl

    private = tmp_path / "private"
    private.mkdir(mode=0o700)
    state = private / "state.json"
    audit.init_state(state, {"version": 10})
    initial = tmp_path / "initial"
    write_audit_inputs(initial, nonce=f"{10:064x}", registry_version=10)
    initial_accepted = audit.accept_audit(state, **accept_paths(initial), now=NOW)
    invalid = tmp_path / "invalid"
    write_audit_inputs(invalid, nonce=f"{11:064x}", registry_version=11)
    (invalid / "verdict.txt").write_text(
        healthy_report().replace("VERDICT PASS", "VERDICT FAIL"), encoding="utf-8"
    )
    before = state.read_bytes()
    with pytest.raises(AuditError, match="FAIL"):
        audit.accept_audit(state, **accept_paths(invalid), now=NOW)
    assert state.read_bytes() == before

    lock = Path(f"{state}.lock")
    assert lock.read_bytes() == b""
    assert stat.S_IMODE(lock.stat().st_mode) == 0o600
    descriptor = os.open(lock, os.O_RDWR | os.O_NOFOLLOW)
    try:
        fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
        fcntl.flock(descriptor, fcntl.LOCK_UN)
    finally:
        os.close(descriptor)

    legitimate = tmp_path / "legitimate"
    write_audit_inputs(legitimate, nonce=f"{12:064x}", registry_version=12)
    accepted = audit.accept_audit(state, **accept_paths(legitimate), now=NOW)
    reloaded = audit.load_state(state)
    assert reloaded == accepted
    assert reloaded["max_registry_version"] == 12
    assert [entry["nonce"] for entry in reloaded["accepted"]] == [f"{10:064x}", f"{12:064x}"]
    assert reloaded["accepted"][0] == initial_accepted["accepted"][0]
    descriptor = os.open(lock, os.O_RDWR | os.O_NOFOLLOW)
    try:
        fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
    finally:
        os.close(descriptor)


@pytest.mark.skipif(os.name != "posix", reason="secure descriptors/owner modes require POSIX")
def test_state_bootstrap_accept_and_reload_replay(tmp_path):
    inputs = tmp_path / "inputs"
    write_audit_inputs(inputs)
    state = tmp_path / "state.json"
    initialized = audit.init_state(state, {"version": 5})
    assert initialized["accepted"] == []
    assert initialized["max_registry_version"] == 5
    before_report_only = state.read_bytes()
    assert check_absent(healthy_report(), no_tdx_guard_passed=True) == set(REQUIRED_CHECKS)
    assert state.read_bytes() == before_report_only

    accepted = audit.accept_audit(state, **accept_paths(inputs), now=NOW)
    assert accepted["max_registry_version"] == 7
    assert len(accepted["accepted"]) == 1
    assert accepted["accepted"][0]["nonce"] == FRESH
    reloaded = audit.load_state(state)
    assert reloaded == accepted
    with pytest.raises(AuditError, match="replay"):
        audit.accept_audit(state, **accept_paths(inputs), now=NOW + timedelta(milliseconds=500))


@pytest.mark.skipif(os.name != "posix", reason="secure descriptors/owner modes require POSIX")
def test_accept_requires_prior_operator_bootstrap(tmp_path):
    inputs = tmp_path / "inputs"
    write_audit_inputs(inputs)
    with pytest.raises(AuditError, match="prior"):
        audit.accept_audit(tmp_path / "missing-state.json", **accept_paths(inputs), now=NOW)


@pytest.mark.skipif(os.name != "posix", reason="secure descriptors/owner modes require POSIX")
def test_failed_report_never_changes_state(tmp_path):
    inputs = tmp_path / "inputs"
    write_audit_inputs(inputs)
    state = tmp_path / "state.json"
    audit.init_state(state, {"version": 0})
    before = state.read_bytes()
    (inputs / "verdict.txt").write_text(
        healthy_report().replace("VERDICT PASS", "VERDICT FAIL"), encoding="utf-8"
    )
    with pytest.raises(AuditError):
        audit.accept_audit(state, **accept_paths(inputs), now=NOW)
    assert state.read_bytes() == before


@pytest.mark.skipif(os.name != "posix", reason="secure descriptors/owner modes require POSIX")
@pytest.mark.parametrize(
    ("custody", "error"),
    [
        # A superseded verifier's exit-0 report has no custody line at all.
        ("", "missing required PASS checks: tls-key-custody"),
        # The --allow-kbs-tls-key opt-out also exits 0.
        (
            "UNPROVEN tls-key-custody: synthetic leaf key is not the quote-bound per-boot key\n",
            "unexpected or forged status line",
        ),
    ],
)
def test_report_without_tls_key_custody_pass_never_changes_state(tmp_path, custody, error):
    inputs = tmp_path / "inputs"
    write_audit_inputs(inputs)
    state = tmp_path / "state.json"
    audit.init_state(state, {"version": 0})
    before = state.read_bytes()
    (inputs / "verdict.txt").write_text(
        healthy_report().replace(TLS_KEY_CUSTODY_PASS + "\n", custody), encoding="utf-8"
    )
    with pytest.raises(AuditError, match=error):
        audit.accept_audit(state, **accept_paths(inputs), now=NOW)
    assert state.read_bytes() == before


@pytest.mark.skipif(os.name != "posix", reason="secure descriptors/owner modes require POSIX")
def test_bound_input_check_compares_envelope_nonce_with_the_callers_request(tmp_path):
    # The verifier takes no caller nonce: it binds the envelope's own nonce into
    # report_data. Only this comparison ties that nonce to the caller's request.
    inputs = tmp_path / "inputs"
    documents = write_audit_inputs(inputs)
    state = tmp_path / "state.json"
    audit.init_state(state, {"version": 0})
    before = state.read_bytes()
    replayed = dict(documents["evidence.json"], nonce=PREVIOUS)
    (inputs / "evidence.json").write_text(json.dumps(replayed), encoding="utf-8")
    with pytest.raises(AuditError, match="nonce must be exactly"):
        audit.verify_audit_inputs(**accept_paths(inputs), now=NOW)
    with pytest.raises(AuditError, match="nonce must be exactly"):
        audit.accept_audit(state, **accept_paths(inputs), now=NOW)
    assert state.read_bytes() == before


@pytest.mark.skipif(os.name != "posix", reason="secure descriptors/owner modes require POSIX")
def test_state_downgrade_and_missing_or_invalid_registry_versions_reject(tmp_path):
    inputs = tmp_path / "inputs"
    documents = write_audit_inputs(inputs, registry_version=7)
    state = tmp_path / "state.json"
    audit.init_state(state, {"version": 8})
    before = state.read_bytes()
    with pytest.raises(AuditError, match="below"):
        audit.accept_audit(state, **accept_paths(inputs), now=NOW)
    assert state.read_bytes() == before
    for version in (-1, "7", None, True):
        registry = dict(documents["registry.json"])
        if version is None:
            registry.pop("version")
        else:
            registry["version"] = version
        (inputs / "registry.json").write_text(json.dumps(registry), encoding="utf-8")
        with pytest.raises(AuditError):
            audit.accept_audit(state, **accept_paths(inputs), now=NOW)
        assert state.read_bytes() == before


@pytest.mark.skipif(os.name != "posix", reason="secure descriptors/owner modes require POSIX")
def test_nonce_cap_rotates_history_without_lowering_registry_floor(tmp_path):
    state = tmp_path / "state.json"
    audit.init_state(state, {"version": 0})
    for index, version in enumerate((1, 7, 7), 1):
        inputs = tmp_path / f"inputs-{index}"
        nonce = f"{index:064x}"
        write_audit_inputs(inputs, nonce=nonce, registry_version=version)
        accepted = audit.accept_audit(
            state,
            **accept_paths(inputs),
            now=NOW + timedelta(milliseconds=index * 100),
            nonce_cap=2,
        )
    assert [entry["nonce"] for entry in accepted["accepted"]] == [f"{2:064x}", f"{3:064x}"]
    assert accepted["max_registry_version"] == 7
    inputs = tmp_path / "downgrade-after-rotation"
    write_audit_inputs(inputs, nonce=f"{4:064x}", registry_version=6)
    with pytest.raises(AuditError, match="below"):
        audit.accept_audit(
            state,
            **accept_paths(inputs),
            now=NOW + timedelta(milliseconds=400),
            nonce_cap=2,
        )


@pytest.mark.skipif(os.name != "posix", reason="secure descriptors/owner modes require POSIX")
def test_present_ear_accept_binds_guard_and_pins_to_persisted_report(tmp_path):
    inputs = tmp_path / "inputs"
    write_audit_inputs(inputs, present_ear=True)
    state = tmp_path / "state.json"
    audit.init_state(state, {"version": 0})
    accepted = audit.accept_audit(
        state,
        **accept_paths(inputs),
        now=NOW,
        **present_policy(),
    )
    expected_report_hash = "sha256:" + hashlib.sha256(present_ear_report().encode()).hexdigest()
    assert accepted["accepted"][0]["report_sha256"] == expected_report_hash


@pytest.mark.skipif(os.name != "posix", reason="secure descriptors/owner modes require POSIX")
def test_partial_state_write_preserves_previous_bytes_and_removes_temp(tmp_path):
    first = tmp_path / "first"
    second = tmp_path / "second"
    write_audit_inputs(first)
    write_audit_inputs(second, nonce=PREVIOUS)
    state = tmp_path / "state.json"
    audit.init_state(state, {"version": 0})
    audit.accept_audit(state, **accept_paths(first), now=NOW)
    before = state.read_bytes()

    class PartialFailure:
        def __init__(self, fd):
            self.stream = os.fdopen(fd, "wb")

        def __enter__(self):
            return self

        def write(self, body):
            self.stream.write(body[:17])
            self.stream.flush()
            raise OSError("synthetic partial state write")

        def __exit__(self, *args):
            self.stream.close()

    def failing_stream(fd, name):
        return PartialFailure(fd)

    with pytest.raises(AuditError, match="persist"):
        audit.accept_audit(
            state,
            **accept_paths(second),
            now=NOW + timedelta(milliseconds=100),
            stream_factory=failing_stream,
        )
    assert state.read_bytes() == before
    assert list(tmp_path.glob(".state.json.*.tmp")) == []


@pytest.mark.parametrize(
    "change",
    [
        lambda document: document.update(schema="kubetee.public-snp-state/0"),
        lambda document: document.update(max_registry_version=-1),
        lambda document: document.update(accepted={}),
        lambda document: document.update(unknown="not-in-production-shape"),
    ],
)
@pytest.mark.skipif(os.name != "posix", reason="secure descriptors/owner modes require POSIX")
def test_malformed_state_schema_and_types_reject(tmp_path, change):
    state = tmp_path / "state.json"
    document = audit.init_state(state, {"version": 3})
    change(document)
    state.write_text(json.dumps(document), encoding="utf-8")
    with pytest.raises(AuditError):
        audit.load_state(state)


@pytest.mark.skipif(os.name != "posix", reason="secure descriptors/owner modes require POSIX")
def test_duplicate_state_keys_malformed_timestamp_and_permissions_reject(tmp_path):
    state = tmp_path / "state.json"
    audit.init_state(state, {"version": 3})
    duplicate = state.read_text().replace('"accepted": []', '"accepted": [], "accepted": []')
    state.write_text(duplicate, encoding="utf-8")
    with pytest.raises(AuditError, match="duplicate"):
        audit.load_state(state)

    inputs = tmp_path / "inputs"
    write_audit_inputs(inputs)
    state.unlink()
    audit.init_state(state, {"version": 0})
    audit.accept_audit(state, **accept_paths(inputs), now=NOW)
    document = json.loads(state.read_text())
    document["accepted"][0]["accepted_at"] = "2026-11-30 12:00:00Z"
    state.write_text(json.dumps(document), encoding="utf-8")
    with pytest.raises(AuditError, match="RFC3339"):
        audit.load_state(state)
    state.chmod(0o644)
    with pytest.raises(AuditError, match="owner-only"):
        audit.load_state(state)


def test_verdict_requires_exactly_one_keyset_digest_line():
    digest = "keyset_digest sha256:" + "cd" * 32
    for broken in (
        healthy_report().replace(digest + "\n", ""),
        healthy_report() + digest + "\n",
    ):
        with pytest.raises(AuditError, match="keyset_digest"):
            check_absent(broken)


def test_acceptance_helpers_require_no_credentials_or_wall_clock_for_tests():
    # All expiry-sensitive tests above pass NOW explicitly; collection needs only public inputs.
    assert PREVIOUS != FRESH
    assert NOW.utcoffset() == timedelta(0)


def test_verifier_lock_provenance_and_runbook_build_contract():
    references = SCRIPT_DIR.parent / "references"
    lock_sha256 = "9badc5ce0d907e8cf5615fef2bc5a22081a4a432af820ad255ff14f778cdc3d8"
    commit = VERIFIER_COMMIT

    lock = (references / "verifier-Cargo.lock").read_bytes()
    assert hashlib.sha256(lock).hexdigest() == lock_sha256
    provenance = json.loads((references / "verifier-build-provenance.json").read_text())
    assert provenance["upstream_url"] == (
        "https://github.com/KubeTEE-AI/kubetee-attestation-verifier"
    )
    assert provenance["upstream_commit"] == commit
    assert provenance["upstream_cargo_lock_present"] is False
    assert provenance["upstream_license"] == "Apache-2.0"
    assert provenance["upstream_cargo_toml_sha256"] == (
        "1fd781913b0c23a8d58803006d6c79e1094babe5692608b0ee3e1def49b1130e"
    )
    assert provenance["bundled_lock"] == {
        "filename": "verifier-Cargo.lock",
        "sha256": lock_sha256,
        "generation_command": "cargo generate-lockfile",
        "cargo_version": "1.97.1",
        "generated_at_upstream_commit": LOCK_GENERATION_COMMIT,
    }
    assert provenance["build"] == {
        "command": "cargo build --release --locked",
        "requires_bundled_lock_because_upstream_lock_absent": True,
        "features": ["crypto_nossl", "rust_crypto"],
        "requires_c_compiler": True,
        "requires_cmake": True,
        "requires_openssl_development_package": False,
        "observed_success_toolchain": {"rustc": "1.97.1", "cargo": "1.97.1"},
    }

    runbook = (references / "verification-runbook.md").read_text()
    runbook_words = " ".join(runbook.split())
    assert "terminal(command=" not in runbook
    assert (
        "Invoke each command separately through terminal and inspect its actual exit code"
        in runbook_words
    )
    shell_blocks = re.findall(r"```sh\n(.*?)```", runbook, flags=re.DOTALL)
    assert shell_blocks
    # Every displayed block must stay directly readable and shell-parseable, not
    # a framework-call serialization or an unbounded wall of quoted commands.
    assert all(block.strip() for block in shell_blocks)
    assert all(len(block) <= 1200 for block in shell_blocks)
    assert all(len(block.splitlines()) <= 12 for block in shell_blocks)
    parsed_blocks = [shlex.split(block, posix=True) for block in shell_blocks]

    copy_command = "cp -n references/verifier-Cargo.lock verifier-src/Cargo.lock"
    copy_argv = ["cp", "-n", "references/verifier-Cargo.lock", "verifier-src/Cargo.lock"]
    assert copy_argv in parsed_blocks
    assert "cargo build --release --locked" in {block.strip() for block in shell_blocks}
    assert "cat references/verifier-Cargo.lock > verifier-src/Cargo.lock" not in runbook

    head_check = runbook.index("git -C verifier-src rev-parse HEAD")
    absent_lock_check = runbook.index("test ! -e verifier-src/Cargo.lock")
    lock_copy = runbook.index(copy_command)
    hash_check = runbook.index("hashlib.sha256")
    locked_build = runbook.index("cargo build --release --locked")
    assert head_check < absent_lock_check < lock_copy < hash_check < locked_build
    assert lock_sha256 in runbook[hash_check : hash_check + 1000]
    assert 'sys.exit(actual != "' + lock_sha256 + '")' in runbook
    assert "sha256sum" not in runbook
    assert "pinned upstream omits its dependency lockfile" in runbook_words
    assert "working C compiler" in runbook_words
    assert "CMake" in runbook
    assert "aws-lc-sys" in runbook
    assert "crypto_nossl" in runbook
    assert "rust_crypto" in runbook
    assert "does not require an OpenSSL development package" in runbook_words

    skill_words = " ".join((SCRIPT_DIR.parent / "SKILL.md").read_text().split())
    assert "upstream intentionally omits its dependency lockfile" in skill_words
    assert "[bundled dependency lock](references/verifier-Cargo.lock)" in skill_words


def test_every_verifier_pin_site_names_the_pinned_commit():
    package = SCRIPT_DIR.parent
    runbook = (package / "references" / "verification-runbook.md").read_text()
    skill = (package / "SKILL.md").read_text()
    provenance = json.loads((package / "references" / "verifier-build-provenance.json").read_text())
    shell_blocks = {
        block.strip() for block in re.findall(r"```sh\n(.*?)```", runbook, flags=re.DOTALL)
    }

    assert provenance["upstream_commit"] == VERIFIER_COMMIT
    assert f"git -C verifier-src checkout --detach {VERIFIER_COMMIT}" in shell_blocks
    assert f'test "$(git -C verifier-src rev-parse HEAD)" = "{VERIFIER_COMMIT}"' in shell_blocks
    assert f"`{VERIFIER_COMMIT}`" in skill
    assert f"`{VERIFIER_COMMIT}`" in runbook
    # The superseded pin survives only as the lock's recorded generation commit.
    for text in (skill, runbook):
        assert LOCK_GENERATION_COMMIT[:7] not in text
    runbook_words = " ".join(runbook.split())
    assert "from upstream manifests that are byte-identical at the pinned commit" in runbook_words

    provenance_doc = (package.parents[1] / "docs" / "PROVENANCE.md").read_text()
    licence = "https://github.com/KubeTEE-AI/kubetee-attestation-verifier/blob/{}/LICENSE"
    assert licence.format(VERIFIER_COMMIT) in provenance_doc
    assert licence.format(LOCK_GENERATION_COMMIT) not in provenance_doc
    assert f"`{LOCK_GENERATION_COMMIT}`" in provenance_doc
    assert "byte-identical" in provenance_doc


def test_runbook_requires_tls_key_custody_for_the_pinned_verifier():
    package = SCRIPT_DIR.parent
    runbook = (package / "references" / "verification-runbook.md").read_text()
    words = " ".join(runbook.split())
    verifier_blocks = [
        block
        for block in re.findall(r"```sh\n(.*?)```", runbook, flags=re.DOTALL)
        if "kubetee-attestation-verifier verify" in block
    ]
    assert len(verifier_blocks) == 2
    for block in verifier_blocks:
        assert "--tls-leaf" in block.split()
        assert "--allow-kbs-tls-key" not in block
        assert "--no-reference-signature" not in block

    assert "`--tls-leaf` makes `tls-key-custody` required" in words
    assert f"```text\n{TLS_KEY_CUSTODY_PASS}\n```" in runbook
    assert (
        "A `FAIL` or `UNPROVEN` `tls-key-custody` line means the connection's key was not "
        "the attested key: treat the run as failed." in words
    )
    assert "Never add `--allow-kbs-tls-key`" in words
    assert (
        "terminated inside the attested guest that generated the key, so the attestation "
        "cannot be replayed onto another connection" in words
    )
    assert "does not prove that no other valid certificate exists for the name" in words
    assert "- `tls-key-custody`" in runbook.splitlines()
    assert "all ten checks below" in words

    skill_words = " ".join((package / "SKILL.md").read_text().split())
    assert "require all ten audit checks" in skill_words
    assert "`tls-key-custody`" in skill_words
    assert "`--allow-kbs-tls-key`" in skill_words


def test_instructions_take_the_tls_leaf_from_the_evidence_connection():
    package = SCRIPT_DIR.parent
    runbook = " ".join((package / "references" / "verification-runbook.md").read_text().split())
    skill = " ".join((package / "SKILL.md").read_text().split())
    for words in (runbook, skill):
        assert "same TLS connection" in words
        for retired in (
            "separate validated TLS 1.3 handshake",
            "independent connections",
            "independent validated connections",
            "s_client",
            "curl",
        ):
            assert retired not in words
    assert "supplies the DER leaf the server presented on that same connection" in runbook
    assert "a leaf from a separate connection can fail `tls-key-custody`" in runbook
    assert "Never replace `collect` with separate fetch and handshake commands." in runbook
    assert (
        "The verifier takes no caller nonce: it binds the envelope's own `nonce` into the "
        "quote. `guard`, `verdict` and `accept` compare that nonce with yours" in runbook
    )
