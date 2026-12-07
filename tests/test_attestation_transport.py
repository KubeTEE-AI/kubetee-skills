"""Real-socket tests for the attestation helper's bounded HTTPS transport.

Every peer is a loopback TLS 1.3 server or a socket.socketpair() end driven by
a thread in this process. The throwaway CA and leaves are generated with the
openssl CLI at test time and trusted only by the test's own TLS context. The
fixed public names resolve only to loopback, so nothing leaves the host.
"""

from __future__ import annotations

import json
import os
import shutil
import socket
import ssl
import subprocess
import sys
import threading
import time
import tracemalloc
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from types import SimpleNamespace

import pytest

SCRIPT_DIR = (
    Path(__file__).resolve().parents[1] / "skills" / "kubetee-attestation-verification" / "scripts"
)
sys.path.insert(0, str(SCRIPT_DIR))

import attestation_audit as audit

FRESH = "a1" * 32
EVIDENCE_TARGET = f"/v1/attestation?nonce={FRESH}"
REFERENCE_TARGET = "/.well-known/tee-measurements.json"
REGISTRY_TARGET = "/.well-known/tee-measurements-registry.json"
REFERENCE_URL = "https://kubetee.ai" + REFERENCE_TARGET
# One small shared budget keeps every deadline test well under a second; a
# trickling peer would need TRICKLE_SECONDS, far beyond the asserted bound.
DEADLINE_SECONDS = 0.25
LATE_SECONDS = DEADLINE_SECONDS + 0.5
TRICKLE = [(0.1, b"x")] * 15
TRICKLE_SECONDS = 1.5

CA_CONFIG = """\
[req]
distinguished_name = dn
prompt = no
[dn]
CN = {name}
[ca]
basicConstraints = critical,CA:TRUE
keyUsage = critical,keyCertSign,cRLSign
subjectKeyIdentifier = hash
"""

LEAF_CONFIG = """\
[req]
distinguished_name = dn
prompt = no
[dn]
CN = {name}
[leaf]
basicConstraints = critical,CA:FALSE
keyUsage = critical,digitalSignature
extendedKeyUsage = serverAuth
subjectAltName = DNS:llm.kubetee.ai,DNS:kubetee.ai
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid
"""


@dataclass(frozen=True)
class Identity:
    certificate: Path
    key: Path
    der: bytes


@dataclass(frozen=True)
class TLSMaterial:
    ca: Path
    replica_a: Identity
    replica_b: Identity
    untrusted: Identity


def _openssl(directory: Path, *arguments: str) -> None:
    subprocess.run(
        ["openssl", *arguments], cwd=directory, check=True, capture_output=True, timeout=60
    )


def _certificate_authority(directory: Path, name: str) -> None:
    (directory / f"{name}.cnf").write_text(CA_CONFIG.format(name=f"synthetic test {name}"))
    _openssl(
        directory, "ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", f"{name}.key"
    )
    _openssl(
        directory,
        *("req", "-new", "-x509", "-sha256", "-days", "2", "-key", f"{name}.key"),
        *("-out", f"{name}.pem", "-config", f"{name}.cnf", "-extensions", "ca"),
    )


def _leaf(directory: Path, name: str, authority: str, serial: int) -> Identity:
    (directory / f"{name}.cnf").write_text(LEAF_CONFIG.format(name=f"synthetic {name}"))
    _openssl(
        directory, "ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", f"{name}.key"
    )
    _openssl(
        directory,
        *("req", "-new", "-sha256", "-key", f"{name}.key", "-out", f"{name}.csr"),
        *("-config", f"{name}.cnf"),
    )
    _openssl(
        directory,
        *("x509", "-req", "-sha256", "-days", "2", "-in", f"{name}.csr"),
        *("-CA", f"{authority}.pem", "-CAkey", f"{authority}.key", "-set_serial", str(serial)),
        *("-out", f"{name}.pem", "-extfile", f"{name}.cnf", "-extensions", "leaf"),
    )
    pem = (directory / f"{name}.pem").read_text()
    return Identity(
        directory / f"{name}.pem", directory / f"{name}.key", ssl.PEM_cert_to_DER_cert(pem)
    )


@pytest.fixture(scope="session")
def tls_material(tmp_path_factory):
    if shutil.which("openssl") is None:
        pytest.skip("the openssl CLI generates the throwaway loopback certificates")
    directory = tmp_path_factory.mktemp("synthetic-tls")
    _certificate_authority(directory, "ca")
    _certificate_authority(directory, "other-ca")
    return TLSMaterial(
        ca=directory / "ca.pem",
        replica_a=_leaf(directory, "replica-a", "ca", 2),
        replica_b=_leaf(directory, "replica-b", "ca", 3),
        untrusted=_leaf(directory, "untrusted", "other-ca", 4),
    )


@dataclass
class Reply:
    """One scripted reply: timed writes, then close_notify, a ragged TCP close, or hold."""

    writes: list[tuple[float, bytes]]
    close: str = "notify"
    after_writes: Callable[[], None] | None = None


def response(body: bytes, *, status: str = "200 OK", headers=None) -> bytes:
    fields = {"Content-Type": "application/json", "Content-Length": str(len(body))}
    fields.update(headers or {})
    head = "".join(f"{name}: {value}\r\n" for name, value in fields.items() if value is not None)
    return f"HTTP/1.1 {status}\r\n{head}\r\n".encode("ascii") + body


def once(data: bytes, *, close: str = "notify") -> Reply:
    return Reply([(0.0, data)], close)


def fixed(reply: Reply):
    return lambda head, index: reply


def by_target(replies: dict[str, Reply]):
    def route(head: bytes, index: int) -> Reply:
        target = head.split(b" ", 2)[1].decode("ascii")
        return replies[target.split("?", 1)[0]]

    return route


def expected_request(target: str, host: str) -> bytes:
    return (
        f"GET {target} HTTP/1.1\r\n"
        f"Host: {host}\r\n"
        "Accept: application/json, application/octet-stream\r\n"
        "Accept-Encoding: identity\r\n"
        "User-Agent: kubetee-public-snp-audit/1\r\n"
        "Connection: close\r\n"
        "\r\n"
    ).encode("ascii")


@dataclass
class LoopbackTLSServer:
    """Serve sequential loopback TLS 1.3 connections; replica i % n answers connection i."""

    identities: list[Identity]
    route: Callable[[bytes, int], Reply]
    requests: list[bytes] = field(default_factory=list)
    accepted: int = 0

    def __post_init__(self):
        self.contexts = []
        for identity in self.identities:
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            context.minimum_version = ssl.TLSVersion.TLSv1_3
            context.load_cert_chain(identity.certificate, identity.key)
            self.contexts.append(context)
        self.stop = threading.Event()
        self.handled = threading.Semaphore(0)
        self.listener = socket.create_server(("127.0.0.1", 0))
        self.listener.settimeout(0.05)
        self.port = self.listener.getsockname()[1]
        self.thread = threading.Thread(target=self._serve, daemon=True)
        self.thread.start()

    def close(self):
        self.stop.set()
        self.thread.join(5)
        self.listener.close()

    def wait_handled(self, count: int) -> None:
        for _ in range(count):
            assert self.handled.acquire(timeout=5), "the loopback server did not finish"

    def _serve(self):
        while not self.stop.is_set():
            try:
                connection, _ = self.listener.accept()
            except TimeoutError:
                continue
            except OSError:
                return
            index = self.accepted
            self.accepted += 1
            try:
                self._answer(connection, index)
            except OSError:
                pass  # The client may abandon a reply mid-stream; that is under test.
            finally:
                connection.close()
                self.handled.release()

    def _answer(self, connection, index):
        connection.settimeout(5)
        context = self.contexts[index % len(self.contexts)]
        with context.wrap_socket(connection, server_side=True) as tls:
            head = b""
            while b"\r\n\r\n" not in head:
                chunk = tls.recv(4096)
                if not chunk:
                    return
                head += chunk
            self.requests.append(head)
            planned = self.route(head, index)
            for delay, data in planned.writes:
                if delay and self.stop.wait(delay):
                    return
                tls.sendall(data)
            if planned.after_writes is not None:
                planned.after_writes()
            if planned.close == "notify":
                tls.settimeout(1)
                tls.unwrap()
            elif planned.close == "ragged":
                tls.shutdown(socket.SHUT_RDWR)
            else:
                self.stop.wait(5)


@pytest.fixture
def loopback_names(monkeypatch):
    """Resolve only the fixed public names, and only to the test server's loopback port."""

    routes: dict[str, int] = {}
    lookups: list[str] = []

    def resolve(host, port, *args, **kwargs):
        lookups.append(host)
        if host not in routes:
            raise socket.gaierror(socket.EAI_NONAME, "synthetic resolver: unrouted name")
        address = ("127.0.0.1", routes[host])
        return [(socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, "", address)]

    monkeypatch.setattr(socket, "getaddrinfo", resolve)
    return SimpleNamespace(routes=routes, lookups=lookups)


@pytest.fixture
def trust_test_ca(monkeypatch, tls_material):
    real_build = audit.build_tls_context

    def build():
        context = real_build()
        context.load_verify_locations(cafile=str(tls_material.ca))
        return context

    monkeypatch.setattr(audit, "build_tls_context", build)


@pytest.fixture
def public_server(tls_material, loopback_names, trust_test_ca):
    servers = []

    def start(route, *, identities=None):
        server = LoopbackTLSServer(identities or [tls_material.replica_a], route)
        servers.append(server)
        loopback_names.routes["llm.kubetee.ai"] = server.port
        loopback_names.routes["kubetee.ai"] = server.port
        return server

    yield start
    for server in servers:
        server.close()


def fetch(entry: str, *, deadline=None, max_bytes: int = audit.PUBLIC_MAX_BYTES) -> bytes:
    """Run one production entry point: the evidence connection or a reference GET."""

    budget = deadline or audit.Deadline(4)
    if entry == "evidence":
        return audit.fetch_evidence_with_leaf(FRESH, deadline=budget, max_bytes=max_bytes)[0]
    return audit.HttpFetcher().fetch(REFERENCE_URL, deadline=budget, max_bytes=max_bytes)


ENTRIES = ["evidence", "reference"]


def timed_failure(function):
    start = time.monotonic()
    with pytest.raises(audit.AuditError) as caught:
        function()
    return time.monotonic() - start, str(caught.value)


# --- Shared deadline: every recv, the handshake, resolution and connect -----


@pytest.mark.parametrize("entry", ENTRIES)
@pytest.mark.parametrize("part", ["header", "body"])
def test_trickling_peer_cannot_outlast_the_shared_deadline(public_server, entry, part):
    if part == "header":
        writes = [(0.0, b"HTTP/1.1 200 OK\r\nX-Synthetic-Slow: "), *TRICKLE]
    else:
        writes = [(0.0, b"HTTP/1.1 200 OK\r\nContent-Length: 15\r\n\r\n"), *TRICKLE]
    public_server(fixed(Reply(writes, close="hold")))

    elapsed, error = timed_failure(lambda: fetch(entry, deadline=audit.Deadline(DEADLINE_SECONDS)))

    assert error == "overall capture deadline expired"
    assert elapsed < LATE_SECONDS < TRICKLE_SECONDS


@pytest.mark.parametrize("entry", ENTRIES)
def test_stalled_name_resolution_counts_against_the_shared_deadline(
    monkeypatch, trust_test_ca, entry
):
    def stalled(*args, **kwargs):
        time.sleep(2.0)
        raise socket.gaierror(socket.EAI_AGAIN, "synthetic stalled resolver")

    monkeypatch.setattr(socket, "getaddrinfo", stalled)

    elapsed, error = timed_failure(lambda: fetch(entry, deadline=audit.Deadline(DEADLINE_SECONDS)))

    assert error == "overall capture deadline expired"
    assert elapsed < LATE_SECONDS


# --- Bounded body: no Transfer-Encoding, exact Content-Length, clean close ---


@pytest.mark.parametrize("entry", ENTRIES)
def test_negative_chunk_size_cannot_bypass_the_body_cap(public_server, entry):
    head = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n-1\r\n"
    flood = b"z" * (8 * 1024 * 1024)
    public_server(fixed(Reply([(0.0, head), (0.0, flood)], close="ragged")))

    tracemalloc.start()
    try:
        with pytest.raises(audit.AuditError, match="Transfer-Encoding") as caught:
            fetch(entry, max_bytes=64)
        _, peak = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()

    assert "-1" not in str(caught.value)
    assert peak < 1024 * 1024


# A missing close_notify surfaces as the TLS layer's own EOF error type.
RAGGED = "failed: (SSLEOFError|ConnectionResetError)$"
TRUNCATED_OR_AMBIGUOUS = {
    "content-length-longer-than-body": (
        once(b'HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\n{"partial":'),
        "^public response body ended before its declared Content-Length$",
    ),
    "content-length-longer-than-body-ragged": (
        once(b'HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\n{"partial":', close="ragged"),
        RAGGED,
    ),
    "close-delimited-ragged": (
        once(b'HTTP/1.1 200 OK\r\n\r\n{"partial":', close="ragged"),
        RAGGED,
    ),
    "content-length-with-chunked": (
        once(
            b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\nTransfer-Encoding: chunked\r\n\r\n"
            b'8\r\n{"a":1}\n\r\n0\r\n\r\n'
        ),
        "^public response uses Transfer-Encoding",
    ),
    "chunked": (
        once(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\n{}\r\n0\r\n\r\n"),
        "^public response uses Transfer-Encoding",
    ),
    "gzip-content-encoding": (
        once(response(b"{}", headers={"Content-Encoding": "gzip"})),
        "^public response uses a Content-Encoding",
    ),
}


@pytest.mark.parametrize("entry", ENTRIES)
@pytest.mark.parametrize("case", TRUNCATED_OR_AMBIGUOUS)
def test_truncated_or_ambiguously_framed_body_is_never_success(public_server, entry, case):
    reply, error = TRUNCATED_OR_AMBIGUOUS[case]
    public_server(fixed(reply))
    with pytest.raises(audit.AuditError, match=error):
        fetch(entry)


@pytest.mark.parametrize("entry", ENTRIES)
def test_content_length_above_the_cap_rejects_before_reading_a_short_body(public_server, entry):
    public_server(fixed(once(b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\n0123456789")))
    with pytest.raises(audit.AuditError, match="^public response exceeds the 64-byte limit$"):
        fetch(entry, max_bytes=64)


@pytest.mark.parametrize("entry", ENTRIES)
@pytest.mark.parametrize(
    "reply",
    [
        once(response('{"synthetic":"é"}\n'.encode())),
        once(b'HTTP/1.1 200 OK\r\n\r\n{"synthetic":"\xc3\xa9"}\n'),
        once(b'HTTP/1.0 200 OK\r\n\r\n{"synthetic":"\xc3\xa9"}\n'),
        once(response('{"synthetic":"é"}\n'.encode(), headers={"Content-Encoding": "identity"})),
    ],
    ids=["content-length", "close-notify-delimited", "http-1.0", "identity-encoding"],
)
def test_complete_body_is_returned_byte_exact(public_server, entry, reply):
    public_server(fixed(reply))
    assert fetch(entry) == '{"synthetic":"é"}\n'.encode()


# --- Malformed responses are bounded AuditErrors, never tracebacks ----------

MALFORMED = {
    "bad-status-line": b"BOGUS-STATUS-LINE\r\n\r\n",
    "truncated-chunk": b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nab",
    "more-than-100-headers": b"HTTP/1.1 200 OK\r\n"
    + b"".join(b"X-Synthetic-%d: value\r\n" % index for index in range(101))
    + b"Content-Length: 2\r\n\r\n{}",
    "header-line-too-long": b"HTTP/1.1 200 OK\r\nX-Synthetic: "
    + b"v" * 70000
    + b"\r\nContent-Length: 2\r\n\r\n{}",
    "body-shorter-than-content-length": b'HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\n{"Synthetic":',
}


def capture_routes(reference: Reply) -> dict[str, Reply]:
    healthy = once(response(b'{"synthetic":"signed-by-verifier"}'))
    return {
        "/v1/attestation": once(response(b'{"synthetic":"evidence"}')),
        REFERENCE_TARGET: reference,
        REGISTRY_TARGET: healthy,
    }


@pytest.mark.skipif(os.name != "posix", reason="secure capture output requires POSIX")
@pytest.mark.parametrize("case", MALFORMED)
def test_collect_reports_malformed_reference_as_bounded_audit_error(public_server, tmp_path, case):
    public_server(by_target(capture_routes(once(MALFORMED[case]))))
    output = tmp_path / "capture"
    with pytest.raises(audit.AuditError) as caught:
        audit.collect(output, nonce=FRESH)
    assert "BOGUS" not in str(caught.value)
    assert "Synthetic" not in str(caught.value)
    assert not output.exists()


@pytest.mark.skipif(os.name != "posix", reason="secure capture output requires POSIX")
@pytest.mark.parametrize("case", MALFORMED)
def test_cli_collect_exits_2_without_traceback_on_malformed_reference(
    public_server, tmp_path, capsys, case
):
    public_server(by_target(capture_routes(once(MALFORMED[case]))))
    output = tmp_path / "capture"

    assert audit.main(["collect", str(output), "--nonce", FRESH]) == 2

    captured = capsys.readouterr()
    assert captured.out == ""
    assert captured.err.startswith("error: ")
    assert captured.err.count("\n") == 1
    assert len(captured.err) < 200
    assert "Traceback" not in captured.err
    assert "BOGUS" not in captured.err
    assert "Synthetic" not in captured.err
    assert not output.exists()


@pytest.mark.skipif(os.name != "posix", reason="secure capture output requires POSIX")
def test_cli_collect_never_passes_or_hashes_a_truncated_evidence_body(
    public_server, tmp_path, capsys
):
    routes = capture_routes(once(response(b'{"synthetic":"reference"}')))
    routes["/v1/attestation"] = once(b'HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\n{"partial":')
    public_server(by_target(routes))
    output = tmp_path / "capture"

    assert audit.main(["collect", str(output), "--nonce", FRESH]) == 2

    captured = capsys.readouterr()
    assert "COLLECT PASS" not in captured.out
    assert "Content-Length" in captured.err
    assert not output.exists()


# --- One validated TLS 1.3 connection per GET; the evidence carries its leaf -


def test_evidence_and_leaf_come_from_one_validated_tls13_connection(public_server, tls_material):
    body = b'{"synthetic":"evidence"}\n'
    server = public_server(fixed(once(response(body))))

    evidence, leaf = audit.fetch_evidence_with_leaf(FRESH, deadline=audit.Deadline(4))

    server.wait_handled(1)
    assert (evidence, leaf) == (body, tls_material.replica_a.der)
    assert server.accepted == 1
    assert server.requests == [expected_request(EVIDENCE_TARGET, "llm.kubetee.ai")]


def test_reference_fetch_sends_one_exact_credential_free_get(public_server):
    server = public_server(fixed(once(response(b"{}"))))

    assert audit.HttpFetcher().fetch(REFERENCE_URL, deadline=audit.Deadline(4)) == b"{}"

    server.wait_handled(1)
    assert server.accepted == 1
    assert server.requests == [expected_request(REFERENCE_TARGET, "kubetee.ai")]


def replica_evidence(head: bytes, index: int) -> Reply:
    """Each replica names itself, so a test can tell which one served the evidence."""

    return once(response(json.dumps({"replica": "AB"[index % 2]}).encode()))


def test_each_evidence_capture_returns_the_leaf_of_its_own_replica(public_server, tls_material):
    public_server(replica_evidence, identities=[tls_material.replica_a, tls_material.replica_b])

    first = audit.fetch_evidence_with_leaf(FRESH, deadline=audit.Deadline(4))
    second = audit.fetch_evidence_with_leaf(FRESH, deadline=audit.Deadline(4))

    assert first == (b'{"replica": "A"}', tls_material.replica_a.der)
    assert second == (b'{"replica": "B"}', tls_material.replica_b.der)


@pytest.mark.skipif(os.name != "posix", reason="secure capture output requires POSIX")
def test_collect_stores_the_leaf_of_the_replica_that_served_the_evidence(
    public_server, tls_material, tmp_path
):
    # Two replicas behind one name, each with its own key: any second handshake
    # for the leaf lands on the other replica and stores the wrong leaf.
    def route(head: bytes, index: int) -> Reply:
        if head.startswith(b"GET /v1/attestation?"):
            return replica_evidence(head, index)
        return once(response(b'{"synthetic":"public-reference"}'))

    server = public_server(route, identities=[tls_material.replica_a, tls_material.replica_b])
    output = tmp_path / "capture"

    audit.collect(output, nonce=FRESH)

    server.wait_handled(3)
    assert (output / "evidence.json").read_bytes() == b'{"replica": "A"}'
    assert (output / "tls_leaf.der").read_bytes() == tls_material.replica_a.der
    assert server.accepted == 3
    assert server.requests[0] == expected_request(EVIDENCE_TARGET, "llm.kubetee.ai")
    assert [request.split(b"\r\n", 1)[0] for request in server.requests[1:]] == [
        f"GET {REFERENCE_TARGET} HTTP/1.1".encode(),
        f"GET {REGISTRY_TARGET} HTTP/1.1".encode(),
    ]
    request = json.loads((output / "request.json").read_text())
    assert request["evidence_url"] == f"https://llm.kubetee.ai{EVIDENCE_TARGET}"
    assert request["network"] == (
        "evidence GET and TLS leaf on one validated TLS 1.3 connection; "
        "reference and registry over validated HTTPS"
    )


@pytest.mark.parametrize("entry", ENTRIES)
@pytest.mark.parametrize(
    ("reply", "status"),
    [
        (once(response(b"", status="302 Found", headers={"Location": REFERENCE_URL})), 302),
        (once(response(b"missing", status="404 Not Found")), 404),
        (once(b"HTTP/1.1 100 Continue\r\n\r\n" + response(b"{}")), 100),
    ],
    ids=["redirect", "not-found", "informational"],
)
def test_non_200_status_fails_closed_on_one_connection(public_server, entry, reply, status):
    server = public_server(fixed(reply))
    expected = f"^public endpoint returned HTTP {status}; redirects are not followed$"

    with pytest.raises(audit.AuditError, match=expected):
        fetch(entry)

    server.wait_handled(1)
    assert server.accepted == 1


@pytest.mark.parametrize("entry", ENTRIES)
def test_untrusted_certificate_fails_closed_naming_only_the_error_type(
    public_server, tls_material, entry
):
    server = public_server(fixed(once(response(b"{}"))), identities=[tls_material.untrusted])

    with pytest.raises(audit.AuditError) as caught:
        fetch(entry)

    assert str(caught.value).endswith(" failed: SSLCertVerificationError")
    assert "verify" not in str(caught.value)
    server.wait_handled(1)
    assert server.accepted == 1
    assert server.requests == []


def test_oversize_tls_leaf_is_rejected_before_the_request_is_sent(public_server):
    server = public_server(fixed(once(response(b"{}"))))

    with pytest.raises(audit.AuditError, match="TLS leaf"):
        audit.fetch_evidence_with_leaf(FRESH, deadline=audit.Deadline(4), leaf_max_bytes=64)

    server.wait_handled(1)
    assert server.requests == []


class StubSession:
    """A post-handshake TLS session stub over a REAL connected TCP socket.

    It stands in only for session facts a TLS 1.3-only client cannot negotiate
    with a real peer (an older version or a missing leaf); it carries no bytes.
    """

    def __init__(self, raw, version, leaf):
        self.raw, self._version, self.leaf = raw, version, leaf
        self.sent: list[bytes] = []
        self.closed = False

    def version(self):
        return self._version

    def getpeercert(self, binary_form=False):
        assert binary_form is True
        return self.leaf

    def settimeout(self, value):
        self.raw.settimeout(value)

    def sendall(self, data):
        self.sent.append(bytes(data))

    def recv(self, size):
        raise AssertionError("a rejected session must not read a response")

    def close(self):
        self.closed = True
        self.raw.close()


class StubContext:
    def __init__(self, version, leaf):
        self.version, self.leaf = version, leaf
        self.wrapped: list[tuple[str, bool]] = []
        self.session: StubSession | None = None

    def wrap_socket(self, raw, *, server_hostname, suppress_ragged_eofs):
        self.wrapped.append((server_hostname, suppress_ragged_eofs))
        self.session = StubSession(raw, self.version, self.leaf)
        return self.session


@pytest.mark.parametrize(
    ("version", "leaf", "error"),
    [
        ("TLSv1.2", b"synthetic-leaf", "TLS 1.3"),
        ("TLSv1.3", None, "TLS leaf"),
        ("TLSv1.3", b"", "TLS leaf"),
    ],
)
def test_unacceptable_tls_session_sends_no_request(loopback_names, version, leaf, error):
    listener = socket.create_server(("127.0.0.1", 0))
    loopback_names.routes["llm.kubetee.ai"] = listener.getsockname()[1]
    context = StubContext(version, leaf)
    try:
        with pytest.raises(audit.AuditError, match=error):
            audit.fetch_evidence_with_leaf(FRESH, deadline=audit.Deadline(4), context=context)
    finally:
        listener.close()

    # Ragged-EOF suppression is never requested: a FIN without close_notify must fail.
    assert context.wrapped == [("llm.kubetee.ai", False)]
    assert context.session.sent == []
    assert context.session.closed


def test_invalid_nonce_is_rejected_before_any_lookup(loopback_names):
    with pytest.raises(audit.AuditError, match="nonce"):
        audit.fetch_evidence_with_leaf("A1" * 32, deadline=audit.Deadline(4))
    assert loopback_names.lookups == []


@pytest.mark.parametrize(
    "url",
    [
        "http://kubetee.ai/x",
        "file:///synthetic",
        "//kubetee.ai/x",
        "https://user:secret@kubetee.ai/x",
        "https://kubetee.ai/x#fragment",
        "https://kubetee.ai/x y",
        "https://kubetee.ai/x\r\nX-Injected: 1",
    ],
)
def test_reference_fetch_rejects_unclean_urls_before_any_lookup(loopback_names, url):
    with pytest.raises(audit.AuditError, match="clean absolute HTTPS URL") as caught:
        audit.HttpFetcher().fetch(url, max_bytes=10, timeout=1)
    assert "secret" not in str(caught.value)
    assert loopback_names.lookups == []


@pytest.mark.parametrize("entry", ENTRIES)
@pytest.mark.parametrize("moment", ["request", "eof"])
def test_shared_deadline_is_rechecked_after_the_clock_passes_it(public_server, entry, moment):
    now = [0.0]
    body = b'{"synthetic":"complete-before-eof"}'

    def expire():
        now[0] = 20.0

    def route(head: bytes, index: int) -> Reply:
        if moment == "request":
            expire()
            return once(response(body))
        return Reply([(0.0, b"HTTP/1.1 200 OK\r\n\r\n" + body)], after_writes=expire)

    public_server(route)

    def clock():
        return now[0]

    with pytest.raises(audit.AuditError, match="^overall capture deadline expired$"):
        if entry == "evidence":
            audit.fetch_evidence_with_leaf(FRESH, deadline=audit.Deadline(20, clock=clock))
        else:
            audit.HttpFetcher(clock=clock).fetch(REFERENCE_URL, timeout=20)


# --- The shared bounded reader over a real socketpair ------------------------


class Peer:
    """Write a scripted reply into one end of a socketpair from a thread."""

    def __init__(self, writes, *, end="fin"):
        self.client, self.server = socket.socketpair()
        self.release = threading.Event()
        self.thread = threading.Thread(target=self._run, args=(writes, end), daemon=True)
        self.thread.start()

    def _run(self, writes, end):
        try:
            for delay, data in writes:
                if delay and self.release.wait(delay):
                    return
                self.server.sendall(data)
            if end == "fin":
                self.server.shutdown(socket.SHUT_WR)
            else:
                # Hold, but never forever: a broken reader still sees EOF eventually.
                self.release.wait(5)
                self.server.shutdown(socket.SHUT_WR)
        except OSError:
            pass  # The reader may stop early; that is the behavior under test.

    def close(self):
        self.release.set()
        self.thread.join(5)
        self.client.close()
        self.server.close()


@pytest.fixture
def peer():
    peers = []

    def start(writes, **kwargs):
        if isinstance(writes, bytes):
            writes = [(0.0, writes)]
        peers.append(Peer(writes, **kwargs))
        return peers[-1]

    yield start
    for started in peers:
        started.close()


def read_over(connection, *, deadline=None, max_bytes=64):
    return audit._read_response(
        connection, deadline=deadline or audit.Deadline(4), max_bytes=max_bytes
    )


@pytest.mark.parametrize(
    "writes",
    [
        b'HTTP/1.1 200 OK\r\nContent-Length: 11\r\n\r\n{"ok":true}',
        b'HTTP/1.1 200 OK\r\n\r\n{"ok":true}',
        [
            (0.0, bytes([byte]))
            for byte in b'HTTP/1.1 200 OK\r\nContent-Length: 11\r\n\r\n{"ok":true}'
        ],
        b'HTTP/1.1 200 OK\r\nContent-Length: 11\r\nContent-Encoding: IDENTITY\r\n\r\n{"ok":true}',
        b'HTTP/1.1 200 \r\nX-Empty:\r\nContent-Length:\t11 \r\n\r\n{"ok":true}',
    ],
    ids=["content-length", "fin-delimited", "one-byte-segments", "identity", "empty-reason"],
)
def test_reader_returns_exact_complete_bodies(peer, writes):
    assert read_over(peer(writes).client) == b'{"ok":true}'


@pytest.mark.parametrize("fields", [99, 100])
def test_reader_accepts_up_to_the_header_field_limit(peer, fields):
    head = b"".join(b"X-Synthetic-%d: v\r\n" % index for index in range(fields - 1))
    reply = b"HTTP/1.1 200 OK\r\n" + head + b"Content-Length: 2\r\n\r\n{}"
    assert read_over(peer(reply).client) == b"{}"


@pytest.mark.parametrize("part", ["header", "body"])
def test_reader_bounds_every_receive_by_the_shared_deadline(peer, part):
    if part == "header":
        writes = [(0.0, b"HTTP/1.1 200 OK\r\nX-Synthetic-Slow: "), *TRICKLE]
    else:
        writes = [(0.0, b"HTTP/1.1 200 OK\r\nContent-Length: 15\r\n\r\n"), *TRICKLE]
    connection = peer(writes, end="hold").client

    elapsed, error = timed_failure(
        lambda: read_over(connection, deadline=audit.Deadline(DEADLINE_SECONDS))
    )

    assert error == "overall capture deadline expired"
    assert elapsed < LATE_SECONDS


class EofMovesClock:
    """A real socket whose recv() moves the fake clock exactly when it returns EOF."""

    def __init__(self, connection, now, eof_time):
        self.connection, self.now, self.eof_time = connection, now, eof_time
        self.timeouts: list[float] = []

    def settimeout(self, value):
        self.timeouts.append(value)
        self.connection.settimeout(value)

    def recv(self, size):
        data = self.connection.recv(size)
        if not data:
            self.now[0] = self.eof_time
        return data


@pytest.mark.parametrize(
    ("eof_time", "expired"), [(20.0, True), (20.000001, True), (19.999999, False)]
)
def test_reader_rechecks_the_deadline_after_the_final_eof(peer, eof_time, expired):
    now = [0.0]
    body = b'{"synthetic":"complete-before-eof"}'
    connection = EofMovesClock(peer(b"HTTP/1.1 200 OK\r\n\r\n" + body).client, now, eof_time)
    deadline = audit.Deadline(20, clock=lambda: now[0])

    if expired:
        with pytest.raises(audit.AuditError, match="^overall capture deadline expired$"):
            read_over(connection, deadline=deadline)
    else:
        assert read_over(connection, deadline=deadline) == body
    assert now[0] == eof_time
    assert connection.timeouts and all(0 < value <= 20 for value in connection.timeouts)


@pytest.mark.parametrize(
    ("reply", "error"),
    [
        (b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\n0123456789", "exceeds the 64-byte limit"),
        (b"HTTP/1.1 200 OK\r\n\r\n" + b"x" * 65, "exceeds the 64-byte limit"),
        (b"HTTP/1.1 200 OK\r\nContent-Length: 12\r\n\r\n0123456789", "ended before its declared"),
        (b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}{}", "longer than its declared"),
        (
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n-1\r\n" + b"z" * 4096,
            "Transfer-Encoding",
        ),
        (b"HTTP/1.1 200 OK\r\nTransfer-Encoding: identity\r\n\r\n{}", "Transfer-Encoding"),
        (
            b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\nTransfer-Encoding: chunked\r\n\r\n{}",
            "Transfer-Encoding",
        ),
        (
            b"HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Length: 2\r\n\r\n{}",
            "Content-Encoding",
        ),
        (b"HTTP/1.1 200 OK\r\nContent-Encoding: identity, gzip\r\n\r\n{}", "Content-Encoding"),
        (
            b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nContent-Length: 2\r\n\r\n{}",
            "invalid Content-Length",
        ),
        (b"HTTP/1.1 200 OK\r\nContent-Length: 2, 2\r\n\r\n{}", "invalid Content-Length"),
        (b"HTTP/1.1 200 OK\r\nContent-Length: -1\r\n\r\n{}", "invalid Content-Length"),
        (b"HTTP/1.1 200 OK\r\nContent-Length: +2\r\n\r\n{}", "invalid Content-Length"),
        (b"HTTP/1.1 200 OK\r\nContent-Length: 0x2\r\n\r\n{}", "invalid Content-Length"),
        (b"HTTP/1.1 200 OK\r\nContent-Length:\r\n\r\n{}", "invalid Content-Length"),
        (
            b"HTTP/1.1 200 OK\r\nContent-Length: " + b"9" * 20 + b"\r\n\r\n{}",
            "invalid Content-Length",
        ),
    ],
)
def test_reader_rejects_unbounded_truncated_or_ambiguous_framing(peer, reply, error):
    with pytest.raises(audit.AuditError, match=error):
        read_over(peer(reply).client)


@pytest.mark.parametrize(
    "reply",
    [
        b"BOGUS-MARKER\r\n\r\n",
        b"HTTP/1.1 20 MARKER\r\n\r\n",
        b"HTTP/1.1 2000 MARKER\r\n\r\n",
        b"HTTP/2 200 MARKER\r\n\r\n",
        b"HTTP/1.1  200 MARKER\r\n\r\n",
        b"HTTP/1.1 200 MARKER\x00\r\n\r\n",
        b"HTTP/1.1 200 OK\r\nX-MARKER: a\r\n folded\r\n\r\n{}",
        b"HTTP/1.1 200 OK\r\nMARKER-without-colon\r\n\r\n{}",
        b"HTTP/1.1 200 OK\r\nX-MARKER : a\r\n\r\n{}",
        b"HTTP/1.1 200 OK\r\nX-MARKER: a\nb\r\n\r\n{}",
        b"HTTP/1.1 200 OK\r\nX-MARKER: \x00\r\n\r\n{}",
        b"HTTP/1.1 200 OK\nX-MARKER: lf-only\n\n{}",
        b"HTTP/1.1 200 OK\r\nX-MARKER: unterminated",
        b"HTTP/1.1 200 OK\r\n" + b"".join(b"X-MARKER-%d: v\r\n" % i for i in range(101)) + b"\r\n",
        b"HTTP/1.1 200 OK\r\nX-MARKER: " + b"v" * (70 * 1024) + b"\r\n\r\n{}",
    ],
    ids=[
        "not-http",
        "short-status",
        "long-status",
        "http-2",
        "double-space",
        "nul-in-reason",
        "obs-fold",
        "no-colon",
        "space-before-colon",
        "bare-lf-in-value",
        "nul-in-value",
        "lf-only-lines",
        "eof-in-header",
        "101-fields",
        "header-over-64-kib",
    ],
)
def test_reader_rejects_malformed_heads_without_echoing_them(peer, reply):
    with pytest.raises(audit.AuditError) as caught:
        read_over(peer(reply).client)
    assert "MARKER" not in str(caught.value)
    assert "folded" not in str(caught.value)


@pytest.mark.parametrize("status", [100, 101, 204, 301, 302, 304, 404, 500])
def test_reader_rejects_every_status_but_200(peer, status):
    reply = b"HTTP/1.1 %d MARKER\r\nContent-Length: 0\r\n\r\n" % status
    expected = f"^public endpoint returned HTTP {status}; redirects are not followed$"
    with pytest.raises(audit.AuditError, match=expected):
        read_over(peer(reply).client)


@pytest.mark.parametrize("entry", ENTRIES)
def test_stalled_tls_handshake_counts_against_the_shared_deadline(
    loopback_names, trust_test_ca, entry
):
    # A real TCP peer that completes the connect but never answers the ClientHello.
    listener = socket.create_server(("127.0.0.1", 0))
    loopback_names.routes["llm.kubetee.ai"] = listener.getsockname()[1]
    loopback_names.routes["kubetee.ai"] = listener.getsockname()[1]
    try:
        elapsed, error = timed_failure(
            lambda: fetch(entry, deadline=audit.Deadline(DEADLINE_SECONDS))
        )
    finally:
        listener.close()

    assert error == "overall capture deadline expired"
    assert elapsed < LATE_SECONDS


@pytest.mark.parametrize("entry", ENTRIES)
def test_connect_attempts_to_every_address_share_one_deadline(monkeypatch, trust_test_ca, entry):
    attempts: list[float] = []

    class StallingConnect(socket.socket):
        """A real socket whose connect() stalls for exactly its configured timeout."""

        def connect(self, address):
            attempts.append(self.gettimeout())
            time.sleep(self.gettimeout())
            raise TimeoutError("synthetic stalled connect")

    address = ("127.0.0.1", 9)
    resolved = [(socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, "", address)] * 5
    monkeypatch.setattr(socket, "getaddrinfo", lambda *args, **kwargs: list(resolved))
    monkeypatch.setattr(socket, "socket", StallingConnect)

    elapsed, error = timed_failure(lambda: fetch(entry, deadline=audit.Deadline(DEADLINE_SECONDS)))

    assert elapsed < LATE_SECONDS
    assert sum(attempts) <= DEADLINE_SECONDS
    assert error == "overall capture deadline expired"
