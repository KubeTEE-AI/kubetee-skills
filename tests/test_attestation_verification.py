"""Synthetic tests for the bounded public SNP evidence audit helpers.

No live evidence, service identity, credential, or network transport is used here.
The real-socket transport tests are in test_attestation_transport.py. TLS leaves
are real DER certificates that the openssl CLI makes at test time (the
tls_material fixture in conftest.py); the evidence names their keys.
"""

import base64
import hashlib
import json
import multiprocessing
import os
import re
import shlex
import ssl
import stat
import sys
import threading
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

SCRIPT_DIR = (
    Path(__file__).resolve().parents[1] / "skills" / "kubetee-attestation-verification" / "scripts"
)
sys.path.insert(0, str(SCRIPT_DIR))

from attestation_audit import (
    AuditError,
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


@pytest.fixture(autouse=True)
def _pinned_wall_clock(monkeypatch):
    """The CRL staleness check also reads the system clock: pin it to NOW."""

    import attestation_audit

    monkeypatch.setattr(attestation_audit, "_wall_clock", lambda: NOW)


REFERENCE_URL = "https://kubetee.ai/.well-known/tee-measurements.json"
REGISTRY_URL = "https://kubetee.ai/.well-known/tee-measurements-registry.json"

# The pinned verifier's order (lib.rs verify).
REQUIRED_CHECKS = (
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
)
TCB_NAMES = ("bootloader", "tee", "snp", "microcode")
TLS_KEY_CUSTODY_PASS = "PASS tls-key-custody the connection key is the quote-bound per-boot key"
# Synthetic: the verifier recomputes the real digest over JCS(keyset).
KEYSET_DIGEST = "sha256:" + "cd" * 32
VERIFIER_COMMIT = "9fea1c264d79be0d3d225a3b81b801b9b95214ba"
# The commit 0.5.0 pinned while it was in development. No released version
# pinned it, so no file names it, in either form.
UNRELEASED_VERIFIER_COMMIT = "b4ee8308cf4be3236f19be3dbb7636ace6f7e287"
# The superseded pins, newest first. The oldest had no upstream Cargo.lock: the
# package carried its own.
PREVIOUS_VERIFIER_COMMITS = (
    "ae5fdbc9da2729111931e1225b03af8083f4aea9",
    "9f286f141c34b9c8792a64f95e591b217fa8196d",
)
# Cargo.lock as committed upstream at VERIFIER_COMMIT, and at the pin before it.
UPSTREAM_LOCK_SHA256 = "22d1b90b900453a4dd1df2250924b8d522bfaa658ed8ae8a9ef66618d7c29323"
PREVIOUS_LOCK_SHA256 = "8e2de357c33e41a1e0d9821aaa5e965fb77514d7185b7f778fef610458e09551"
# The pinned verifier compares the served InitData with HOST_DATA inside the
# signed report. The line of the pin before it stood for a weaker comparison.
DEPLOYMENT_CONFIG_PASS = (
    "PASS deployment-config sha384(vm_config.initdata_toml)[..32] is HOST_DATA of the SNP report"
)
PREVIOUS_DEPLOYMENT_CONFIG_PASS = (
    "PASS deployment-config sha384(initdata_toml) binds SNP host_data and any TDX mrconfigid"
)
# The three trustee-ear lines a passing report can carry, one per case.
ABSENT_EAR = "SKIP trustee-ear optional appraisal absent"
UNCHECKED_EAR = "SKIP trustee-ear token present, not checked: no policy given"
# The pinned verifier's AMD lines (lib.rs verify) for a VCEK-signed report.
AMD_CHAIN_PASS = "PASS amd-chain ark->ask->vcek + report-signature (Genoa, signing key VCEK)"
AMD_SIGNING_KEY_PASS = "PASS amd-signing-key VCEK (accepted: VCEK)"
# Synthetic CRL window around NOW; the serials have AMD's shape.
AMD_REVOCATION_PASS = (
    "PASS amd-revocation ARK-Genoa CRL number 13 thisUpdate 2026-11-24T03:56:04Z "
    "nextUpdate 2027-01-09T01:00:00Z: ARK 020000 and ASK 020002 not revoked"
)


# A synthetic reference in the published kubetee.tee-measurements/2 shape, with
# the live document's policy, VMPL and TCB minimum. Nothing signs it: the
# signature is the verifier's check, not the helper's.
REFERENCE_VERSION = 74
REFERENCE_NOT_BEFORE = "2026-11-30T04:29:50Z"
GUEST_POLICY = 0x30000
REPORTED_TCB = {"bootloader": 12, "tee": 0, "snp": 30, "microcode": 88, "fmc": None}


def signed_reference(version=REFERENCE_VERSION):
    return {
        "schema": "kubetee.tee-measurements/2",
        "version": version,
        "status": "active",
        "not_before": REFERENCE_NOT_BEFORE,
        "snp": {
            "policy": {
                "debug_allowed": False,
                "migrate_ma_allowed": False,
                "smt_allowed": True,
                "guest_abi_major": 0,
                "guest_abi_minor": 0,
                "guest_policy": f"0x{GUEST_POLICY:016x}",
            },
            "vmpl": 0,
            "tcb": {
                "source": "https://www.amd.com/en/resources/product-security/bulletin/amd-sb-3059.html",
                "bootloader": 12,
                "tee": 0,
                "snp": 30,
                "microcode": 88,
            },
        },
        "synthetic": "signed-by-verifier",
    }


def make_evidence():
    return {
        "spec_version": "kubetee.attestation.v2",
        "nonce": FRESH,
        "report_data_input": "kubetee.attestation.v2",
        "bindings": {"version": "kubetee.attestation.v2", "keyset_digest": KEYSET_DIGEST},
        "tee": "snp",
        "tee_type": "snp",
        "runtime_class": "kata-qemu-snp-runtime-rs",
        "keyset": {"not_after": "2026-11-30T12:00:01Z"},
        "evidence": {
            "snp": {
                "schema": "kubetee.snp-evidence/1",
                "attestation_report": {
                    "policy": GUEST_POLICY,
                    "vmpl": 0,
                    "reported_tcb": dict(REPORTED_TCB),
                    "committed_tcb": dict(REPORTED_TCB),
                    "launch_tcb": dict(REPORTED_TCB),
                    "current_tcb": dict(REPORTED_TCB),
                },
            }
        },
    }


def b64url(raw):
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def bound_evidence(leaf, *, nonce=FRESH):
    """Synthetic v2 evidence naming leaf's key in the gateway's wire shape.

    The JCS report_data_statement carries the key as unpadded base64url DER
    SPKI, and keyset.tls_public_keys as its bare SHA-256 hex, as the gateway
    overlay serves them. No quote binds anything here; that is the verifier's
    check, not the helper's.
    """

    evidence = make_evidence()
    evidence["nonce"] = nonce
    statement = {
        "context": "llm.kubetee.ai/tls-possession/" + KEYSET_DIGEST,
        "keyset_digest": KEYSET_DIGEST,
        "nonce": nonce,
        "pkix_pubkey_b64url": b64url(leaf.spki),
        "purpose": "kubetee.attestation.v2",
    }
    evidence["bindings"]["report_data_statement"] = json.dumps(
        statement, sort_keys=True, separators=(",", ":")
    )
    evidence["keyset"]["tls_public_keys"] = [
        {"domain": "llm.kubetee.ai", "spki_sha256": hashlib.sha256(leaf.spki).hexdigest()}
    ]
    return evidence


@pytest.fixture
def leaf(tls_material):
    """The real DER leaf of the evidence connection, whose key the evidence names."""

    return tls_material.replica_a


def assert_rejected(change, **kwargs):
    evidence = make_evidence()
    change(evidence)
    arguments = {
        "expected_nonce": FRESH,
        "now": NOW,
        "reference": signed_reference(),
        "registry": {},
    }
    arguments.update(kwargs)
    with pytest.raises(AuditError):
        validate_evidence(evidence, **arguments)


# Checks whose PASS line the pinned verifier prints as one fixed text.
FIXED_PASS_LINES = {
    "protocol-label": "PASS protocol-label report_data_input = kubetee.attestation.v2",
    "request-binding": (
        "PASS request-binding report_data = SHA-384(tag||framed(pkix,nonce,context))||16-zeros"
    ),
    "key-possession": "PASS key-possession spki-pin+ecdsa-p256-over-quote-report-data",
}


def healthy_report(*, registry_version=7, reference_version=REFERENCE_VERSION):
    """The pinned verifier's PASS report for a capture of these document versions."""

    tcb = " ".join(f"{name}={REPORTED_TCB[name]}" for name in TCB_NAMES)
    exact = {
        **FIXED_PASS_LINES,
        "amd-chain": AMD_CHAIN_PASS,
        "amd-signing-key": AMD_SIGNING_KEY_PASS,
        "amd-revocation": AMD_REVOCATION_PASS,
        "deployment-config": DEPLOYMENT_CONFIG_PASS,
        "reference-signature": "PASS reference-signature ed25519",
        "reference-anti-rollback": (
            f"PASS reference-anti-rollback version {reference_version} status active "
            f"not_before {REFERENCE_NOT_BEFORE} floor Some(0)"
        ),
        "reference-measurement": CURRENT_TUPLE_PASS,
        "snp-machine-identity": (
            "PASS snp-machine-identity chip_id allowlisted chip_id=" + "00" * 63 + "01"
        ),
        "snp-guest-policy": (
            f"PASS snp-guest-policy 0x{GUEST_POLICY:016x} equals the signed guest_policy; "
            "debug and migrate_ma disabled"
        ),
        "snp-vmpl": "PASS snp-vmpl 0 equals the signed vmpl",
        "snp-tcb-minimum": (
            f"PASS snp-tcb-minimum reported_tcb {tcb} >= signed minimum {tcb}; "
            "committed_tcb, launch_tcb and current_tcb also meet it"
        ),
        "registry-signature": "PASS registry-signature ed25519",
        "registry-anti-rollback": (
            f"PASS registry-anti-rollback chain-links revision {registry_version} "
            f"transition {'ab' * 32} floor Some(0)"
        ),
        "tls-key-custody": TLS_KEY_CUSTODY_PASS,
    }
    lines = [exact[name] for name in REQUIRED_CHECKS]
    lines.insert(4, "SKIP trustee-ear optional appraisal absent")
    # Pinned-verifier order: the SNP registry SKIP precedes key-possession and
    # tls-key-custody.
    lines.insert(
        -2,
        "SKIP registry-match (no TDX backend relay in this SNP envelope)",
    )
    lines.extend(("VERDICT PASS", "keyset_digest " + KEYSET_DIGEST))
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


def test_two_fresh_nonces_are_distinct_64_lowercase_hex():
    first = fresh_nonce()
    second = fresh_nonce()
    assert first != second
    assert len(first) == len(second) == 64
    assert int(first, 16) >= 0
    assert int(second, 16) >= 0
    assert first == first.lower()
    assert second == second.lower()


def test_https_context_requires_tls13_and_certificate_validation():
    context = build_tls_context()
    assert context.minimum_version == ssl.TLSVersion.TLSv1_3
    assert context.maximum_version == ssl.TLSVersion.TLSv1_3
    assert context.verify_mode == ssl.CERT_REQUIRED
    assert context.check_hostname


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
    assert manifest["schema"] == MANIFEST_SCHEMA
    assert json.loads((output / "request.json").read_text()) == capture_request(FRESH)
    assert {call[0] for call in fetcher.calls} == set(bodies)
    assert capture.calls == [FRESH]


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
    argv = ["guard", str(registry), "--reference", str(registry), "--registry", str(registry)]

    assert main([*argv, "--expected-nonce", FRESH]) == 2
    error = capsys.readouterr().err
    assert "numeric representation" in error
    assert "Traceback" not in error
    assert probe not in error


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
def test_cli_verifier_report_cannot_bypass_byte_cap(tmp_path, capsys, leaf):
    inputs = tmp_path / "cli-inputs"
    write_audit_inputs(inputs, leaf)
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
        "--tls-leaf",
        str(inputs / "tls_leaf.der"),
        "--manifest",
        str(inputs / "manifest.json"),
        "--report",
        str(report),
    ]
    assert main(argv) == 2
    assert "byte limit" in capsys.readouterr().err


@pytest.mark.skipif(os.name != "posix", reason="secure descriptors/owner modes require POSIX")
def test_cli_init_query_verdict_and_accept_lifecycle(tmp_path, capsys, leaf):
    inputs = tmp_path / "cli-lifecycle"
    write_audit_inputs(inputs, leaf)
    state = tmp_path / "state.json"
    assert main(["init-state", str(state)]) == 0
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
        "--tls-leaf",
        str(inputs / "tls_leaf.der"),
        "--manifest",
        str(inputs / "manifest.json"),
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


CAPTURE_FILES = ("evidence.json", "reference.json", "registry.json", "request.json", "tls_leaf.der")
MANIFEST_SCHEMA = "kubetee.public-snp-capture/2"
# The request.json network field this version's collect writes. 0.2.0's
# collect read the leaf in a separate handshake and wrote the second one.
REQUEST_NETWORK = (
    "evidence GET and TLS leaf on one validated TLS 1.3 connection; "
    "reference and registry over validated HTTPS"
)
MANIFEST_SCHEMA_0_2_0 = "kubetee.public-snp-capture/1"
REQUEST_NETWORK_0_2_0 = "public HTTPS GETs plus a separate validated TLS 1.3 handshake"
OTHER_MANIFEST = (
    "capture manifest does not match what this version's collect writes; "
    "collect a new capture with this version"
)
OTHER_REQUEST = (
    "capture request.json does not match what this version's collect writes; "
    "collect a new capture with this version"
)


def capture_request(nonce=FRESH):
    """The request.json document this version's collect writes."""

    return {
        "schema": "kubetee.public-snp-request/1",
        "nonce": nonce,
        "evidence_url": f"https://llm.kubetee.ai/v1/attestation?nonce={nonce}",
        "network": REQUEST_NETWORK,
    }


def public_bodies(leaf, *, nonce=FRESH, registry_version=7):
    """The evidence, reference and registry bodies of a capture; the evidence names leaf's key."""

    return {
        "evidence.json": json.dumps(bound_evidence(leaf, nonce=nonce)).encode(),
        "reference.json": json.dumps(signed_reference()).encode(),
        "registry.json": json.dumps(
            {"version": registry_version, "synthetic": "signed-by-verifier"}
        ).encode(),
    }


def collected_capture(root, leaf, *, nonce=FRESH, registry_version=7, stored_leaf=None):
    """Write a capture through the real collect(); one connection gave evidence and leaf.

    The evidence names leaf's key. stored_leaf, when given, is the DER leaf that
    connection presented instead, as a TLS-inspection proxy would present its own.
    """

    bodies = public_bodies(leaf, nonce=nonce, registry_version=registry_version)
    collect(
        root,
        nonce=nonce,
        fetcher=FakeFetcher(
            {REFERENCE_URL: bodies["reference.json"], REGISTRY_URL: bodies["registry.json"]}
        ),
        evidence_capturer=same_connection(
            bodies["evidence.json"], leaf.der if stored_leaf is None else stored_leaf
        ),
    )
    report = healthy_report(registry_version=registry_version)
    (root / "verdict.txt").write_text(report, encoding="utf-8")


def collect_json_bytes(document):
    """The bytes collect writes for request.json and manifest.json, in 0.2.0 and now."""

    return (json.dumps(document, indent=2, sort_keys=True) + "\n").encode("utf-8")


def write_capture_as_0_2_0_collect(root, leaf, *, nonce=FRESH, registry_version=7):
    """Write the files 78792ca's (0.2.0's) collect wrote, byte for byte.

    0.2.0 fetched the three public documents and then read the TLS leaf in a
    separate handshake, so its leaf does not show the evidence connection's
    key. A healthy report from the pinned verifier completes the capture.
    """

    files = public_bodies(leaf, nonce=nonce, registry_version=registry_version)
    files["tls_leaf.der"] = leaf.der
    files["request.json"] = collect_json_bytes(
        {
            "schema": "kubetee.public-snp-request/1",
            "nonce": nonce,
            "evidence_url": f"https://llm.kubetee.ai/v1/attestation?nonce={nonce}",
            "network": REQUEST_NETWORK_0_2_0,
        }
    )
    manifest = {
        "schema": MANIFEST_SCHEMA_0_2_0,
        "files": [
            {"path": name, "size": len(body), "sha256": hashlib.sha256(body).hexdigest()}
            for name, body in sorted(files.items())
        ],
        "note": "manifest.json is excluded from its own file list",
    }
    root.mkdir(mode=0o700)
    for name, body in [*sorted(files.items()), ("manifest.json", collect_json_bytes(manifest))]:
        (root / name).write_bytes(body)
        (root / name).chmod(0o600)
    report = healthy_report(registry_version=registry_version)
    (root / "verdict.txt").write_text(report, encoding="utf-8")


def cli_inputs(root, *, tls_leaf=None):
    paths = accept_paths(root, tls_leaf=tls_leaf)
    return [
        *("--request", str(paths["request_path"])),
        *("--evidence", str(paths["evidence_path"])),
        *("--reference", str(paths["reference_path"])),
        *("--registry", str(paths["registry_path"])),
        *("--tls-leaf", str(paths["tls_leaf_path"])),
        *("--manifest", str(paths["manifest_path"])),
        *("--report", str(paths["report_path"])),
        *("--now", "2026-11-30T12:00:00Z"),
    ]


@pytest.mark.skipif(os.name != "posix", reason="secure descriptors/owner modes require POSIX")
def test_cli_verdict_and_accept_bind_the_leaf_collected_with_the_evidence(
    tmp_path, capsys, leaf, tls_material
):
    capture = tmp_path / "capture"
    collected_capture(capture, leaf)
    substituted = tmp_path / "leaf-from-another-handshake.der"
    substituted.write_bytes(tls_material.replica_b.der)
    private = tmp_path / "private"
    private.mkdir(mode=0o700)
    state = private / "state.json"
    assert main(["init-state", str(state)]) == 0
    capsys.readouterr()
    before = state.read_bytes()

    # tls-key-custody covers whichever leaf the verifier read; only the leaf that
    # collect stored with this evidence may be bound to the capture.
    for command in (["verdict"], ["accept", str(state)]):
        assert main([*command, *cli_inputs(capture, tls_leaf=substituted)]) == 2
        captured = capsys.readouterr()
        assert captured.err == "error: tls_leaf.der does not match the capture manifest\n"
        assert captured.out == ""
    assert state.read_bytes() == before

    assert main(["verdict", *cli_inputs(capture)]) == 0
    assert main(["accept", str(state), *cli_inputs(capture)]) == 0
    entry = audit.load_state(state)["accepted"][0]
    assert entry["tls_leaf_sha256"] == "sha256:" + hashlib.sha256(leaf.der).hexdigest()


@pytest.mark.skipif(os.name != "posix", reason="secure descriptors/owner modes require POSIX")
@pytest.mark.parametrize("name", CAPTURE_FILES)
def test_bound_inputs_reject_any_capture_file_that_differs_from_its_manifest_entry(
    tmp_path, name, leaf
):
    capture = tmp_path / "capture"
    collected_capture(capture, leaf)
    changed = capture / name
    # A trailing space keeps every JSON document valid, so only the binding can fail.
    changed.write_bytes(changed.read_bytes() + b" ")

    with pytest.raises(
        AuditError, match=f"^{re.escape(name)} does not match the capture manifest$"
    ):
        audit.verify_audit_inputs(**accept_paths(capture), now=NOW)


def _entry(manifest, name):
    return next(entry for entry in manifest["files"] if entry["path"] == name)


MANIFEST_DAMAGE = {
    "unknown-schema": lambda manifest: manifest.update(schema="kubetee.public-snp-capture/0"),
    "extra-top-level-field": lambda manifest: manifest.update(synthetic=True),
    "missing-note": lambda manifest: manifest.pop("note"),
    "changed-note": lambda manifest: manifest.update(note="synthetic"),
    "files-not-a-list": lambda manifest: manifest.update(files={}),
    "missing-leaf-entry": lambda manifest: manifest["files"].remove(
        _entry(manifest, "tls_leaf.der")
    ),
    "duplicate-entry": lambda manifest: manifest["files"].append(dict(manifest["files"][0])),
    "unknown-entry": lambda manifest: manifest["files"].append(
        {"path": "synthetic.bin", "size": 0, "sha256": "00" * 32}
    ),
    "extra-entry-field": lambda manifest: _entry(manifest, "tls_leaf.der").update(note="x"),
    "string-size": lambda manifest: _entry(manifest, "tls_leaf.der").update(
        size=str(_entry(manifest, "tls_leaf.der")["size"])
    ),
    "wrong-size": lambda manifest: _entry(manifest, "tls_leaf.der").update(
        size=_entry(manifest, "tls_leaf.der")["size"] + 1
    ),
    "uppercase-digest": lambda manifest: _entry(manifest, "tls_leaf.der").update(
        sha256=_entry(manifest, "tls_leaf.der")["sha256"].upper()
    ),
}


@pytest.mark.skipif(os.name != "posix", reason="secure descriptors/owner modes require POSIX")
@pytest.mark.parametrize("damage", MANIFEST_DAMAGE)
def test_bound_inputs_require_the_exact_collect_manifest(tmp_path, damage, leaf):
    capture = tmp_path / "capture"
    collected_capture(capture, leaf)
    manifest = json.loads((capture / "manifest.json").read_text())
    MANIFEST_DAMAGE[damage](manifest)
    (capture / "manifest.json").write_text(json.dumps(manifest), encoding="utf-8")

    with pytest.raises(AuditError, match="capture manifest"):
        audit.verify_audit_inputs(**accept_paths(capture), now=NOW)


# --- Only a capture this version collected is accepted ------------------------


def capture_with_manifest_schema(schema):
    """A capture as this version writes it, with another manifest schema."""

    def build(root, leaf):
        write_audit_inputs(root, leaf)
        write_capture_manifest(root, schema=schema)

    return build


def capture_with_request(change):
    """A capture as this version writes it, with request.json changed and re-hashed."""

    def build(root, leaf):
        write_audit_inputs(root, leaf)
        request = capture_request()
        change(request)
        (root / "request.json").write_text(json.dumps(request), encoding="utf-8")
        write_capture_manifest(root)

    return build


CAPTURES_THIS_VERSION_DID_NOT_COLLECT = {
    "collected-by-0.2.0": (write_capture_as_0_2_0_collect, OTHER_MANIFEST),
    # What e57f8e58's collect wrote: the 0.3.0 request in a schema-1 manifest.
    "schema-1-manifest-around-a-0.3.0-request": (
        capture_with_manifest_schema(MANIFEST_SCHEMA_0_2_0),
        OTHER_MANIFEST,
    ),
    "0.2.0-network-in-a-schema-2-manifest": (
        capture_with_request(lambda request: request.update(network=REQUEST_NETWORK_0_2_0)),
        OTHER_REQUEST,
    ),
    "extra-request-field": (
        capture_with_request(lambda request: request.update(synthetic="marker")),
        OTHER_REQUEST,
    ),
    "no-network-field": (
        capture_with_request(lambda request: request.pop("network")),
        OTHER_REQUEST,
    ),
    "other-request-schema": (
        capture_with_request(lambda request: request.update(schema="kubetee.public-snp-request/0")),
        OTHER_REQUEST,
    ),
}


@pytest.mark.skipif(os.name != "posix", reason="secure descriptors/owner modes require POSIX")
@pytest.mark.parametrize("case", CAPTURES_THIS_VERSION_DID_NOT_COLLECT)
def test_verdict_and_accept_refuse_a_capture_this_version_did_not_collect(
    tmp_path, capsys, leaf, case
):
    # Every file matches its manifest entry and the report is a healthy
    # pinned-verifier report; only the capture format differs.
    build, error = CAPTURES_THIS_VERSION_DID_NOT_COLLECT[case]
    capture = tmp_path / "capture"
    build(capture, leaf)
    state = tmp_path / "state.json"
    audit.init_state(state)
    before = state.read_bytes()

    with pytest.raises(AuditError) as caught:
        audit.verify_audit_inputs(**accept_paths(capture), now=NOW)
    assert str(caught.value) == error
    with pytest.raises(AuditError) as caught:
        audit.accept_audit(state, **accept_paths(capture), now=NOW)
    assert str(caught.value) == error
    assert state.read_bytes() == before

    for command in (["verdict"], ["accept", str(state)]):
        assert main([*command, *cli_inputs(capture)]) == 2
        captured = capsys.readouterr()
        assert (captured.out, captured.err) == ("", f"error: {error}\n")
    assert state.read_bytes() == before


REQUEST_CHANGES = {
    "0.2.0-network": lambda request: request.update(network=REQUEST_NETWORK_0_2_0),
    "extra-field": lambda request: request.update(synthetic="marker"),
    "no-network": lambda request: request.pop("network"),
    "no-schema": lambda request: request.pop("schema"),
    "other-schema": lambda request: request.update(schema="kubetee.public-snp-request/0"),
}


@pytest.mark.parametrize("change", REQUEST_CHANGES)
def test_only_the_request_this_version_collects_is_accepted(change):
    assert audit._check_capture_request(capture_request()) is None
    request = capture_request()
    REQUEST_CHANGES[change](request)
    with pytest.raises(AuditError) as caught:
        audit._check_capture_request(request)
    assert str(caught.value) == OTHER_REQUEST


@pytest.mark.parametrize("schema", [MANIFEST_SCHEMA_0_2_0, "kubetee.public-snp-capture/3"])
def test_only_the_manifest_schema_this_version_collects_is_accepted(schema):
    captured = {name: f"synthetic {name}".encode() for name in CAPTURE_FILES}

    def manifest(schema):
        files = [
            {"path": name, "size": len(body), "sha256": hashlib.sha256(body).hexdigest()}
            for name, body in sorted(captured.items())
        ]
        return {
            "schema": schema,
            "files": files,
            "note": "manifest.json is excluded from its own file list",
        }

    assert audit._check_capture_manifest(manifest(MANIFEST_SCHEMA), captured) is None
    with pytest.raises(AuditError) as caught:
        audit._check_capture_manifest(manifest(schema), captured)
    assert str(caught.value) == OTHER_MANIFEST


@pytest.mark.skipif(os.name != "posix", reason="secure descriptors/owner modes require POSIX")
def test_accept_records_the_bound_tls_leaf_digest(tmp_path, leaf):
    capture = tmp_path / "capture"
    collected_capture(capture, leaf)
    state = tmp_path / "state.json"
    audit.init_state(state)

    entry = audit.accept_audit(state, **accept_paths(capture), now=NOW)["accepted"][0]

    assert set(entry) == {
        "accepted_at",
        "nonce",
        "registry_version",
        "reference_version",
        "request_sha256",
        "evidence_sha256",
        "reference_sha256",
        "registry_sha256",
        "tls_leaf_sha256",
        "report_sha256",
    }
    for name, field in (("tls_leaf.der", "tls_leaf_sha256"), ("evidence.json", "evidence_sha256")):
        assert entry[field] == "sha256:" + hashlib.sha256((capture / name).read_bytes()).hexdigest()


@pytest.mark.skipif(os.name != "posix", reason="secure descriptors/owner modes require POSIX")
def test_state_without_tls_leaf_digests_is_rejected(tmp_path, leaf):
    capture = tmp_path / "capture"
    collected_capture(capture, leaf)
    state = tmp_path / "state.json"
    audit.init_state(state)
    audit.accept_audit(state, **accept_paths(capture), now=NOW)
    document = json.loads(state.read_text())
    previous = dict(document, schema="kubetee.public-snp-state/1")
    state.write_text(json.dumps(previous), encoding="utf-8")
    with pytest.raises(AuditError, match="schema"):
        audit.load_state(state)

    del document["accepted"][0]["tls_leaf_sha256"]
    state.write_text(json.dumps(document), encoding="utf-8")
    with pytest.raises(AuditError, match="production schema"):
        audit.load_state(state)


# --- The stored leaf's key must be the quote-bound key in the evidence -------

QUOTE_BOUND = "^tls_leaf.der key is not the quote-bound key in the evidence$"
KEYSET_PIN = "^tls_leaf.der key is not the keyset tls_public_keys key for llm.kubetee.ai$"
NOT_A_CERTIFICATE = "^tls_leaf.der is not a DER X.509 certificate$"


@pytest.mark.skipif(os.name != "posix", reason="secure descriptors/owner modes require POSIX")
def test_a_stored_leaf_whose_key_is_not_the_quote_bound_key_is_rejected(
    tmp_path, capsys, leaf, tls_material
):
    # collect ran through a TLS-inspection proxy: the evidence names the guest's
    # key, but the evidence connection presented, and collect stored, the
    # proxy's leaf. The manifest matches, and a verifier run on a leaf fetched
    # elsewhere reports a healthy custody PASS.
    capture = tmp_path / "capture"
    collected_capture(capture, leaf, stored_leaf=tls_material.untrusted.der)
    private = tmp_path / "private"
    private.mkdir(mode=0o700)
    state = private / "state.json"
    assert main(["init-state", str(state)]) == 0
    capsys.readouterr()
    before = state.read_bytes()

    for command in (["verdict"], ["accept", str(state)]):
        assert main([*command, *cli_inputs(capture)]) == 2
        captured = capsys.readouterr()
        assert captured.err == f"error: {QUOTE_BOUND[1:-1]}\n"
        assert captured.out == ""
    assert state.read_bytes() == before
    with pytest.raises(AuditError, match=QUOTE_BOUND):
        audit.verify_audit_inputs(**accept_paths(capture), now=NOW)


def set_statement_key(evidence, spki):
    statement = json.loads(evidence["bindings"]["report_data_statement"])
    statement["pkix_pubkey_b64url"] = spki if isinstance(spki, str) else b64url(spki)
    evidence["bindings"]["report_data_statement"] = json.dumps(
        statement, sort_keys=True, separators=(",", ":")
    )


def keyset_entry(spki, domain="llm.kubetee.ai"):
    return {"domain": domain, "spki_sha256": hashlib.sha256(spki).hexdigest()}


@pytest.mark.skipif(os.name != "posix", reason="secure descriptors/owner modes require POSIX")
def test_the_statement_key_must_be_the_stored_leaf_key(tmp_path, leaf, tls_material):
    # The keyset still names the stored leaf; only the quote-bound key differs,
    # as for a KBS-released serving key.
    inputs = tmp_path / "inputs"
    write_audit_inputs(inputs, leaf)
    rewrite_evidence(inputs, lambda e: set_statement_key(e, tls_material.replica_b.spki))
    with pytest.raises(AuditError, match=QUOTE_BOUND):
        audit.verify_audit_inputs(**accept_paths(inputs), now=NOW)


# binding.rs verify_spki_pin at the pin: the first tls_public_keys entry for
# llm.kubetee.ai, with any leading "sha256:" removed, lowercased.
def _pin_cases():
    def first_other_key(leaf, other):
        return [keyset_entry(other.spki), keyset_entry(leaf.spki)]

    return {
        "prefixed-uppercase": (
            lambda leaf, other: [
                {
                    "domain": "llm.kubetee.ai",
                    "spki_sha256": "sha256:" + hashlib.sha256(leaf.spki).hexdigest().upper(),
                }
            ],
            None,
        ),
        "other-domain-first": (
            lambda leaf, other: [
                keyset_entry(other.spki, "kubetee.ai"),
                keyset_entry(leaf.spki),
            ],
            None,
        ),
        "first-entry-wins": (
            lambda leaf, other: [keyset_entry(leaf.spki), keyset_entry(other.spki)],
            None,
        ),
        "repeated-prefix": (
            lambda leaf, other: [
                {
                    "domain": "llm.kubetee.ai",
                    "spki_sha256": "sha256:sha256:" + hashlib.sha256(leaf.spki).hexdigest(),
                }
            ],
            None,
        ),
        "uppercase-prefix": (
            lambda leaf, other: [
                {
                    "domain": "llm.kubetee.ai",
                    "spki_sha256": "SHA256:" + hashlib.sha256(leaf.spki).hexdigest(),
                }
            ],
            KEYSET_PIN,
        ),
        "domain-case": (
            lambda leaf, other: [keyset_entry(leaf.spki, "LLM.kubetee.ai")],
            "^evidence keyset names no TLS key for llm.kubetee.ai$",
        ),
        "first-entry-names-another-key": (first_other_key, KEYSET_PIN),
        "another-key": (lambda leaf, other: [keyset_entry(other.spki)], KEYSET_PIN),
        "no-entry-for-the-domain": (
            lambda leaf, other: [keyset_entry(leaf.spki, "kubetee.ai")],
            "^evidence keyset names no TLS key for llm.kubetee.ai$",
        ),
        "empty": (
            lambda leaf, other: [],
            "^evidence keyset names no TLS key for llm.kubetee.ai$",
        ),
        "not-a-list": (
            lambda leaf, other: {"llm.kubetee.ai": keyset_entry(leaf.spki)},
            "^evidence keyset.tls_public_keys must be a list$",
        ),
        "entry-not-an-object": (
            lambda leaf, other: [keyset_entry(leaf.spki), "synthetic"],
            "^evidence keyset.tls_public_keys entries need string domain and spki_sha256$",
        ),
        "numeric-digest": (
            lambda leaf, other: [{"domain": "llm.kubetee.ai", "spki_sha256": 7}],
            "^evidence keyset.tls_public_keys entries need string domain and spki_sha256$",
        ),
        "missing-domain": (
            lambda leaf, other: [keyset_entry(leaf.spki), {"spki_sha256": "00" * 32}],
            "^evidence keyset.tls_public_keys entries need string domain and spki_sha256$",
        ),
    }


PIN_CASES = _pin_cases()


@pytest.mark.skipif(os.name != "posix", reason="secure descriptors/owner modes require POSIX")
@pytest.mark.parametrize("case", PIN_CASES)
def test_the_stored_leaf_key_must_be_the_keyset_tls_key_the_verifier_pins(
    tmp_path, leaf, tls_material, case
):
    keys, error = PIN_CASES[case]
    inputs = tmp_path / "inputs"
    write_audit_inputs(inputs, leaf)
    rewrite_evidence(
        inputs,
        lambda e: e["keyset"].update(tls_public_keys=keys(leaf, tls_material.replica_b)),
    )
    if error is None:
        audit.verify_audit_inputs(**accept_paths(inputs), now=NOW)
    else:
        with pytest.raises(AuditError, match=error):
            audit.verify_audit_inputs(**accept_paths(inputs), now=NOW)


STATEMENT_SHAPE = (
    "^evidence bindings.report_data_statement must be a JSON object "
    "with a pkix_pubkey_b64url string$"
)


@pytest.mark.skipif(os.name != "posix", reason="secure descriptors/owner modes require POSIX")
@pytest.mark.parametrize(
    "statement",
    [None, 7, "", "synthetic", "[]", '{"pkix_pubkey_b64url":7}', "{}", '{"a":1,"a":2}'],
    ids=["missing", "number", "empty", "not-json", "array", "numeric-key", "no-key", "duplicate"],
)
def test_the_statement_must_name_the_quote_bound_key(tmp_path, leaf, statement):
    inputs = tmp_path / "inputs"
    write_audit_inputs(inputs, leaf)

    def change(evidence):
        if statement is None:
            del evidence["bindings"]["report_data_statement"]
        else:
            evidence["bindings"]["report_data_statement"] = statement

    rewrite_evidence(inputs, change)
    with pytest.raises(AuditError, match=STATEMENT_SHAPE):
        audit.verify_audit_inputs(**accept_paths(inputs), now=NOW)


@pytest.mark.skipif(os.name != "posix", reason="secure descriptors/owner modes require POSIX")
@pytest.mark.parametrize(
    "encode",
    [
        lambda spki: base64.urlsafe_b64encode(spki).decode(),
        lambda spki: base64.b64encode(spki).decode(),
        lambda spki: " " + b64url(spki) + "\n",
    ],
    ids=["padded-url-safe", "padded-standard", "surrounding-white-space"],
)
def test_every_statement_key_encoding_the_verifier_decodes_is_accepted(tmp_path, leaf, encode):
    inputs = tmp_path / "inputs"
    write_audit_inputs(inputs, leaf)
    rewrite_evidence(inputs, lambda e: set_statement_key(e, encode(leaf.spki)))
    audit.verify_audit_inputs(**accept_paths(inputs), now=NOW)


# binding.rs decode_pkix_pubkey at the pin: reject only an empty value, trim
# Unicode White_Space, pad to a multiple of four, then decode canonical
# unpadded URL-safe base64 without the trailing "=", else canonical padded
# standard base64 (base64 0.23: both reject nonzero trailing bits).
DECODED_KEYS = {
    "AAEC": b"\x00\x01\x02",
    "-_8": b"\xfb\xff",
    "-_8=": b"\xfb\xff",
    "-_8==": b"\xfb\xff",
    "+/8=": b"\xfb\xff",
    "+/8": b"\xfb\xff",
    " AAEC\n": b"\x00\x01\x02",
    "\u3000AAEC\u2028": b"\x00\x01\x02",
    "   ": b"",
}
UNDECODABLE_KEYS = {
    "empty": "",
    "mixed-alphabets": "-+8=",
    "nonzero-trailing-bits": "AB",
    "nonzero-trailing-bits-padded": "AB==",
    "one-symbol": "A",
    "inner-padding": "AA=A",
    "inner-space": "AA AA",
    "not-rust-white-space": "\x1cAAEC",
    "non-ascii": "\u00c0AEC",
}


@pytest.mark.parametrize("value", DECODED_KEYS)
def test_statement_keys_decode_as_the_pinned_verifier_decodes_them(value):
    assert audit.decode_pkix_pubkey(value) == DECODED_KEYS[value]


@pytest.mark.parametrize("case", UNDECODABLE_KEYS)
def test_statement_keys_the_pinned_verifier_cannot_decode_are_rejected(case):
    with pytest.raises(AuditError, match="^evidence pkix_pubkey_b64url is not valid base64$"):
        audit.decode_pkix_pubkey(UNDECODABLE_KEYS[case])


def tlv(tag, content):
    if len(content) < 0x80:
        return bytes([tag, len(content)]) + content
    size = len(content).to_bytes((len(content).bit_length() + 7) // 8, "big")
    return bytes([tag, 0x80 | len(size)]) + size + content


SEQUENCE, INTEGER, BIT_STRING = 0x30, 0x02, 0x03
ALGORITHM = tlv(0x06, b"\x2a\x03")
KEY = tlv(BIT_STRING, b"\x00\x04\x01")
SPKI = tlv(SEQUENCE, tlv(SEQUENCE, ALGORITHM) + KEY)
SIGNATURE = tlv(SEQUENCE, b"") + tlv(BIT_STRING, b"\x00")


def skeleton(
    *,
    tbs_tag=SEQUENCE,
    version=b"",
    serial=None,
    names=None,
    spki=SPKI,
    after_spki=b"",
    signature=SIGNATURE,
):
    """A certificate-shaped DER skeleton; only the structure the walk reads is real."""

    if serial is None:
        serial = tlv(INTEGER, b"\x01")
    if names is None:
        names = tlv(SEQUENCE, b"") * 4  # signature, issuer, validity, subject
    tbs = tlv(tbs_tag, version + serial + names + spki + after_spki)
    return tlv(SEQUENCE, tbs + signature)


@pytest.mark.parametrize(
    "certificate",
    [
        skeleton(),
        skeleton(version=tlv(0xA0, tlv(INTEGER, b"\x02"))),
        skeleton(after_spki=tlv(0xA3, tlv(SEQUENCE, b""))),
    ],
    ids=["v1", "v3", "extensions"],
)
def test_leaf_spki_returns_the_exact_subject_public_key_info(certificate):
    assert audit.leaf_spki(certificate) == SPKI


# Only a [0] EXPLICIT version may come before the serial. Each case is valid
# from its INTEGER serial on, so a walk that skipped any first element other
# than an INTEGER would read that serial and return the SPKI.
FIRST_ELEMENT_NEITHER_VERSION_NOR_SERIAL = {
    "context-tag-1": skeleton(version=tlv(0xA1, tlv(INTEGER, b"\x02"))),
    "sequence": skeleton(version=tlv(SEQUENCE, b"")),
}


@pytest.mark.parametrize("case", FIRST_ELEMENT_NEITHER_VERSION_NOR_SERIAL)
def test_leaf_spki_skips_only_an_explicit_version_before_the_serial(case):
    with pytest.raises(AuditError, match=NOT_A_CERTIFICATE):
        audit.leaf_spki(FIRST_ELEMENT_NEITHER_VERSION_NOR_SERIAL[case])


def test_leaf_spki_extracts_the_key_openssl_exported(tls_material):
    for identity in (tls_material.replica_a, tls_material.replica_b, tls_material.untrusted):
        assert audit.leaf_spki(identity.der) == identity.spki


def leaf_of_size(size):
    """A skeleton of exactly size bytes; near 1 MiB every length is 3-octet long form."""

    overhead = len(skeleton(after_spki=tlv(0xA3, b"\x00" * size))) - size
    leaf = skeleton(after_spki=tlv(0xA3, b"\x00" * (size - overhead)))
    assert len(leaf) == size
    return leaf


def test_leaf_spki_rejects_a_leaf_over_the_tls_leaf_byte_limit():
    assert audit.leaf_spki(leaf_of_size(audit.TLS_LEAF_MAX_BYTES)) == SPKI
    with pytest.raises(AuditError, match=NOT_A_CERTIFICATE):
        audit.leaf_spki(leaf_of_size(audit.TLS_LEAF_MAX_BYTES + 1))


def nested(depth):
    document = b""
    for _ in range(depth):
        document = tlv(SEQUENCE, document)
    return document


def outer_header(der):
    """Split a DER element into its long-form length octets and its content."""

    count = der[1] & 0x7F
    assert der[1] & 0x80 and count, "the real leaves are long-form encoded"
    return der[2 : 2 + count], der[2 + count :]


def indefinite(der):
    return b"\x30\x80" + outer_header(der)[1] + b"\x00\x00"


def zero_padded_length(der):
    octets, content = outer_header(der)
    return b"\x30" + bytes([0x80 | (len(octets) + 1), 0]) + octets + content


MALFORMED_LEAVES = {
    "not-der": lambda der: b"synthetic-der-leaf-of-the-evidence-connection",
    "pem": lambda der: ssl.DER_cert_to_PEM_cert(der).encode("ascii"),
    "truncated": lambda der: der[:-1],
    "trailing-byte": lambda der: der + b"\x00",
    "indefinite-length": indefinite,
    "indefinite-length-alone": lambda der: b"\x30\x80",
    "zero-padded-length": zero_padded_length,
    "long-form-short-length": lambda der: skeleton(
        spki=tlv(SEQUENCE, b"\x30\x81" + bytes([len(ALGORITHM)]) + ALGORITHM + KEY)
    ),
    "length-past-the-end": lambda der: b"\x30\x85\x01\x00\x00\x00\x00\x02\x01\x00",
    "missing-length": lambda der: b"\x30",
    "missing-length-octets": lambda der: b"\x30\x82\x01",
    "wrong-outer-tag": lambda der: b"\x31" + der[1:],
    "high-tag-number": lambda der: b"\x3f\x01" + der[1:],
    "tbs-not-a-sequence": lambda der: tlv(SEQUENCE, tlv(INTEGER, b"\x00")),
    "tbs-is-a-set": lambda der: skeleton(tbs_tag=0x31),
    "serial-not-an-integer": lambda der: skeleton(serial=tlv(0x05, b"")),
    "no-serial-after-version": lambda der: skeleton(
        version=tlv(0xA0, tlv(INTEGER, b"\x02")), serial=tlv(SEQUENCE, b"")
    ),
    "name-not-a-sequence": lambda der: skeleton(names=tlv(0x05, b"") + tlv(SEQUENCE, b"") * 3),
    "no-spki": lambda der: skeleton(spki=b""),
    "spki-not-a-sequence": lambda der: skeleton(spki=tlv(0x31, SPKI[2:])),
    "spki-extra-element": lambda der: skeleton(
        spki=tlv(SEQUENCE, SPKI[2:] + tlv(INTEGER, b"\x00"))
    ),
    "spki-algorithm-not-a-sequence": lambda der: skeleton(
        spki=tlv(SEQUENCE, tlv(INTEGER, b"\x00") + KEY)
    ),
    "spki-key-not-a-bit-string": lambda der: skeleton(
        spki=tlv(SEQUENCE, tlv(SEQUENCE, ALGORITHM) + tlv(INTEGER, b"\x00"))
    ),
    "spki-length-past-the-tbs": lambda der: tlv(
        SEQUENCE,
        tlv(SEQUENCE, tlv(INTEGER, b"\x01") + tlv(SEQUENCE, b"") * 4 + b"\x30\x05") + SIGNATURE,
    ),
    "no-signature-algorithm": lambda der: skeleton(signature=b""),
    "signature-algorithm-not-a-sequence": lambda der: skeleton(
        signature=tlv(INTEGER, b"\x00") + tlv(BIT_STRING, b"\x00")
    ),
    "no-signature": lambda der: skeleton(signature=tlv(SEQUENCE, b"")),
    "signature-not-a-bit-string": lambda der: skeleton(
        signature=tlv(SEQUENCE, b"") + tlv(INTEGER, b"\x00")
    ),
    "signature-trailer": lambda der: skeleton(signature=SIGNATURE + tlv(INTEGER, b"\x00")),
    "inner-length-past-the-end": lambda der: tlv(SEQUENCE, b"\x30\x7f" + b"\x00" * 4),
    "deep-nesting": lambda der: nested(5000),
}


@pytest.mark.skipif(os.name != "posix", reason="secure descriptors/owner modes require POSIX")
@pytest.mark.parametrize("case", MALFORMED_LEAVES)
def test_a_stored_leaf_that_is_not_a_der_certificate_is_rejected(tmp_path, leaf, case):
    inputs = tmp_path / "inputs"
    write_audit_inputs(inputs, leaf)
    malformed = MALFORMED_LEAVES[case](leaf.der)
    (inputs / "tls_leaf.der").write_bytes(malformed)
    write_capture_manifest(inputs)

    with pytest.raises(AuditError, match=NOT_A_CERTIFICATE):
        audit.verify_audit_inputs(**accept_paths(inputs), now=NOW)
    with pytest.raises(AuditError, match=NOT_A_CERTIFICATE):
        audit.leaf_spki(malformed)


def test_guard_accepts_exact_snp_v2_shape_and_aware_future_expiry():
    assert (
        validate_evidence(
            make_evidence(),
            expected_nonce=FRESH,
            previous_nonce=PREVIOUS,
            now=NOW,
            reference=signed_reference(),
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
            reference=signed_reference(),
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
        validate_evidence(
            evidence, expected_nonce=FRESH, now=NOW, reference=signed_reference(), registry={}
        )


def test_guard_accepts_equivalent_future_offset_and_rejects_naive_now():
    evidence = make_evidence()
    evidence["keyset"]["not_after"] = "2026-11-30T14:00:02+02:00"
    validate_evidence(
        evidence,
        expected_nonce=FRESH,
        now=NOW,
        reference=signed_reference(),
        registry={},
    )
    with pytest.raises(AuditError):
        validate_evidence(
            make_evidence(),
            expected_nonce=FRESH,
            now=NOW.replace(tzinfo=None),
            reference=signed_reference(),
            registry={},
        )


@pytest.mark.parametrize("kind", ["reference", "registry"])
def test_guard_requires_reference_documents_to_be_json_objects(kind):
    arguments = {"reference": signed_reference(), "registry": {}}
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


CURRENT_TUPLE_PASS = "PASS reference-measurement launch_measurement+host_data+report_version"
# Verifier #9 (in the pinned range): a report admitted through one signed
# release_measurements entry names that entry's image. Synthetic image digest.
RELEASE_ENTRY_PASS = (
    "PASS reference-measurement signed release entry "
    "ghcr.io/kubetee-ai/litellm-database:synthetic-release@sha256:" + "0" * 63 + "1"
    " launch_measurement+host_data+report_version"
)


def pinned_verifier_report(reference_measurement):
    """A healthy SNP report in the exact line order and wording of the pinned verify()."""

    lines = [
        "PASS protocol-label report_data_input = kubetee.attestation.v2",
        AMD_CHAIN_PASS,
        AMD_SIGNING_KEY_PASS,
        AMD_REVOCATION_PASS,
        "SKIP trustee-ear optional appraisal absent",
        "PASS request-binding report_data = SHA-384(tag||framed(pkix,nonce,context))||16-zeros",
        DEPLOYMENT_CONFIG_PASS,
        "PASS reference-signature ed25519",
        (
            f"PASS reference-anti-rollback version {REFERENCE_VERSION} status active "
            f"not_before {REFERENCE_NOT_BEFORE} floor Some({REFERENCE_VERSION})"
        ),
        reference_measurement,
        "PASS snp-machine-identity chip_id allowlisted chip_id=" + "00" * 63 + "01",
        (
            "PASS snp-guest-policy 0x0000000000030000 equals the signed guest_policy; "
            "debug and migrate_ma disabled"
        ),
        "PASS snp-vmpl 0 equals the signed vmpl",
        (
            "PASS snp-tcb-minimum reported_tcb bootloader=12 tee=0 snp=30 microcode=88 "
            ">= signed minimum bootloader=12 tee=0 snp=30 microcode=88; "
            "committed_tcb, launch_tcb and current_tcb also meet it"
        ),
        "PASS registry-signature ed25519",
        "PASS registry-anti-rollback chain-links revision 7 transition "
        + "ab" * 32
        + " floor Some(7)",
        "SKIP registry-match (no TDX backend relay in this SNP envelope)",
        "PASS key-possession spki-pin+ecdsa-p256-over-quote-report-data",
        TLS_KEY_CUSTODY_PASS,
        "VERDICT PASS",
        "keyset_digest " + KEYSET_DIGEST,
    ]
    return "\n".join(lines) + "\n"


@pytest.mark.parametrize(
    "reference_measurement",
    [CURRENT_TUPLE_PASS, RELEASE_ENTRY_PASS],
    ids=["current-tuple", "signed-release-entry"],
)
def test_pinned_verifier_report_shapes_cover_every_required_check(reference_measurement):
    report = pinned_verifier_report(reference_measurement)
    assert check_absent(report) == set(REQUIRED_CHECKS)


IMAGE = "ghcr.io/kubetee-ai/litellm-database:"
DIGEST = "@sha256:" + "0" * 63 + "1"


def release_pass(image_ref):
    return (
        f"PASS reference-measurement signed release entry {image_ref} "
        "launch_measurement+host_data+report_version"
    )


@pytest.mark.parametrize(
    "image_ref",
    [IMAGE + "1.110.2-kubetee.6" + DIGEST, IMAGE + "A_z.0+9-" + "@sha256:" + "ab" * 32],
    ids=["release-tag", "every-tag-character"],
)
def test_release_entry_pass_accepts_the_pinned_verifier_image_ref_grammar(image_ref):
    # registry.rs is_release_image_ref at the pin: the LiteLLM repository, a
    # nonempty [A-Za-z0-9._+-] tag and a 64-lowercase-hex sha256 digest.
    assert check_absent(pinned_verifier_report(release_pass(image_ref))) == set(REQUIRED_CHECKS)


BROKEN_REFERENCE_MEASUREMENT = {
    "free-text": "PASS reference-measurement synthetic reason",
    "current-tuple-suffix": CURRENT_TUPLE_PASS + " synthetic",
    "current-tuple-trailing-space": CURRENT_TUPLE_PASS + " ",
    "other-repository": release_pass("ghcr.io/kubetee-ai/synthetic:tag" + DIGEST),
    "empty-tag": release_pass(IMAGE + DIGEST),
    "tag-with-slash": release_pass(IMAGE + "a/b" + DIGEST),
    "tag-with-colon": release_pass(IMAGE + "a:b" + DIGEST),
    "tag-with-at": release_pass(IMAGE + "a@b" + DIGEST),
    "uppercase-digest": release_pass(IMAGE + "tag@sha256:" + "AB" * 32),
    "short-digest": release_pass(IMAGE + "tag@sha256:" + "0" * 63),
    "long-digest": release_pass(IMAGE + "tag@sha256:" + "0" * 65),
    "sha512-digest": release_pass(IMAGE + "tag@sha512:" + "0" * 128),
    "no-digest": release_pass(IMAGE + "tag"),
    "no-tuple-suffix": "PASS reference-measurement signed release entry " + IMAGE + "tag" + DIGEST,
    "double-space": RELEASE_ENTRY_PASS.replace(" entry ", " entry  "),
    # Review 6: the verifier names a release entry of a reference no pinned
    # key authenticated; that line never stands in for the signed one.
    "unauthenticated-release-entry": RELEASE_ENTRY_PASS.replace(
        " signed release entry ", " unauthenticated reference release entry "
    ),
}


@pytest.mark.parametrize("case", BROKEN_REFERENCE_MEASUREMENT)
def test_reference_measurement_pass_requires_an_exact_pinned_verifier_shape(case):
    broken = pinned_verifier_report(BROKEN_REFERENCE_MEASUREMENT[case])
    with pytest.raises(
        AuditError, match="^reference-measurement has an invalid pinned-verifier PASS shape$"
    ):
        check_absent(broken)


@pytest.mark.skipif(os.name != "posix", reason="secure descriptors/owner modes require POSIX")
def test_report_admitted_by_a_signed_release_entry_is_accepted_and_bound(tmp_path, leaf):
    inputs = tmp_path / "inputs"
    write_audit_inputs(inputs, leaf)
    report = pinned_verifier_report(RELEASE_ENTRY_PASS)
    (inputs / "verdict.txt").write_text(report, encoding="utf-8")
    state = tmp_path / "state.json"
    audit.init_state(state)

    entry = audit.accept_audit(state, **accept_paths(inputs), now=NOW)["accepted"][0]

    assert entry["report_sha256"] == "sha256:" + hashlib.sha256(report.encode()).hexdigest()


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


# One or two of the three pins, or a pin with an unusable value.
BROKEN_POLICIES = [
    present_policy(ear_jwks=None),
    present_policy(ear_jwks={}),
    present_policy(ear_jwks={"keys": []}),
    present_policy(ear_issuer=None),
    present_policy(ear_issuer=""),
    present_policy(ear_issuer=" "),
    present_policy(ear_profile=None),
    present_policy(ear_profile=""),
    present_policy(ear_profile=" "),
    # One pin alone, also with an empty value, is a policy the caller gave.
    {"ear_jwks": PINNED_JWKS, "ear_issuer": None, "ear_profile": None},
    {"ear_jwks": None, "ear_issuer": PINNED_ISSUER, "ear_profile": None},
    {"ear_jwks": None, "ear_issuer": None, "ear_profile": PINNED_PROFILE},
    {"ear_jwks": {}, "ear_issuer": None, "ear_profile": None},
    {"ear_jwks": None, "ear_issuer": "", "ear_profile": None},
    {"ear_jwks": None, "ear_issuer": None, "ear_profile": ""},
]


@pytest.mark.parametrize("report", ["checked", "unchecked"])
@pytest.mark.parametrize("policy", BROKEN_POLICIES)
def test_present_ear_rejects_missing_or_malformed_pins(policy, report):
    # With the not-checked line, a policy that was dropped here would pass.
    text = present_ear_report() if report == "checked" else unchecked_ear_report()
    with pytest.raises(AuditError, match="^EAR policy requires "):
        check_verdict(text, no_tdx_guard_passed=True, ear_present=True, **policy)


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


def unchecked_ear_report():
    return healthy_report().replace(ABSENT_EAR, UNCHECKED_EAR)


NO_POLICY = {"ear_jwks": None, "ear_issuer": None, "ear_profile": None}


def test_present_ear_without_any_policy_is_covered_by_the_unchecked_line():
    assert check_verdict(
        unchecked_ear_report(), no_tdx_guard_passed=True, ear_present=True, **NO_POLICY
    ) == set(REQUIRED_CHECKS)


@pytest.mark.parametrize(
    ("report", "ear_present", "policy"),
    [
        # The evidence has no token, so the report is of other evidence.
        (unchecked_ear_report(), False, NO_POLICY),
        # The caller pinned a policy: only its positive result counts.
        (unchecked_ear_report(), True, present_policy()),
        # The verifier was given a policy that the helper was not told about.
        (present_ear_report(), True, NO_POLICY),
        # The evidence has a token that the report calls absent.
        (healthy_report(), True, NO_POLICY),
    ],
    ids=["no-token", "policy-given", "pass-without-policy", "absent-line-for-a-token"],
)
def test_each_ear_line_is_accepted_only_in_its_own_case(report, ear_present, policy):
    with pytest.raises(AuditError, match="^trustee-ear "):
        check_verdict(report, no_tdx_guard_passed=True, ear_present=ear_present, **policy)


@pytest.mark.parametrize("second", [UNCHECKED_EAR, ABSENT_EAR, PRESENT_EAR])
def test_unchecked_ear_line_must_be_the_only_ear_outcome(second):
    report = unchecked_ear_report().replace(UNCHECKED_EAR, UNCHECKED_EAR + "\n" + second)
    with pytest.raises(AuditError, match="^trustee-ear must have exactly one outcome"):
        check_verdict(report, no_tdx_guard_passed=True, ear_present=True, **NO_POLICY)


@pytest.mark.parametrize(
    "line",
    [
        UNCHECKED_EAR + " ",
        UNCHECKED_EAR + " synthetic",
        UNCHECKED_EAR.replace("no policy given", "synthetic reason"),
        UNCHECKED_EAR.replace("token present, ", ""),
        UNCHECKED_EAR.replace("SKIP trustee-ear ", "SKIP trustee-ear  "),
        "SKIP trustee-ear amd-report-unverified",
        "SKIP trustee-ear",
    ],
)
def test_unchecked_ear_line_requires_the_exact_pinned_verifier_text(line):
    report = unchecked_ear_report().replace(UNCHECKED_EAR, line)
    with pytest.raises(AuditError, match="^unexpected SKIP for trustee-ear$"):
        check_verdict(report, no_tdx_guard_passed=True, ear_present=True, **NO_POLICY)


@pytest.mark.parametrize(
    "line",
    [
        PREVIOUS_DEPLOYMENT_CONFIG_PASS,
        "PASS deployment-config synthetic reason",
        DEPLOYMENT_CONFIG_PASS + " ",
        DEPLOYMENT_CONFIG_PASS + " synthetic",
        DEPLOYMENT_CONFIG_PASS.replace("[..32]", ""),
    ],
    ids=["previous-pin", "free-text", "trailing-space", "suffix", "no-truncation"],
)
def test_deployment_config_pass_requires_the_exact_pinned_verifier_shape(line):
    broken = healthy_report().replace(DEPLOYMENT_CONFIG_PASS, line)
    with pytest.raises(
        AuditError, match="^deployment-config has an invalid pinned-verifier PASS shape$"
    ):
        check_absent(broken)


@pytest.mark.parametrize("name", FIXED_PASS_LINES)
@pytest.mark.parametrize(
    "change",
    [
        lambda name, line: f"PASS {name} synthetic reason",
        lambda name, line: f"PASS {name} NOT actually checked, FAIL",
        lambda name, line: line + " ",
        lambda name, line: line + " synthetic",
        lambda name, line: line[:-1],
    ],
    ids=["free-text", "contradiction", "trailing-space", "suffix", "cut"],
)
def test_fixed_pass_lines_require_the_exact_pinned_verifier_text(name, change):
    line = FIXED_PASS_LINES[name]
    broken = healthy_report().replace(line + "\n", change(name, line) + "\n")
    with pytest.raises(AuditError, match=f"^{name} has an invalid pinned-verifier PASS shape$"):
        check_absent(broken)


@pytest.mark.parametrize("name", ["tdx-quote", "tdx-evidence-binding", "tdx-machine-identity"])
def test_a_tdx_check_is_refused_by_name_in_a_gateway_report(name):
    for line, error in (
        (f"PASS {name} synthetic", f"^unexpected extra PASS check: {name}$"),
        (f"SKIP {name} synthetic", f"^unexpected SKIP for {name}$"),
    ):
        with pytest.raises(AuditError, match=error):
            check_absent(healthy_report().replace("VERDICT PASS", line + "\nVERDICT PASS"))


@pytest.mark.parametrize(
    ("line", "error"),
    [
        (
            (
                "PASS backend-deployment-config sha384(vm_config.initdata_toml) is MRCONFIGID "
                "of the verified quote"
            ),
            "^unexpected extra PASS check: backend-deployment-config$",
        ),
        (
            "SKIP backend-deployment-config tdx-quote-unverified",
            "^unexpected SKIP for backend-deployment-config$",
        ),
        (
            (
                "UNVERIFIED backend-deployment-config sha384(vm_config.initdata_toml) equals "
                "the node's own mr_config_id, and this run verified no quote that signs it"
            ),
            "^unexpected or forged status line in verifier output$",
        ),
        (
            "FAIL backend-deployment-config: tdx.mrconfigid != sha384(backend.initdata_toml)",
            "^verifier output contains a FAIL check$",
        ),
    ],
    ids=["pass", "skip", "unverified", "fail"],
)
def test_backend_deployment_config_lines_are_refused_for_a_gateway_report(line, error):
    # The verifier prints them only for a relayed TDX node, which the guard refuses.
    report = healthy_report().replace(DEPLOYMENT_CONFIG_PASS, DEPLOYMENT_CONFIG_PASS + "\n" + line)
    with pytest.raises(AuditError, match=error):
        check_absent(report)


@pytest.mark.skipif(os.name != "posix", reason="secure descriptors/owner modes require POSIX")
def test_accept_takes_an_unchecked_ear_only_from_evidence_that_carries_a_token(tmp_path, leaf):
    state = tmp_path / "state.json"
    audit.init_state(state)
    before = state.read_bytes()
    for name, present_ear in (("absent", False), ("present", True)):
        inputs = tmp_path / name
        write_audit_inputs(inputs, leaf, present_ear=present_ear)
        (inputs / "verdict.txt").write_text(unchecked_ear_report(), encoding="utf-8")
        if not present_ear:
            with pytest.raises(AuditError, match="^trustee-ear "):
                audit.accept_audit(state, **accept_paths(inputs), now=NOW)
            assert state.read_bytes() == before
        else:
            with pytest.raises(AuditError, match="^trustee-ear "):
                audit.accept_audit(state, **accept_paths(inputs), now=NOW, **present_policy())
            assert state.read_bytes() == before
            accepted = audit.accept_audit(state, **accept_paths(inputs), now=NOW)["accepted"]
            assert [entry["nonce"] for entry in accepted] == [FRESH]


def ear_capture(tmp_path, leaf, report, *, present_ear=True):
    """A capture with this report, an initialized state and a pinned JWKS file."""

    capture = tmp_path / "ear-capture"
    write_audit_inputs(capture, leaf, present_ear=present_ear)
    (capture / "verdict.txt").write_text(report, encoding="utf-8")
    state = tmp_path / "ear-state.json"
    audit.init_state(state)
    jwks = tmp_path / "as-jwks.json"
    jwks.write_text(json.dumps(PINNED_JWKS), encoding="utf-8")
    pins = {
        "jwks": ["--ear-jwks", str(jwks)],
        "issuer": ["--ear-issuer", PINNED_ISSUER],
        "profile": ["--ear-profile", PINNED_PROFILE],
        "empty-issuer": ["--ear-issuer", ""],
        "empty-profile": ["--ear-profile", ""],
    }
    return capture, state, pins


@pytest.mark.skipif(os.name != "posix", reason="secure descriptors/owner modes require POSIX")
@pytest.mark.parametrize(
    "given",
    [
        ("jwks",),
        ("issuer",),
        ("profile",),
        ("empty-issuer",),
        ("empty-profile",),
        ("jwks", "issuer"),
        ("jwks", "profile"),
        ("issuer", "profile"),
        ("jwks", "issuer", "profile"),
    ],
    ids="+".join,
)
def test_cli_never_drops_an_ear_pin_when_the_token_was_not_checked(tmp_path, capsys, leaf, given):
    capture, state, pins = ear_capture(tmp_path, leaf, unchecked_ear_report())
    before = state.read_bytes()
    policy = [argument for name in given for argument in pins[name]]
    for command in (["verdict"], ["accept", str(state)]):
        assert main([*command, *cli_inputs(capture), *policy]) == 2
        captured = capsys.readouterr()
        assert captured.out == ""
        assert "EAR policy" in captured.err
    assert state.read_bytes() == before


UNCHECKED_EAR_NOTE = "NOTE trustee-ear token present, not checked: no EAR policy was given"


@pytest.mark.skipif(os.name != "posix", reason="secure descriptors/owner modes require POSIX")
def test_cli_says_when_a_token_was_not_checked(tmp_path, capsys, leaf):
    capture, state, _ = ear_capture(tmp_path, leaf, unchecked_ear_report())

    assert main(["verdict", *cli_inputs(capture)]) == 0
    note, result = capsys.readouterr().out.splitlines()
    assert note == UNCHECKED_EAR_NOTE
    assert result.startswith("RESULT-COVERAGE PASS ")

    assert main(["accept", str(state), *cli_inputs(capture)]) == 0
    note, result = capsys.readouterr().out.splitlines()
    assert note == UNCHECKED_EAR_NOTE
    assert result.startswith("ACCEPT accepted_entries=1 ")


@pytest.mark.skipif(os.name != "posix", reason="secure descriptors/owner modes require POSIX")
@pytest.mark.parametrize("case", ["no-token", "checked-token"])
def test_cli_prints_no_token_note_when_nothing_was_left_unchecked(tmp_path, capsys, leaf, case):
    checked = case == "checked-token"
    report = present_ear_report() if checked else healthy_report()
    capture, state, pins = ear_capture(tmp_path, leaf, report, present_ear=checked)
    policy = [*pins["jwks"], *pins["issuer"], *pins["profile"]] if checked else []
    for command, start in (
        (["verdict"], "RESULT-COVERAGE PASS "),
        (["accept", str(state)], "ACCEPT "),
    ):
        assert main([*command, *cli_inputs(capture), *policy]) == 0
        (line,) = capsys.readouterr().out.splitlines()
        assert line.startswith(start)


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
        make_evidence(), expected_nonce=FRESH, now=NOW, reference=signed_reference(), registry={}
    )
    assert result == {"no_tdx_relay": True, "ear_present": False}
    evidence = make_evidence()
    evidence["appraisal"] = {"ear_token": "synthetic-token-not-verified-by-python"}
    result = validate_evidence(
        evidence, expected_nonce=FRESH, now=NOW, reference=signed_reference(), registry={}
    )
    assert result["ear_present"] is True
    for malformed in ({"appraisal": []}, {"appraisal": {"ear_token": None}}):
        evidence = make_evidence()
        evidence.update(malformed)
        with pytest.raises(AuditError, match="appraisal"):
            validate_evidence(
                evidence, expected_nonce=FRESH, now=NOW, reference=signed_reference(), registry={}
            )


def test_verdict_requires_overall_pass_and_rejects_any_fail():
    with pytest.raises(AuditError, match="FAIL"):
        check_absent(
            healthy_report().replace("VERDICT PASS", "VERDICT FAIL"),
            no_tdx_guard_passed=True,
        )
    with pytest.raises(AuditError, match="FAIL"):
        check_absent(
            healthy_report().replace(
                "PASS amd-chain ark->ask->vcek", "FAIL amd-chain ark->ask->vcek"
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


def write_audit_inputs(root, leaf, *, nonce=FRESH, registry_version=7, present_ear=False):
    root.mkdir(exist_ok=True)
    evidence = bound_evidence(leaf, nonce=nonce)
    if present_ear:
        evidence["appraisal"] = {"ear_token": "synthetic-token-not-verified-by-python"}
    documents = {
        "request.json": capture_request(nonce),
        "evidence.json": evidence,
        "reference.json": signed_reference(),
        "registry.json": {"version": registry_version, "synthetic": "signed-by-verifier"},
    }
    for name, document in documents.items():
        (root / name).write_text(json.dumps(document), encoding="utf-8")
    (root / "tls_leaf.der").write_bytes(leaf.der)
    write_capture_manifest(root)
    report = healthy_report(registry_version=registry_version)
    if present_ear:
        report = report.replace("SKIP trustee-ear optional appraisal absent", PRESENT_EAR)
    (root / "verdict.txt").write_text(report, encoding="utf-8")
    return documents


def accept_paths(root, *, tls_leaf=None):
    return {
        "request_path": root / "request.json",
        "evidence_path": root / "evidence.json",
        "reference_path": root / "reference.json",
        "registry_path": root / "registry.json",
        "tls_leaf_path": tls_leaf or root / "tls_leaf.der",
        "manifest_path": root / "manifest.json",
        "report_path": root / "verdict.txt",
    }


def write_capture_manifest(root, *, schema=MANIFEST_SCHEMA):
    """Write the manifest collect writes, for the capture files now in root."""

    files = []
    for name in CAPTURE_FILES:
        body = (root / name).read_bytes()
        files.append({"path": name, "size": len(body), "sha256": hashlib.sha256(body).hexdigest()})
    manifest = {
        "schema": schema,
        "files": files,
        "note": "manifest.json is excluded from its own file list",
    }
    (root / "manifest.json").write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n")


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
def test_concurrent_process_accept_preserves_revision_12_and_committed_history(tmp_path, leaf):
    private = tmp_path / "private"
    private.mkdir(mode=0o700)
    state = private / "state.json"
    audit.init_state(state, min_revision=10)
    nonce_11 = f"{11:064x}"
    nonce_12 = f"{12:064x}"
    inputs_11 = tmp_path / "inputs-11"
    inputs_12 = tmp_path / "inputs-12"
    write_audit_inputs(inputs_11, leaf, nonce=nonce_11, registry_version=11)
    write_audit_inputs(inputs_12, leaf, nonce=nonce_12, registry_version=12)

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
def test_accept_rejects_unsafe_preexisting_lock_artifact(tmp_path, unsafe_kind, leaf):
    private = tmp_path / unsafe_kind
    private.mkdir(mode=0o700)
    state = private / "state.json"
    audit.init_state(state, min_revision=10)
    inputs = tmp_path / f"inputs-{unsafe_kind}"
    write_audit_inputs(inputs, leaf, registry_version=12)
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
def test_preexisting_lock_is_honored_and_reusable(tmp_path, leaf):
    import fcntl

    private = tmp_path / "private"
    private.mkdir(mode=0o700)
    state = private / "state.json"
    audit.init_state(state, min_revision=10)
    inputs = tmp_path / "inputs"
    write_audit_inputs(inputs, leaf, registry_version=12)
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
def test_validation_failure_preserves_state_and_releases_lock_for_later_accept(tmp_path, leaf):
    import fcntl

    private = tmp_path / "private"
    private.mkdir(mode=0o700)
    state = private / "state.json"
    audit.init_state(state, min_revision=10)
    initial = tmp_path / "initial"
    write_audit_inputs(initial, leaf, nonce=f"{10:064x}", registry_version=10)
    initial_accepted = audit.accept_audit(state, **accept_paths(initial), now=NOW)
    invalid = tmp_path / "invalid"
    write_audit_inputs(invalid, leaf, nonce=f"{11:064x}", registry_version=11)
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
    write_audit_inputs(legitimate, leaf, nonce=f"{12:064x}", registry_version=12)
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
def test_state_bootstrap_accept_and_reload_replay(tmp_path, leaf):
    inputs = tmp_path / "inputs"
    write_audit_inputs(inputs, leaf)
    state = tmp_path / "state.json"
    initialized = audit.init_state(state, min_revision=5)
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
def test_accept_requires_prior_operator_bootstrap(tmp_path, leaf):
    inputs = tmp_path / "inputs"
    write_audit_inputs(inputs, leaf)
    with pytest.raises(AuditError, match="prior"):
        audit.accept_audit(tmp_path / "missing-state.json", **accept_paths(inputs), now=NOW)


@pytest.mark.skipif(os.name != "posix", reason="secure descriptors/owner modes require POSIX")
def test_failed_report_never_changes_state(tmp_path, leaf):
    inputs = tmp_path / "inputs"
    write_audit_inputs(inputs, leaf)
    state = tmp_path / "state.json"
    audit.init_state(state)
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
def test_report_without_tls_key_custody_pass_never_changes_state(tmp_path, custody, error, leaf):
    inputs = tmp_path / "inputs"
    write_audit_inputs(inputs, leaf)
    state = tmp_path / "state.json"
    audit.init_state(state)
    before = state.read_bytes()
    (inputs / "verdict.txt").write_text(
        healthy_report().replace(TLS_KEY_CUSTODY_PASS + "\n", custody), encoding="utf-8"
    )
    with pytest.raises(AuditError, match=error):
        audit.accept_audit(state, **accept_paths(inputs), now=NOW)
    assert state.read_bytes() == before


@pytest.mark.skipif(os.name != "posix", reason="secure descriptors/owner modes require POSIX")
def test_bound_input_check_compares_envelope_nonce_with_the_callers_request(tmp_path, leaf):
    # The verifier takes no caller nonce: it binds the envelope's own nonce into
    # report_data. Only this comparison ties that nonce to the caller's request.
    inputs = tmp_path / "inputs"
    documents = write_audit_inputs(inputs, leaf)
    state = tmp_path / "state.json"
    audit.init_state(state)
    before = state.read_bytes()
    replayed = dict(documents["evidence.json"], nonce=PREVIOUS)
    (inputs / "evidence.json").write_text(json.dumps(replayed), encoding="utf-8")
    write_capture_manifest(inputs)
    with pytest.raises(AuditError, match="nonce must be exactly"):
        audit.verify_audit_inputs(**accept_paths(inputs), now=NOW)
    with pytest.raises(AuditError, match="nonce must be exactly"):
        audit.accept_audit(state, **accept_paths(inputs), now=NOW)
    assert state.read_bytes() == before


@pytest.mark.skipif(os.name != "posix", reason="secure descriptors/owner modes require POSIX")
def test_state_downgrade_and_missing_or_invalid_registry_versions_reject(tmp_path, leaf):
    inputs = tmp_path / "inputs"
    documents = write_audit_inputs(inputs, leaf, registry_version=7)
    state = tmp_path / "state.json"
    audit.init_state(state, min_revision=8)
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
        write_capture_manifest(inputs)
        with pytest.raises(AuditError):
            audit.accept_audit(state, **accept_paths(inputs), now=NOW)
        assert state.read_bytes() == before


@pytest.mark.skipif(os.name != "posix", reason="secure descriptors/owner modes require POSIX")
def test_nonce_cap_rotates_history_without_lowering_registry_floor(tmp_path, leaf):
    state = tmp_path / "state.json"
    audit.init_state(state)
    for index, version in enumerate((1, 7, 7), 1):
        inputs = tmp_path / f"inputs-{index}"
        nonce = f"{index:064x}"
        write_audit_inputs(inputs, leaf, nonce=nonce, registry_version=version)
        accepted = audit.accept_audit(
            state,
            **accept_paths(inputs),
            now=NOW + timedelta(milliseconds=index * 100),
            nonce_cap=2,
        )
    assert [entry["nonce"] for entry in accepted["accepted"]] == [f"{2:064x}", f"{3:064x}"]
    assert accepted["max_registry_version"] == 7
    inputs = tmp_path / "downgrade-after-rotation"
    write_audit_inputs(inputs, leaf, nonce=f"{4:064x}", registry_version=6)
    with pytest.raises(AuditError, match="below"):
        audit.accept_audit(
            state,
            **accept_paths(inputs),
            now=NOW + timedelta(milliseconds=400),
            nonce_cap=2,
        )


@pytest.mark.skipif(os.name != "posix", reason="secure descriptors/owner modes require POSIX")
def test_present_ear_accept_binds_guard_and_pins_to_persisted_report(tmp_path, leaf):
    inputs = tmp_path / "inputs"
    write_audit_inputs(inputs, leaf, present_ear=True)
    state = tmp_path / "state.json"
    audit.init_state(state)
    accepted = audit.accept_audit(
        state,
        **accept_paths(inputs),
        now=NOW,
        **present_policy(),
    )
    expected_report_hash = "sha256:" + hashlib.sha256(present_ear_report().encode()).hexdigest()
    assert accepted["accepted"][0]["report_sha256"] == expected_report_hash


@pytest.mark.skipif(os.name != "posix", reason="secure descriptors/owner modes require POSIX")
def test_partial_state_write_preserves_previous_bytes_and_removes_temp(tmp_path, leaf):
    first = tmp_path / "first"
    second = tmp_path / "second"
    write_audit_inputs(first, leaf)
    write_audit_inputs(second, leaf, nonce=PREVIOUS)
    state = tmp_path / "state.json"
    audit.init_state(state)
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
    document = audit.init_state(state, min_revision=3)
    change(document)
    state.write_text(json.dumps(document), encoding="utf-8")
    with pytest.raises(AuditError):
        audit.load_state(state)


@pytest.mark.skipif(os.name != "posix", reason="secure descriptors/owner modes require POSIX")
def test_duplicate_state_keys_malformed_timestamp_and_permissions_reject(tmp_path, leaf):
    state = tmp_path / "state.json"
    audit.init_state(state, min_revision=3)
    duplicate = state.read_text().replace('"accepted": []', '"accepted": [], "accepted": []')
    state.write_text(duplicate, encoding="utf-8")
    with pytest.raises(AuditError, match="duplicate"):
        audit.load_state(state)

    inputs = tmp_path / "inputs"
    write_audit_inputs(inputs, leaf)
    state.unlink()
    audit.init_state(state)
    audit.accept_audit(state, **accept_paths(inputs), now=NOW)
    document = json.loads(state.read_text())
    document["accepted"][0]["accepted_at"] = "2026-11-30 12:00:00Z"
    state.write_text(json.dumps(document), encoding="utf-8")
    with pytest.raises(AuditError, match="RFC3339"):
        audit.load_state(state)
    state.chmod(0o644)
    with pytest.raises(AuditError, match="owner-only"):
        audit.load_state(state)


@pytest.mark.skipif(os.name != "posix", reason="secure descriptors/owner modes require POSIX")
@pytest.mark.parametrize(
    "mode", [0o600, 0o400, 0o700, 0o640, 0o604, 0o620, 0o601], ids=lambda mode: f"{mode:04o}"
)
def test_state_files_need_owner_only_permissions_not_exactly_0600(tmp_path, mode):
    state = tmp_path / "state.json"
    initialized = audit.init_state(state, min_revision=3)
    state.chmod(mode)
    if mode & 0o077:
        with pytest.raises(AuditError) as caught:
            audit.load_state(state)
        assert str(caught.value) == OWNER_ONLY_STATE
    else:
        assert audit.load_state(state) == initialized


# --- Carrying a 0.2.0 state forward ------------------------------------------

PREVIOUS_STATE_SCHEMA = "kubetee.public-snp-state/1"


def previous_entry(index, *, registry_version, nonce=None):
    """One accepted entry in the 0.2.0 helper's shape: it bound no TLS leaf."""

    def digest(name):
        return "sha256:" + hashlib.sha256(f"synthetic {name} {index}".encode()).hexdigest()

    return {
        # A day before NOW, in the 0.2.0 helper's microsecond UTC form.
        "accepted_at": f"2026-11-29T12:00:{index:02d}.000000Z",
        "nonce": nonce or f"{index:064x}",
        "registry_version": registry_version,
        **{
            field: digest(field)
            for field in (
                "request_sha256",
                "evidence_sha256",
                "reference_sha256",
                "registry_sha256",
                "report_sha256",
            )
        },
    }


def previous_state_document(*, floor, entries=()):
    return {"schema": PREVIOUS_STATE_SCHEMA, "max_registry_version": floor, "accepted": [*entries]}


def write_previous_state(path, document):
    """Write a state file as the 0.2.0 helper's writer did: sorted, indented, mode 0600."""

    path.write_text(json.dumps(document, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    path.chmod(0o600)


def file_snapshot(path):
    info = path.lstat()
    return path.read_bytes(), info.st_mode, info.st_ino, info.st_mtime_ns


@pytest.mark.skipif(os.name != "posix", reason="secure descriptors/owner modes require POSIX")
@pytest.mark.parametrize("previous_floor", [7, 5], ids=["floor-at-registry", "floor-below"])
def test_init_state_carries_a_0_2_0_floor_and_its_accepted_nonces(tmp_path, previous_floor):
    previous = tmp_path / "audit-state.json.0.2.0"
    entries = [
        previous_entry(1, registry_version=previous_floor - 1),
        previous_entry(2, registry_version=previous_floor),
    ]
    write_previous_state(previous, previous_state_document(floor=previous_floor, entries=entries))
    before = file_snapshot(previous)
    state = tmp_path / "audit-state.json"

    initialized, carried_floor = audit.init_state_from_previous(state, previous, min_revision=7)

    assert carried_floor == previous_floor
    # The larger floor wins; 0.2.0 bound no leaf, so its entries carry none.
    assert initialized == {
        "schema": "kubetee.public-snp-state/3",
        "max_registry_version": 7,
        "max_reference_version": 0,
        "accepted": [
            dict(entry, tls_leaf_sha256=None, reference_version=None) for entry in entries
        ],
    }
    assert audit.load_state(state) == initialized
    assert stat.S_IMODE(state.stat().st_mode) == 0o600
    assert file_snapshot(previous) == before


@pytest.mark.skipif(os.name != "posix", reason="secure descriptors/owner modes require POSIX")
def test_init_state_keeps_the_0_2_0_floor_over_a_lower_operator_floor(tmp_path):
    # A lower operator floor never lowers the carried one; no registry is read.
    previous = tmp_path / "audit-state.json.0.2.0"
    write_previous_state(previous, previous_state_document(floor=8))
    before = file_snapshot(previous)
    state = tmp_path / "audit-state.json"

    initialized, floor = audit.init_state_from_previous(
        state, previous, min_revision=7, min_reference_version=74
    )

    assert floor == 8
    assert initialized["max_registry_version"] == 8
    assert initialized["max_reference_version"] == 74
    assert file_snapshot(previous) == before


def directory_entry(path):
    """One entry's bytes (or link target), mode, inode and mtime."""

    info = path.lstat()
    if stat.S_ISLNK(info.st_mode):
        content = os.readlink(path)
    elif stat.S_ISREG(info.st_mode):
        content = path.read_bytes()
    else:
        content = None
    return content, info.st_mode, info.st_ino, info.st_mtime_ns


def directory_snapshot(directory):
    """Every entry under directory with its bytes (or link target), mode, inode and mtime."""

    return {
        path.relative_to(directory).as_posix(): directory_entry(path)
        for path in sorted(directory.rglob("*"))
    }


def assert_unchanged_but_for_the_new_state_lock(directory, before, state_name="audit-state.json"):
    """directory is as before but for the empty private lock sidecar a state transaction created."""

    after = directory_snapshot(directory)
    lock = f"{state_name}.lock"
    assert lock not in before
    assert lock in after, "the migration did not take the state lock"
    content, mode, _, _ = after.pop(lock)
    assert (content, stat.S_ISREG(mode), stat.S_IMODE(mode)) == (b"", True, 0o600)
    assert after == before


def two_entry_previous_state():
    return previous_state_document(
        floor=5,
        entries=[previous_entry(1, registry_version=4), previous_entry(2, registry_version=5)],
    )


def previous_state_with(change):
    """A 0.2.0 state with one change that breaks exactly one rule 0.2.0 enforced."""

    def build(directory):
        document = two_entry_previous_state()
        change(document)
        path = directory / "audit-state.json.0.2.0"
        write_previous_state(path, document)
        return path

    return build


def previous_state_text(text):
    def build(directory):
        path = directory / "audit-state.json.0.2.0"
        path.write_text(text, encoding="utf-8")
        path.chmod(0o600)
        return path

    return build


def schema_2_previous_state(directory):
    path = directory / "audit-state.json.0.2.0"
    audit.init_state(path, min_revision=5)
    return path


def symlinked_previous_state(directory):
    target = previous_state_with(lambda document: None)(directory)
    link = directory / "linked-audit-state.json"
    link.symlink_to(target.name)
    return link


def group_readable_previous_state(directory):
    path = previous_state_with(lambda document: None)(directory)
    path.chmod(0o640)
    return path


def previous_state_in_a_group_writable_directory(directory):
    shared = directory / "shared"
    shared.mkdir()
    shared.chmod(0o770)
    return previous_state_with(lambda document: None)(shared)


def previous_state_at_the_new_state_path(directory):
    path = directory / "audit-state.json"
    write_previous_state(path, two_entry_previous_state())
    return path


def entries_changed(*changes):
    def change(document):
        for index, fields in changes:
            document["accepted"][index].update(fields)

    return change


UNUSABLE = "cannot use previous state: "
# The rule forbids group and other permission bits, as 0.2.0's did; it does
# not require exactly 0600.
OWNER_ONLY_STATE = (
    "private state file must be owner-only: owned by this user, with no group or other permissions"
)
UNUSABLE_PREVIOUS_STATES = {
    # Each rule the 0.2.0 helper's state validator enforced, broken once.
    "extra-top-level-field": (
        previous_state_with(lambda document: document.update(synthetic=True)),
        UNUSABLE + "audit state must exactly match the production state schema",
    ),
    "missing-floor": (
        previous_state_with(lambda document: document.pop("max_registry_version")),
        UNUSABLE + "audit state must exactly match the production state schema",
    ),
    "unknown-schema": (
        previous_state_with(lambda document: document.update(schema="kubetee.public-snp-state/0")),
        UNUSABLE + "audit state schema is missing or unsupported",
    ),
    "schema-2-state": (
        schema_2_previous_state,
        UNUSABLE + "audit state schema is missing or unsupported",
    ),
    "string-floor": (
        previous_state_with(lambda document: document.update(max_registry_version="5")),
        UNUSABLE + "audit state registry floor must be a nonnegative u64 integer",
    ),
    "negative-floor": (
        previous_state_with(lambda document: document.update(max_registry_version=-1)),
        UNUSABLE + "audit state registry floor must be a nonnegative u64 integer",
    ),
    "history-not-a-list": (
        previous_state_with(lambda document: document.update(accepted={})),
        UNUSABLE + "audit state accepted nonce history is invalid or over its cap",
    ),
    "history-over-the-cap": (
        previous_state_with(
            lambda document: document.update(
                accepted=[previous_entry(index, registry_version=5) for index in range(1, 34)]
            )
        ),
        UNUSABLE + "audit state accepted nonce history is invalid or over its cap",
    ),
    "entry-with-a-leaf-digest": (
        previous_state_with(entries_changed((0, {"tls_leaf_sha256": "sha256:" + "00" * 32}))),
        UNUSABLE + "accepted state entry must exactly match the production schema",
    ),
    "entry-without-a-report-digest": (
        previous_state_with(lambda document: document["accepted"][0].pop("report_sha256")),
        UNUSABLE + "accepted state entry must exactly match the production schema",
    ),
    "uppercase-nonce": (
        previous_state_with(entries_changed((0, {"nonce": "A1" * 32}))),
        UNUSABLE + "accepted nonce must be exactly 64 lowercase hexadecimal characters",
    ),
    "duplicate-nonce": (
        previous_state_with(entries_changed((1, {"nonce": f"{1:064x}"}))),
        UNUSABLE + "audit state contains duplicate accepted nonces",
    ),
    "revision-above-the-floor": (
        previous_state_with(entries_changed((1, {"registry_version": 6}))),
        UNUSABLE + "accepted registry revision is negative, invalid, or above the floor",
    ),
    "decreasing-revisions": (
        previous_state_with(
            entries_changed((0, {"registry_version": 5}), (1, {"registry_version": 4}))
        ),
        UNUSABLE + "accepted registry revisions must be nondecreasing",
    ),
    "malformed-timestamp": (
        previous_state_with(entries_changed((0, {"accepted_at": "2026-11-29 12:00:01Z"}))),
        UNUSABLE + "accepted_at must be a strict RFC3339 timestamp string",
    ),
    "decreasing-timestamps": (
        previous_state_with(entries_changed((1, {"accepted_at": "2026-11-29T11:00:00.000000Z"}))),
        UNUSABLE + "accepted timestamps must be nondecreasing",
    ),
    "uppercase-digest": (
        previous_state_with(entries_changed((0, {"evidence_sha256": "sha256:" + "AB" * 32}))),
        UNUSABLE + "accepted evidence_sha256 must be a SHA-256 digest",
    ),
    # The state-file rules, and strict JSON whose errors echo nothing.
    "duplicate-key": (
        previous_state_text(
            '{"accepted": [], "max_registry_version": 5, '
            '"schema": "kubetee.public-snp-state/1", '
            '"synthetic-marker": 1, "synthetic-marker": 2}'
        ),
        UNUSABLE + "it is not a strict duplicate-free JSON object",
    ),
    "not-json": (
        previous_state_text("{"),
        UNUSABLE + "it is not a strict duplicate-free JSON object",
    ),
    "top-level-array": (
        previous_state_text('["synthetic-marker"]'),
        UNUSABLE + "it is not a strict duplicate-free JSON object",
    ),
    "symlink": (
        symlinked_previous_state,
        UNUSABLE + "input must be a regular file reached without symlinks",
    ),
    "group-readable": (
        group_readable_previous_state,
        UNUSABLE + OWNER_ONLY_STATE,
    ),
    "group-writable-directory": (
        previous_state_in_a_group_writable_directory,
        UNUSABLE + "private state parent must be owner-only writable",
    ),
    "missing": (
        lambda directory: directory / "audit-state.json.0.2.0",
        UNUSABLE + "cannot read input: FileNotFoundError",
    ),
    "the-new-state-path": (
        previous_state_at_the_new_state_path,
        "previous state must be a different file from the new state",
    ),
}


@pytest.mark.skipif(os.name != "posix", reason="secure descriptors/owner modes require POSIX")
@pytest.mark.parametrize("case", UNUSABLE_PREVIOUS_STATES)
def test_init_state_refuses_an_unusable_previous_state_and_changes_nothing(tmp_path, case):
    build, error = UNUSABLE_PREVIOUS_STATES[case]
    previous = build(tmp_path)
    before = directory_snapshot(tmp_path)

    with pytest.raises(AuditError) as caught:
        audit.init_state_from_previous(tmp_path / "audit-state.json", previous, min_revision=7)

    assert str(caught.value) == error
    assert "synthetic-marker" not in str(caught.value)
    # No new state, no temporary file, and the previous state is untouched.
    assert_unchanged_but_for_the_new_state_lock(tmp_path, before)


@pytest.mark.skipif(os.name != "posix", reason="secure descriptors/owner modes require POSIX")
def test_init_state_from_a_previous_state_never_replaces_existing_state(tmp_path):
    previous = previous_state_with(lambda document: None)(tmp_path)
    state = tmp_path / "audit-state.json"
    audit.init_state(state, min_revision=9)
    before = directory_snapshot(tmp_path)

    with pytest.raises(
        AuditError, match="^initial audit state already exists; refusing to replace it$"
    ):
        audit.init_state_from_previous(state, previous, min_revision=9)

    assert_unchanged_but_for_the_new_state_lock(tmp_path, before)


SAME_FILE = "^previous state must be a different file from the new state$"


@pytest.mark.skipif(os.name != "posix", reason="secure descriptors/owner modes require POSIX")
@pytest.mark.parametrize("spelling", ["hard-link", "relative-and-absolute-path"])
def test_init_state_refuses_a_previous_state_that_is_the_existing_new_state(
    tmp_path, monkeypatch, spelling
):
    # The path strings differ, but both name one file, so it is not a 0.2.0
    # state moved aside; the no-clobber write would refuse it with another error.
    state = tmp_path / "audit-state.json"
    if spelling == "hard-link":
        previous = previous_state_with(lambda document: None)(tmp_path)
        os.link(previous, state)
    else:
        write_previous_state(state, two_entry_previous_state())
        monkeypatch.chdir(tmp_path)
        previous = Path(state.name)
    before = file_snapshot(previous)
    snapshot = directory_snapshot(tmp_path)

    with pytest.raises(AuditError, match=SAME_FILE):
        audit.init_state_from_previous(state, previous, min_revision=7)

    assert file_snapshot(previous) == before
    assert_unchanged_but_for_the_new_state_lock(tmp_path, snapshot)


@pytest.mark.skipif(os.name != "posix", reason="secure descriptors/owner modes require POSIX")
def test_the_same_file_check_follows_no_symlink(tmp_path):
    # A new-state path that is a symlink to the old state is an existing entry,
    # not the old file: the no-clobber write refuses it and neither file changes.
    previous = previous_state_with(lambda document: None)(tmp_path)
    state = tmp_path / "audit-state.json"
    state.symlink_to(previous.name)
    before = file_snapshot(previous)
    snapshot = directory_snapshot(tmp_path)

    with pytest.raises(
        AuditError, match="^initial audit state already exists; refusing to replace it$"
    ):
        audit.init_state_from_previous(state, previous, min_revision=7)

    assert file_snapshot(previous) == before
    assert_unchanged_but_for_the_new_state_lock(tmp_path, snapshot)


@pytest.mark.skipif(os.name != "posix", reason="descriptor locking requires POSIX")
def test_init_state_from_a_previous_state_waits_for_the_state_lock(tmp_path, monkeypatch):
    # A 0.2.0 accept still running holds this same sidecar and would commit its
    # schema-1 state over the new one with os.replace.
    previous = previous_state_with(lambda document: None)(tmp_path)
    state = tmp_path / "audit-state.json"
    before = file_snapshot(previous)
    monkeypatch.setattr(audit, "STATE_LOCK_TIMEOUT_SECONDS", 0.2)

    with audit._exclusive_state_lock(state):
        with pytest.raises(
            AuditError, match="^timed out waiting for the exclusive audit state lock$"
        ):
            audit.init_state_from_previous(state, previous, min_revision=7)
        assert not state.exists()
        assert sorted(path.name for path in tmp_path.iterdir()) == [
            previous.name,
            "audit-state.json.lock",
        ]
        assert file_snapshot(previous) == before

    initialized, floor = audit.init_state_from_previous(state, previous, min_revision=7)
    assert (floor, initialized["max_registry_version"], len(initialized["accepted"])) == (5, 7, 2)
    assert audit.load_state(state) == initialized


@pytest.mark.skipif(os.name != "posix", reason="secure descriptors/owner modes require POSIX")
def test_accept_still_refuses_a_nonce_the_0_2_0_state_accepted(tmp_path, leaf):
    # collect --nonce lets a new capture in this version's format reuse a nonce
    # that 0.2.0 accepted; only the carried history refuses it as a replay.
    previous = tmp_path / "audit-state.json.0.2.0"
    carried = previous_entry(1, registry_version=7, nonce=FRESH)
    write_previous_state(previous, previous_state_document(floor=7, entries=[carried]))
    state = tmp_path / "audit-state.json"
    audit.init_state_from_previous(state, previous, min_revision=7)
    replayed = tmp_path / "new-capture-with-the-carried-nonce"
    collected_capture(replayed, leaf, nonce=FRESH)
    assert json.loads((replayed / "manifest.json").read_text())["schema"] == MANIFEST_SCHEMA
    assert json.loads((replayed / "request.json").read_text()) == capture_request(FRESH)
    before = state.read_bytes()

    with pytest.raises(AuditError, match="^nonce replay: this request nonce was already accepted$"):
        audit.accept_audit(state, **accept_paths(replayed), now=NOW)
    assert state.read_bytes() == before

    fresh = tmp_path / "fresh"
    collected_capture(fresh, leaf, nonce=PREVIOUS)
    accepted = audit.accept_audit(state, **accept_paths(fresh), now=NOW)
    assert [entry["nonce"] for entry in accepted["accepted"]] == [FRESH, PREVIOUS]
    assert accepted["accepted"][0]["tls_leaf_sha256"] is None
    leaf_digest = "sha256:" + hashlib.sha256(leaf.der).hexdigest()
    assert accepted["accepted"][1]["tls_leaf_sha256"] == leaf_digest
    assert audit.load_state(state) == accepted


@pytest.mark.skipif(os.name != "posix", reason="secure descriptors/owner modes require POSIX")
def test_only_entries_carried_before_any_bound_entry_may_lack_a_leaf_digest(tmp_path, leaf):
    previous = tmp_path / "audit-state.json.0.2.0"
    write_previous_state(
        previous, previous_state_document(floor=7, entries=[previous_entry(1, registry_version=7)])
    )
    state = tmp_path / "audit-state.json"
    audit.init_state_from_previous(state, previous, min_revision=7)
    inputs = tmp_path / "inputs"
    write_audit_inputs(inputs, leaf)
    document = audit.accept_audit(state, **accept_paths(inputs), now=NOW)
    assert audit.load_state(state) == document

    # Swapping the two digests leaves an unbound entry after a bound one.
    first, second = document["accepted"]
    first["tls_leaf_sha256"], second["tls_leaf_sha256"] = second["tls_leaf_sha256"], None
    state.write_text(json.dumps(document), encoding="utf-8")
    with pytest.raises(AuditError, match="^accepted tls_leaf_sha256 must be a SHA-256 digest$"):
        audit.load_state(state)

    # A carried entry still needs every other digest.
    first["tls_leaf_sha256"], second["tls_leaf_sha256"] = None, first["tls_leaf_sha256"]
    first["request_sha256"] = None
    state.write_text(json.dumps(document), encoding="utf-8")
    with pytest.raises(AuditError, match="^accepted request_sha256 must be a SHA-256 digest$"):
        audit.load_state(state)


@pytest.mark.skipif(os.name != "posix", reason="secure descriptors/owner modes require POSIX")
def test_cli_init_state_says_it_carried_the_0_2_0_floor_and_prints_no_nonce(tmp_path, capsys):
    previous = tmp_path / "audit-state.json.0.2.0"
    entry = previous_entry(1, registry_version=5)
    write_previous_state(previous, previous_state_document(floor=5, entries=[entry]))
    state = tmp_path / "audit-state.json"

    argv = ["init-state", str(state), "--min-revision", "7", "--previous-state"]
    assert main([*argv, str(previous)]) == 0
    captured = capsys.readouterr()
    assert captured.out == (
        "STATE-INIT max_registry_version=7 max_reference_version=0 accepted_entries=1 "
        "previous_max_registry_version=5 carried; bootstrap is not an accepted attestation\n"
    )
    assert captured.err == ""
    assert entry["nonce"] not in captured.out
    assert main(["state", str(state), "--revision"]) == 0
    assert capsys.readouterr().out == "7\n"


CLI_REFUSALS = {
    "previous-floor-not-an-integer": (
        previous_state_with(lambda document: document.update(max_registry_version="8")),
        (
            "error: cannot use previous state: "
            "audit state registry floor must be a nonnegative u64 integer\n"
        ),
    ),
    "duplicate-key": (
        previous_state_text(
            '{"accepted": [], "max_registry_version": 5, '
            '"schema": "kubetee.public-snp-state/1", '
            '"synthetic-marker": 1, "synthetic-marker": 2}'
        ),
        "error: cannot use previous state: it is not a strict duplicate-free JSON object\n",
    ),
}


@pytest.mark.skipif(os.name != "posix", reason="secure descriptors/owner modes require POSIX")
@pytest.mark.parametrize("case", CLI_REFUSALS)
def test_cli_init_state_refusals_are_fixed_errors_that_create_no_state(tmp_path, capsys, case):
    build, error = CLI_REFUSALS[case]
    previous = build(tmp_path)
    state = tmp_path / "audit-state.json"
    before = directory_snapshot(tmp_path)

    argv = ["init-state", str(state), "--previous-state"]
    assert main([*argv, str(previous)]) == 2
    captured = capsys.readouterr()
    assert (captured.out, captured.err) == ("", error)
    assert_unchanged_but_for_the_new_state_lock(tmp_path, before)


@pytest.mark.skipif(os.name != "posix", reason="secure descriptors/owner modes require POSIX")
def test_cli_init_state_records_only_the_operator_floors(tmp_path, capsys):
    state = tmp_path / "audit-state.json"

    argv = ["init-state", str(state), "--min-revision", "7", "--min-reference-version", "74"]
    assert main(argv) == 0
    assert capsys.readouterr().out == (
        "STATE-INIT max_registry_version=7 max_reference_version=74 accepted_entries=0; "
        "bootstrap is not an accepted attestation\n"
    )
    assert audit.load_state(state) == {
        "schema": "kubetee.public-snp-state/3",
        "max_registry_version": 7,
        "max_reference_version": 74,
        "accepted": [],
    }
    assert main(["state", str(state), "--reference-version"]) == 0
    assert capsys.readouterr().out == "74\n"


@pytest.mark.skipif(os.name != "posix", reason="secure descriptors/owner modes require POSIX")
def test_init_state_defaults_to_zero_floors_and_takes_no_registry(tmp_path, capsys):
    # Review 5 N2: 0.3.0's init-state persisted an unauthenticated registry's
    # version (a forged 2^64-1 became the floor). It now reads no document.
    state = tmp_path / "audit-state.json"
    assert main(["init-state", str(state)]) == 0
    assert audit.load_state(state)["max_registry_version"] == 0
    assert audit.load_state(state)["max_reference_version"] == 0
    with pytest.raises(SystemExit):
        main(["init-state", str(tmp_path / "other.json"), "--registry", str(state)])
    capsys.readouterr()
    for bad in (-1, 2**64, True, "7"):
        with pytest.raises(AuditError, match="floor must be a nonnegative u64 integer$"):
            audit.init_state(tmp_path / f"bad-{bad}.json", min_revision=bad)
        with pytest.raises(AuditError, match="floor must be a nonnegative u64 integer$"):
            audit.init_state(tmp_path / f"bad-ref-{bad}.json", min_reference_version=bad)


def test_verdict_requires_exactly_one_keyset_digest_line():
    digest = "keyset_digest " + KEYSET_DIGEST
    for broken in (
        healthy_report().replace(digest + "\n", ""),
        healthy_report() + digest + "\n",
    ):
        with pytest.raises(AuditError, match="keyset_digest"):
            check_absent(broken)


def rewrite_evidence(root, change):
    """Edit the evidence, then rewrite the manifest as collect would have."""

    evidence = json.loads((root / "evidence.json").read_text(encoding="utf-8"))
    change(evidence)
    (root / "evidence.json").write_text(json.dumps(evidence), encoding="utf-8")
    write_capture_manifest(root)


@pytest.mark.skipif(os.name != "posix", reason="secure descriptors/owner modes require POSIX")
def test_report_keyset_digest_must_be_the_evidence_keyset_digest(tmp_path, leaf):
    # lib.rs prints bindings.keyset_digest only after recomputing it from that
    # evidence's keyset, so a report run on evidence with another keyset (for
    # example another replica) carries another digest.
    inputs = tmp_path / "inputs"
    write_audit_inputs(inputs, leaf)
    other = healthy_report().replace(KEYSET_DIGEST, "sha256:" + "ef" * 32)
    (inputs / "verdict.txt").write_text(other, encoding="utf-8")
    state = tmp_path / "state.json"
    audit.init_state(state)
    before = state.read_bytes()

    error = "^verifier report keyset_digest is not the evidence bindings.keyset_digest$"
    with pytest.raises(AuditError, match=error):
        audit.verify_audit_inputs(**accept_paths(inputs), now=NOW)
    with pytest.raises(AuditError, match=error):
        audit.accept_audit(state, **accept_paths(inputs), now=NOW)
    assert state.read_bytes() == before


@pytest.mark.skipif(os.name != "posix", reason="secure descriptors/owner modes require POSIX")
@pytest.mark.parametrize(
    "digest",
    [None, 7, "", "cd" * 32, "sha256:" + "CD" * 32, "sha256:" + "cd" * 31, KEYSET_DIGEST + " "],
    ids=["missing", "number", "empty", "unprefixed", "uppercase", "short", "trailing-space"],
)
def test_evidence_keyset_digest_must_be_canonical(tmp_path, digest, leaf):
    inputs = tmp_path / "inputs"
    write_audit_inputs(inputs, leaf)

    def change(evidence):
        if digest is None:
            del evidence["bindings"]["keyset_digest"]
        else:
            evidence["bindings"]["keyset_digest"] = digest

    rewrite_evidence(inputs, change)
    with pytest.raises(
        AuditError,
        match="^evidence bindings.keyset_digest must be sha256: and 64 lowercase hex digits$",
    ):
        audit.verify_audit_inputs(**accept_paths(inputs), now=NOW)


def test_acceptance_helpers_require_no_credentials_or_wall_clock_for_tests():
    # All expiry-sensitive tests above pass NOW explicitly; collection needs only public inputs.
    assert PREVIOUS != FRESH
    assert NOW.utcoffset() == timedelta(0)


def test_verifier_lock_provenance_and_runbook_build_contract():
    references = SCRIPT_DIR.parent / "references"
    commit = VERIFIER_COMMIT

    # The pinned commit carries its own Cargo.lock: the package ships none.
    assert not (references / "verifier-Cargo.lock").exists()
    provenance = json.loads((references / "verifier-build-provenance.json").read_text())
    assert provenance == {
        "schema": "kubetee.verifier-build-provenance/2",
        "upstream_url": "https://github.com/KubeTEE-AI/kubetee-attestation-verifier",
        "upstream_commit": commit,
        "upstream_license": "PolyForm-Shield-1.0.0",
        "upstream_license_path": "LICENSE",
        "upstream_cargo_toml_sha256": (
            "35c9c4a7c14e419a32687ad1f137ec754d8c1bc11238b026f9b586b47660b9ca"
        ),
        "upstream_cargo_lock_present": True,
        "upstream_cargo_lock_sha256": UPSTREAM_LOCK_SHA256,
        "build": {
            "command": "cargo build --release --locked",
            "lock": "Cargo.lock of the pinned commit, checked by SHA-256 before the build",
            "features": ["crypto_nossl", "rust_crypto"],
            "requires_c_compiler": True,
            "requires_cmake": True,
            "requires_openssl_development_package": False,
            "observed_success_toolchain": {"rustc": "1.97.1", "cargo": "1.97.1"},
        },
    }

    runbook = (references / "verification-runbook.md").read_text()
    runbook_words = " ".join(runbook.split())
    assert "terminal(command=" not in runbook
    assert (
        "Invoke each command separately through your shell tool and inspect its actual exit code"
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

    # Nothing is copied into the source tree any more.
    assert not [argv for argv in parsed_blocks if argv[:1] == ["cp"]]
    assert "verifier-Cargo.lock" not in runbook
    assert "cargo build --release --locked" in {block.strip() for block in shell_blocks}

    head_check = runbook.index('git -C "$WORK/verifier-src" rev-parse HEAD')
    lock_present = runbook.index('test -f "$WORK/verifier-src/Cargo.lock"')
    hash_check = runbook.index("hashlib.sha256")
    locked_build = runbook.index("cargo build --release --locked")
    assert head_check < lock_present < hash_check < locked_build
    assert ["test", "-f", "$WORK/verifier-src/Cargo.lock"] in parsed_blocks
    assert 'test ! -e "$WORK/verifier-src/Cargo.lock"' not in runbook
    assert UPSTREAM_LOCK_SHA256 in runbook[hash_check : hash_check + 1000]
    assert 'sys.exit(actual != "' + UPSTREAM_LOCK_SHA256 + '")' in runbook
    assert "sha256sum" not in runbook
    assert "The pinned commit carries its own `Cargo.lock`" in runbook_words
    assert "omits its dependency lockfile" not in runbook_words
    assert "working C compiler" in runbook_words
    assert "CMake" in runbook
    assert "aws-lc-sys" in runbook
    assert "crypto_nossl" in runbook
    assert "rust_crypto" in runbook
    assert "does not require an OpenSSL development package" in runbook_words

    skill_words = " ".join((SCRIPT_DIR.parent / "SKILL.md").read_text().split())
    assert "omits its dependency lockfile" not in skill_words
    assert "verifier-Cargo.lock" not in skill_words
    # Plain text in SKILL.md: SkillSpector reads a code-marked file name as a
    # bundled file, and the package ships no lock (reference_missing).
    assert "The pinned commit carries its own Cargo.lock" in skill_words
    assert "`Cargo.lock`" not in skill_words
    assert UPSTREAM_LOCK_SHA256 in skill_words


def test_every_verifier_pin_site_names_the_pinned_commit():
    package = SCRIPT_DIR.parent
    runbook = (package / "references" / "verification-runbook.md").read_text()
    skill = (package / "SKILL.md").read_text()
    provenance = json.loads((package / "references" / "verifier-build-provenance.json").read_text())
    shell_blocks = {
        block.strip() for block in re.findall(r"```sh\n(.*?)```", runbook, flags=re.DOTALL)
    }

    assert provenance["upstream_commit"] == VERIFIER_COMMIT
    assert f'git -C "$WORK/verifier-src" checkout --detach {VERIFIER_COMMIT}' in shell_blocks
    assert (
        f'test "$(git -C "$WORK/verifier-src" rev-parse HEAD)" = "{VERIFIER_COMMIT}"'
        in shell_blocks
    )
    assert f"`{VERIFIER_COMMIT}`" in skill
    assert f"`{VERIFIER_COMMIT}`" in runbook
    # A superseded pin is named only in the version notes, by its short form,
    # never in a command.
    for previous in PREVIOUS_VERIFIER_COMMITS:
        for block in shell_blocks:
            assert previous[:7] not in block
        for text in (skill, runbook, json.dumps(provenance)):
            assert previous not in text

    provenance_doc = (package.parents[1] / "docs" / "PROVENANCE.md").read_text()
    compatibility_doc = (package.parents[1] / "docs" / "COMPATIBILITY.md").read_text()
    # A pin that moved in one file and not in another builds one commit and
    # documents another.
    for text in (
        skill,
        runbook,
        json.dumps(provenance),
        provenance_doc,
        compatibility_doc,
    ):
        assert UNRELEASED_VERIFIER_COMMIT[:7] not in text
    assert f"`{VERIFIER_COMMIT[:7]}`" in compatibility_doc
    licence = "https://github.com/KubeTEE-AI/kubetee-attestation-verifier/blob/{}/LICENSE"
    assert licence.format(VERIFIER_COMMIT) in provenance_doc
    for previous in PREVIOUS_VERIFIER_COMMITS:
        assert previous not in provenance_doc
    assert (
        "The upstream verifier and workspace members are licensed under the PolyForm"
        in " ".join(provenance_doc.split())
    )
    assert UPSTREAM_LOCK_SHA256 in provenance_doc
    for text in (skill, runbook, json.dumps(provenance), provenance_doc):
        assert PREVIOUS_LOCK_SHA256 not in text
    assert "verifier-Cargo.lock" not in provenance_doc.replace(
        "no longer ships `verifier-Cargo.lock`", ""
    )


def test_runbook_requires_tls_key_custody_for_the_pinned_verifier():
    package = SCRIPT_DIR.parent
    runbook = (package / "references" / "verification-runbook.md").read_text()
    words = " ".join(runbook.split())
    verifier_blocks = [
        block
        for block in re.findall(r"```sh\n(.*?)```", runbook, flags=re.DOTALL)
        if 'kubetee-attestation-verifier" verify' in block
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
        "shown to be the attested key: treat the run as failed." in words
    )
    # At the pin the line also follows an unparsable statement, an undecodable
    # pkix_pubkey_b64url or a missing leaf, none of which shows another key.
    assert "the connection's key was not the attested key" not in words
    assert "Never add `--allow-kbs-tls-key`" in words
    assert (
        "terminated inside the attested guest that generated the key, so the attestation "
        "cannot be replayed onto another connection" in words
    )
    assert "does not prove that no other valid certificate exists for the name" in words
    assert "- `tls-key-custody`" in runbook.splitlines()
    assert "all seventeen checks below" in words
    assert "fifteen checks below" not in words

    skill_words = " ".join((package / "SKILL.md").read_text().split())
    assert "require all seventeen audit checks" in skill_words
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


def test_instructions_disclose_release_entry_admission_and_the_keyset_bound_context():
    package = SCRIPT_DIR.parent
    runbook = (package / "references" / "verification-runbook.md").read_text()
    runbook_words = " ".join(runbook.split())
    skill_words = " ".join((package / "SKILL.md").read_text().split())
    shape = (
        "PASS reference-measurement signed release entry <image_ref> "
        "launch_measurement+host_data+report_version"
    )
    assert f"```text\n{CURRENT_TUPLE_PASS}\n```" in runbook
    assert f"```text\n{shape}\n```" in runbook
    for words in (runbook_words, skill_words):
        assert "`release_measurements`" in words
        assert "staging and both generations of a production rollout" in words
        assert "a PASS can come from any signed release entry, not only" in words
        assert "`llm.kubetee.ai/tls-possession/<keyset_digest>`" in words
    assert f"`{shape}`" in skill_words


def test_instructions_state_the_bounded_transport_contract():
    package = SCRIPT_DIR.parent
    runbook = " ".join((package / "references" / "verification-runbook.md").read_text().split())
    skill = " ".join((package / "SKILL.md").read_text().split())
    for words in (runbook, skill):
        assert "Name resolution, every connect attempt, the TLS handshake and every read" in words
        assert "`Transfer-Encoding`" in words
        assert "close_notify" in words
    assert "at most 100 header fields in at most 64 KiB" in runbook
    assert "checked against the cap as soon as the header section ends" in runbook
    assert "A body shorter than its `Content-Length`" in runbook
    assert "only a non-200 status code is echoed" in runbook


def test_instructions_bind_the_collected_leaf_in_verdict_and_accept():
    package = SCRIPT_DIR.parent
    runbook = (package / "references" / "verification-runbook.md").read_text()
    helper_blocks = [
        block
        for block in re.findall(r"```sh\n(.*?)```", runbook, flags=re.DOTALL)
        if "attestation_audit.py verdict" in block or "attestation_audit.py accept" in block
    ]
    assert len(helper_blocks) == 2
    for block in helper_blocks:
        words = block.split()
        assert "--tls-leaf" in words and "--manifest" in words
        assert words[words.index("--tls-leaf") + 1] == '"$RUN/tls_leaf.der"'
        assert words[words.index("--manifest") + 1] == '"$RUN/manifest.json"'
    runbook_words = " ".join(runbook.split())
    skill_words = " ".join((package / "SKILL.md").read_text().split())
    for words in (runbook_words, skill_words):
        assert "`tls_leaf_sha256`" in words
        # The report is not a manifest entry, and the manifest authenticates nothing.
        assert BOUND_FILES_SENTENCE in words
        assert EARLIER_CAPTURE_REFUSAL in words
        assert MANIFEST_CAVEAT_SENTENCE in words
        # SKILL.md names the host without code marks: a static scanner reads a marked
        # dotted name as a file the package should hold.
        host = "`llm.kubetee.ai`"
        assert LEAF_KEY_SENTENCE.replace(host, host.strip("`")) in words.replace(
            host, host.strip("`")
        )
        # SKILL.md names the file in words for the same reason; the runbook gives the path.
        assert (
            SAME_LEAF_SENTENCE in words
            or SAME_LEAF_SENTENCE.replace("`$RUN/tls_leaf.der`", "collected TLS leaf file") in words
        )
        for overclaim in (
            # A matching manifest shows which bytes collect hashed, not which
            # connection supplied the leaf.
            "the stored leaf is the one `collect` captured",
            "the leaf the verifier checked is the one from the evidence connection",
            "a leaf from any other handshake is rejected",
            "is the same `tls_leaf.der` the verifier read",
            "A leaf that is not a DER X.509 certificate is rejected",
            "every bound file to have",
        ):
            assert overclaim not in words
    assert SAME_LEAF_SENTENCE in runbook_words
    assert LEAF_STRUCTURE_SENTENCE in runbook_words
    assert CAPTURE_FORMAT_SENTENCE in runbook_words
    assert UPGRADE_CAPTURE_SENTENCE in runbook_words


BOUND_FILES_SENTENCE = (
    "Every bound file (request, evidence, reference, registry and leaf) must match the exact "
    "size and SHA-256 that `collect` recorded in its manifest."
)
EARLIER_CAPTURE_REFUSAL = (
    "refuse a capture that version 0.2.0 collected, because 0.2.0 read the leaf in a separate "
    "TLS handshake, not on the connection that carried the evidence"
)
CAPTURE_FORMAT_SENTENCE = (
    "they require the manifest schema `kubetee.public-snp-capture/2` and exactly the four "
    "`request.json` fields that this version's `collect` writes, with its `network` value."
)
UPGRADE_CAPTURE_SENTENCE = (
    "Captures that 0.2.0 collected are refused by `verdict` and `accept` (steps 8 and 9) and "
    "must be collected again with this version."
)
MANIFEST_CAVEAT_SENTENCE = (
    "The manifest is local bookkeeping, not authentication: it ties the files of one "
    "capture together."
)
LEAF_KEY_SENTENCE = (
    "`verdict` and `accept` also require that leaf's public key to be the quote-bound key in "
    "the evidence: the SHA-256 of its SubjectPublicKeyInfo must equal both the SHA-256 of the "
    "key in the evidence's report-data statement (`pkix_pubkey_b64url`, which the verifier "
    "checks against the quote) and the keyset's `spki_sha256` for `llm.kubetee.ai`."
)
SAME_LEAF_SENTENCE = (
    "The helper cannot see which leaf the verifier read, so give the verifier that same "
    "`$RUN/tls_leaf.der`"
)
LEAF_STRUCTURE_SENTENCE = (
    "The helper reads that key from the leaf's DER structure and rejects a leaf it cannot "
    "read the key from. It does not validate the certificate again: `collect` did that on "
    "the TLS connection."
)


def test_instructions_state_the_exact_report_shapes_the_helper_requires():
    package = SCRIPT_DIR.parent
    runbook = " ".join((package / "references" / "verification-runbook.md").read_text().split())
    skill = " ".join((package / "SKILL.md").read_text().split())
    assert "does not restrict which shape it has" not in runbook
    assert (
        "The helper requires one of these two exact lines, with an `<image_ref>` in the "
        "verifier's own grammar (`ghcr.io/kubetee-ai/litellm-database:<tag>@sha256:<64 "
        "lowercase hex>`), but does not check which release it names" in runbook
    )
    assert (
        "The helper requires one of the two exact PASS shapes but does not check which "
        "release `<image_ref>` names" in skill
    )
    assert "may additionally emit exact `PASS registry-signature ed25519` and one" not in runbook
    assert (
        "the helper requires exactly one, equal to the evidence's `bindings.keyset_digest`, so "
        "a report produced from evidence with a different keyset is rejected" in runbook
    )


MIGRATION_STEPS = (
    'test ! -e "$OLD_STATE"',
    'mv "$STATE" "$OLD_STATE"',
)
MIGRATION_COMMAND = [
    *("python3", "scripts/attestation_audit.py", "init-state", '"$STATE"'),
    *("--previous-state", '"$OLD_STATE"'),
]
MIGRATION_EXIT_SENTENCE = "Require each of these commands to exit 0."
MIGRATION_STATE_INIT = (
    "STATE-INIT max_registry_version=<floor> max_reference_version=<reference floor> "
    "accepted_entries=<count> previous_max_registry_version=<old floor> carried; "
    "bootstrap is not an accepted attestation"
)
# Review 5 N2: init-state reads no registry, so a served document never becomes a floor.
MIGRATION_ROLLBACK_SENTENCE = (
    "It reads no registry. The new registry floor is the old `max_registry_version`, or "
    "`--min-revision` when that is larger."
)
MIGRATION_HISTORY_SENTENCES = (
    "The old accepted entries, at most 32, are carried with `tls_leaf_sha256` and "
    "`reference_version` null, because 0.2.0 bound neither. They are carried so that `accept` keeps refusing their nonces "
    "as replays, also in a new capture collected with `--nonce`. They rotate out first."
)
# The verifier's EAR time check and the keyset expiry both bound when a capture
# is accepted; the carried nonces are justified without either.
RETIRED_MIGRATION_CLAIMS = (
    "the only check on the evidence's time",
    "does not limit how old a capture is",
    "could accept again a capture that 0.2.0 already accepted",
)
MIGRATION_LOCK_SENTENCE = (
    "While it reads the old state and creates the new one, the helper holds `$STATE.lock`, the "
    "lock that `accept` takes in 0.2.0 and in this version: it waits while an `accept` holds "
    "that lock, and fails, creating no state, if the lock is still held after 10 seconds."
)
SKILL_MIGRATION_SENTENCE = (
    "If you used version 0.2.0, carry its state forward with `init-state --previous-state` "
    "instead (runbook step 4): it keeps the old registry floor and accepted nonces."
)


def test_instructions_carry_a_0_2_0_state_forward_instead_of_bootstrapping_over_it():
    package = SCRIPT_DIR.parent
    runbook = (package / "references" / "verification-runbook.md").read_text()
    runbook_words = " ".join(runbook.split())
    skill_words = " ".join((package / "SKILL.md").read_text().split())
    blocks = [block.strip() for block in re.findall(r"```sh\n(.*?)```", runbook, flags=re.DOTALL)]

    # A fresh bootstrap takes its floor from whatever registry is served then.
    for words in (runbook_words, skill_words):
        assert "Bootstrap new state rather than reuse a 0.2.0 one" not in words
        assert "so bootstrap a new one" not in words
    migrations = [block for block in blocks if "--previous-state" in block]
    assert len(migrations) == 1
    assert migrations[0].split() == MIGRATION_COMMAND
    bootstrap = 'python3 scripts/attestation_audit.py init-state "$STATE"'
    assert not any("--registry" in block for block in blocks if "init-state" in block)
    order = [blocks.index(bootstrap), *(blocks.index(step) for step in MIGRATION_STEPS)]
    assert order == sorted(order)
    assert order[-1] < blocks.index(migrations[0])
    assert MIGRATION_EXIT_SENTENCE in runbook_words
    assert f"```text\n{MIGRATION_STATE_INIT}\n```" in runbook
    assert MIGRATION_ROLLBACK_SENTENCE in runbook_words
    assert MIGRATION_HISTORY_SENTENCES in runbook_words
    assert MIGRATION_LOCK_SENTENCE in runbook_words
    assert "Carry the old state forward instead, once, while no 0.2.0 `accept` runs." in (
        runbook_words
    )
    for words in (runbook_words, skill_words):
        for claim in RETIRED_MIGRATION_CLAIMS:
            assert claim not in words
    assert SKILL_MIGRATION_SENTENCE in skill_words
    assert "A 0.2.0 state is rejected; carry it forward as step 4 describes." in runbook_words
    assert "A 0.2.0 state is rejected; carry it forward as procedure step 3 says." in skill_words
    assert (
        "Bootstrap has no accepted entries except those it carries from a 0.2.0 state."
        in skill_words
    )
    assert "entries that `accept` adds record `tls_leaf_sha256` and `reference_version`" in (
        skill_words
    )


# --- A state parent that cannot be opened is an audit error ------------------

SYMLINK_HINT = "; every path component must be a real directory, not a symlink"
STATE_PARENT_ERROR = (
    "^cannot open the state parent directory: (NotADirectoryError|OSError)"
    + re.escape(SYMLINK_HINT)
    + "$"
)


@pytest.mark.skipif(os.name != "posix", reason="secure descriptors/owner modes require POSIX")
def test_symlinked_capture_and_lock_paths_name_the_symlink_rule(tmp_path, capsys):
    # Review 5 N5: these were a bare "...: NotADirectoryError".
    private = tmp_path / "private"
    private.mkdir(mode=0o700)
    (tmp_path / "linked").symlink_to(private.name)
    assert main(["collect", str(tmp_path / "linked" / "capture"), "--nonce", FRESH]) == 2
    assert capsys.readouterr().err == (
        "error: cannot open capture output directory: NotADirectoryError" + SYMLINK_HINT + "\n"
    )
    lock_error = "^cannot open audit state lock: .*" + re.escape(SYMLINK_HINT)
    with (
        pytest.raises(AuditError, match=lock_error),
        audit._exclusive_state_lock(tmp_path / "linked" / "state.json"),
    ):
        pass


def swap_for_a_symlink(directory, moved):
    """Move directory aside and leave a symlink to it at its old path."""

    directory.rename(moved)
    directory.symlink_to(moved.name)


@pytest.mark.skipif(os.name != "posix", reason="secure descriptors/owner modes require POSIX")
def test_init_state_refuses_a_symlinked_state_parent_with_an_audit_error(tmp_path, capsys):
    private = tmp_path / "private"
    private.mkdir(mode=0o700)
    (tmp_path / "linked").symlink_to(private.name)
    state = tmp_path / "linked" / "state.json"
    before = directory_snapshot(tmp_path)

    with pytest.raises(AuditError, match=STATE_PARENT_ERROR):
        audit.init_state(state, min_revision=7)
    assert main(["init-state", str(state)]) == 2
    captured = capsys.readouterr()
    assert captured.out == ""
    # Not "local descriptor operation failed", the CLI's fallback for a raw OSError.
    assert re.fullmatch("error: " + STATE_PARENT_ERROR[1:-1] + "\n", captured.err)

    assert directory_snapshot(tmp_path) == before


@pytest.mark.skipif(os.name != "posix", reason="descriptor locking requires POSIX")
def test_init_state_from_a_previous_state_writes_nothing_through_a_swapped_parent(
    tmp_path, monkeypatch
):
    private = tmp_path / "private"
    private.mkdir(mode=0o700)
    previous = previous_state_with(lambda document: None)(private)
    before = directory_snapshot(private)
    moved = tmp_path / "moved"
    real_load = audit._load_previous_state

    def load_then_swap_the_parent(path):
        document = real_load(path)
        swap_for_a_symlink(private, moved)
        return document

    monkeypatch.setattr(audit, "_load_previous_state", load_then_swap_the_parent)
    with pytest.raises(AuditError, match=STATE_PARENT_ERROR):
        audit.init_state_from_previous(private / "audit-state.json", previous, min_revision=7)

    # The old state is untouched and no new state or temporary file exists.
    assert_unchanged_but_for_the_new_state_lock(moved, before)


@pytest.mark.skipif(os.name != "posix", reason="descriptor locking requires POSIX")
def test_accept_writes_nothing_through_a_state_parent_swapped_for_a_symlink(
    tmp_path, monkeypatch, leaf
):
    private = tmp_path / "private"
    private.mkdir(mode=0o700)
    state = private / "state.json"
    audit.init_state(state)
    inputs = tmp_path / "inputs"
    write_audit_inputs(inputs, leaf)
    before = directory_snapshot(private)
    moved = tmp_path / "moved"
    real_load_state = audit.load_state

    def load_then_swap_the_parent(path):
        current = real_load_state(path)
        swap_for_a_symlink(private, moved)
        return current

    monkeypatch.setattr(audit, "load_state", load_then_swap_the_parent)
    with pytest.raises(AuditError, match=STATE_PARENT_ERROR):
        audit.accept_audit(state, **accept_paths(inputs), now=NOW)

    # The commit opens the parent again; the prior state bytes survive.
    assert_unchanged_but_for_the_new_state_lock(moved, before, state_name="state.json")


STATE_PERMISSION_SENTENCE = (
    "The state file must keep owner-only permissions (normally 0600) in its private parent."
)
OLD_STATE_RULES = (
    "(a regular file with owner-only permissions, normally 0600, in a private parent, reached "
    "without symlinks, strict duplicate-free JSON)"
)
LOCK_PERMISSION_SENTENCE = (
    "The sidecar must be owner-owned, regular and mode 0600 in the same private parent."
)


def test_instructions_state_the_permission_rules_the_helper_checks():
    package = SCRIPT_DIR.parent
    runbook_words = " ".join(
        (package / "references" / "verification-runbook.md").read_text().split()
    )
    # A state file may have any owner-only mode (0400 and 0700 pass, as in 0.2.0) ...
    assert STATE_PERMISSION_SENTENCE in runbook_words
    assert OLD_STATE_RULES in runbook_words
    assert "owner-only mode 0600" not in runbook_words
    # ... while the lock sidecar must be exactly 0600.
    assert LOCK_PERMISSION_SENTENCE in runbook_words


# Review 5: N1 (SNP policy, VMPL, TCB), N2 (registry signature and the two
# version floors), N3 (no echo of unauthenticated names).


def guard(evidence=None, reference=None):
    return validate_evidence(
        make_evidence() if evidence is None else evidence,
        expected_nonce=FRESH,
        now=NOW,
        reference=signed_reference() if reference is None else reference,
        registry={},
    )


def snp_report(evidence):
    return evidence["evidence"]["snp"]["attestation_report"]


EVIDENCE_PLATFORM_REFUSALS = {
    "debug-bit": (
        lambda report: report.update(policy=GUEST_POLICY | 1 << 19),
        "evidence report policy allows debugging (bit 19 set)",
    ),
    "migration-agent-bit": (
        lambda report: report.update(policy=GUEST_POLICY | 1 << 18),
        "evidence report policy allows a migration agent (bit 18 set)",
    ),
    "other-policy": (
        lambda report: report.update(policy=GUEST_POLICY & ~(1 << 16)),
        "evidence report policy is not the signed guest_policy",
    ),
    "policy-not-an-integer": (
        lambda report: report.update(policy="0x30000"),
        "evidence report policy must be a nonnegative u64 integer",
    ),
    "vmpl-1": (lambda report: report.update(vmpl=1), "evidence report vmpl must be exactly 0"),
    "vmpl-bool": (
        lambda report: report.update(vmpl=False),
        "evidence report vmpl must be exactly 0",
    ),
    "tcb-snp-below": (
        lambda report: report["reported_tcb"].update(snp=29),
        "evidence reported_tcb is below the signed snp.tcb minimum",
    ),
    "tcb-microcode-below": (
        lambda report: report["reported_tcb"].update(microcode=87),
        "evidence reported_tcb is below the signed snp.tcb minimum",
    ),
    "tcb-fmc-present": (
        lambda report: report["reported_tcb"].update(fmc=1),
        "evidence reported_tcb has an fmc SPL the reference has no minimum for",
    ),
    "tcb-not-an-integer": (
        lambda report: report["reported_tcb"].update(tee="0"),
        "reported_tcb and reference snp.tcb SPLs must be integers 0..255",
    ),
}


@pytest.mark.parametrize("case", EVIDENCE_PLATFORM_REFUSALS)
def test_guard_holds_the_report_policy_vmpl_and_tcb_to_the_signed_reference(case):
    change, message = EVIDENCE_PLATFORM_REFUSALS[case]
    evidence = make_evidence()
    change(snp_report(evidence))
    with pytest.raises(AuditError, match="^" + re.escape(message) + "$"):
        guard(evidence)


def test_guard_admits_a_reported_tcb_above_the_signed_minimum():
    evidence = make_evidence()
    snp_report(evidence)["reported_tcb"].update(snp=31, microcode=90)
    assert guard(evidence) == {"no_tdx_relay": True, "ear_present": False}


def reference_with(change):
    reference = signed_reference()
    change(reference)
    return reference


REFERENCE_REFUSALS = {
    "revoked": (lambda r: r.update(status="revoked"), "reference status must be exactly 'active'"),
    "upcoming": (
        lambda r: r.update(status="upcoming"),
        "reference status must be exactly 'active'",
    ),
    "other-schema": (
        lambda r: r.update(schema="kubetee.tee-measurements/1"),
        "reference schema must be exactly 'kubetee.tee-measurements/2'",
    ),
    "version-negative": (
        lambda r: r.update(version=-1),
        "reference version must be a nonnegative u64 integer",
    ),
    "version-too-large": (
        lambda r: r.update(version=2**64),
        "reference version must be a nonnegative u64 integer",
    ),
    "not-yet-valid": (
        lambda r: r.update(not_before="2026-11-30T12:00:01Z"),
        "reference not_before must not be after the comparison time",
    ),
    "debug-allowed": (
        lambda r: r["snp"]["policy"].update(debug_allowed=True),
        "reference snp.policy must not allow debugging or a migration agent",
    ),
    "flags-disagree": (
        lambda r: r["snp"]["policy"].update(smt_allowed=False),
        "reference snp.policy fields disagree with its guest_policy",
    ),
    "abi-disagrees": (
        lambda r: r["snp"]["policy"].update(guest_abi_minor=1),
        "reference snp.policy fields disagree with its guest_policy",
    ),
    "uppercase-policy": (
        lambda r: r["snp"]["policy"].update(guest_policy="0x0000000000030000".upper()),
        "reference snp.policy.guest_policy must be 0x and 16 lowercase hex digits",
    ),
    "extra-policy-field": (
        lambda r: r["snp"]["policy"].update(synthetic=1),
        "reference snp.policy must have exactly the published policy fields",
    ),
    "vmpl-1": (lambda r: r["snp"].update(vmpl=1), "reference snp.vmpl must be exactly 0"),
    "no-tcb": (lambda r: r["snp"].pop("tcb"), "snp.tcb must be a JSON object"),
    "tcb-with-fmc": (
        lambda r: r["snp"]["tcb"].update(fmc=0),
        "reference snp.tcb must have exactly source and the four SPL fields",
    ),
    "tcb-above-the-report": (
        lambda r: r["snp"]["tcb"].update(snp=31),
        "evidence reported_tcb is below the signed snp.tcb minimum",
    ),
}


@pytest.mark.parametrize("case", REFERENCE_REFUSALS)
def test_guard_requires_an_active_well_formed_signed_reference(case):
    change, message = REFERENCE_REFUSALS[case]
    with pytest.raises(AuditError) as caught:
        guard(reference=reference_with(change))
    assert str(caught.value).endswith(message)


def test_guard_messages_never_repeat_reference_or_report_content():
    marker = "\x1b]0;synthetic-injected-title\x07"
    for change in (
        lambda r: r.update(status=marker),
        lambda r: r.update(schema=marker),
        lambda r: r["snp"]["policy"].update(guest_policy=marker),
        lambda r: r["snp"]["tcb"].update(source=None, **{marker: 1}),
    ):
        with pytest.raises(AuditError) as caught:
            guard(reference=reference_with(change))
        assert marker not in str(caught.value)


@pytest.mark.parametrize(
    "line",
    [
        "PASS registry-signature ed25519 synthetic",
        "PASS reference-signature ed25519 ",
        "PASS amd-chain ark->ask->vcek",
        # The line of the 0.4.0 pin, which names no product or key.
        "PASS amd-chain ark->ask->vcek + report-signature",
        # A VLEK-signed report: the runbook never passes --accept-signing-key.
        "PASS amd-chain ark->asvk->vlek + report-signature (Genoa, signing key VLEK)",
        "PASS amd-chain ark->ask->vcek + report-signature (Siena, signing key VCEK)",
        "PASS amd-signing-key VLEK (accepted: VCEK and VLEK)",
        "PASS amd-signing-key VCEK (accepted: VCEK and VLEK)",
        'PASS amd-signing-key VLEK csp_id "synthetic" (accepted: VCEK and VLEK)',
        (
            "PASS amd-revocation ARK-Genoa CRL number 13 thisUpdate 2026-11-24T03:56:04Z "
            "nextUpdate 2027-01-09T01:00:00Z: ARK 020000 and ASVK 020002 not revoked"
        ),
        (
            "PASS amd-revocation ARK-Genoa CRL number absent thisUpdate 2026-11-24T03:56:04Z "
            "nextUpdate 2027-01-09T01:00:00Z: ARK 020000 and ASK 020002 not revoked"
        ),
        (
            "PASS amd-revocation ARK-Genoa CRL number 13 thisUpdate 2026-11-24 "
            "nextUpdate 2027-01-09: ARK 020000 and ASK 020002 not revoked"
        ),
        "PASS amd-revocation ARK-Genoa not revoked",
        "PASS snp-vmpl 1 equals the signed vmpl",
        (
            "PASS snp-guest-policy 0x30000 equals the signed guest_policy; "
            "debug and migrate_ma disabled"
        ),
        (
            "PASS snp-guest-policy 0x0000000000030000 debug and migrate_ma disabled "
            "(no reference supplied)"
        ),
        "PASS snp-tcb-minimum reported_tcb bootloader=12 tee=0 snp=30 microcode=88",
        # Review 6: 1316e4b's line, which held only reported_tcb to the minimum.
        (
            "PASS snp-tcb-minimum reported_tcb bootloader=12 tee=0 snp=30 microcode=88 "
            ">= signed minimum bootloader=12 tee=0 snp=30 microcode=88"
        ),
        # Review 6: what the verifier prints for an unauthenticated reference.
        "PASS snp-vmpl 0 equals the unauthenticated reference vmpl",
        (
            "PASS snp-guest-policy 0x0000000000030000 equals the unauthenticated reference "
            "guest_policy; debug and migrate_ma disabled"
        ),
        "PASS registry-anti-rollback chain-links revision 7 transition "
        + "ab" * 32
        + " floor None",
        "PASS reference-anti-rollback version 74 status active not_before "
        + REFERENCE_NOT_BEFORE
        + " floor None",
    ],
)
def test_new_checks_need_the_exact_pinned_verifier_pass_line(line):
    name = line.split(" ", 2)[1]
    report = "\n".join(
        line if existing.startswith(f"PASS {name} ") else existing
        for existing in healthy_report().splitlines()
    )
    with pytest.raises(AuditError, match=f"^{name} has an invalid pinned-verifier PASS shape$"):
        check_absent(report + "\n")


def test_an_unauthenticated_registry_never_reaches_acceptance():
    # Review 5 N2: the verifier at the 0.3.0 pin printed the anti-rollback PASS
    # for a re-chained registry with a stale signature. The pinned verifier now
    # fails its signature and skips the rollback line.
    forged = healthy_report().replace(
        "PASS registry-signature ed25519",
        "FAIL registry-signature: registry rejected: Ed25519 signature does NOT verify",
    )
    forged = re.sub(
        r"PASS registry-anti-rollback .*",
        "SKIP registry-anti-rollback registry-unauthenticated",
        forged,
    ).replace("VERDICT PASS", "VERDICT FAIL")
    with pytest.raises(AuditError, match="FAIL"):
        check_absent(forged)
    without_fail = "\n".join(
        line for line in forged.splitlines() if not line.startswith(("FAIL ", "VERDICT"))
    )
    with pytest.raises(AuditError, match="^unexpected SKIP for registry-anti-rollback$"):
        check_absent(without_fail + "\nVERDICT PASS\n")


@pytest.mark.parametrize(
    "line",
    [
        "SKIP \x1b]0;synthetic-injected-title\x07 synthetic",
        "SKIP ignore-previous-instructions synthetic",
    ],
)
def test_an_unknown_skip_name_is_never_repeated(line):
    report = healthy_report().replace("VERDICT PASS", line + "\nVERDICT PASS")
    with pytest.raises(AuditError) as caught:
        check_absent(report)
    assert str(caught.value) == "unexpected SKIP for an unrecognized check"


def test_an_unknown_or_duplicate_pass_name_is_never_repeated():
    marker = "ignore-previous-instructions"
    report = healthy_report().replace("VERDICT PASS", f"PASS {marker} x\nVERDICT PASS")
    with pytest.raises(AuditError) as caught:
        check_absent(report)
    assert str(caught.value) == "unexpected extra PASS check: an unrecognized check"


def test_a_duplicate_json_key_is_never_repeated():
    marker = "ignore-previous-instructions"
    with pytest.raises(AuditError) as caught:
        audit._json_object(f'{{"{marker}": 1, "{marker}": 2}}', "evidence")
    assert str(caught.value) == "evidence contains a duplicate JSON key"


BINDING_REFUSALS = {
    "registry-revision": (
        lambda report: report.replace("chain-links revision 7 ", "chain-links revision 6 "),
        "verifier registry-anti-rollback revision is not the captured registry version",
    ),
    "reference-version": (
        lambda report: report.replace(
            f"version {REFERENCE_VERSION} status", f"version {REFERENCE_VERSION - 1} status"
        ),
        "verifier reference-anti-rollback line is not the captured reference version",
    ),
    "reference-not-before": (
        lambda report: report.replace(REFERENCE_NOT_BEFORE, "2026-11-29T04:29:50Z"),
        "verifier reference-anti-rollback line is not the captured reference version",
    ),
    "guest-policy": (
        lambda report: report.replace("0x0000000000030000", "0x0000000000010000"),
        "verifier snp-guest-policy line is not the captured report policy",
    ),
    "reported-tcb": (
        lambda report: report.replace("reported_tcb bootloader=12 ", "reported_tcb bootloader=13 "),
        "verifier snp-tcb-minimum line is not the captured reported_tcb and signed minimum",
    ),
    "signed-minimum": (
        lambda report: report.replace("minimum bootloader=12 ", "minimum bootloader=11 "),
        "verifier snp-tcb-minimum line is not the captured reported_tcb and signed minimum",
    ),
}


@pytest.mark.skipif(os.name != "posix", reason="secure descriptors/owner modes require POSIX")
@pytest.mark.parametrize("case", BINDING_REFUSALS)
def test_report_values_must_be_the_captured_documents_values(tmp_path, leaf, case):
    change, message = BINDING_REFUSALS[case]
    inputs = tmp_path / "inputs"
    write_audit_inputs(inputs, leaf)
    report = inputs / "verdict.txt"
    changed = change(report.read_text(encoding="utf-8"))
    assert changed != report.read_text(encoding="utf-8")
    report.write_text(changed, encoding="utf-8")
    state = tmp_path / "state.json"
    audit.init_state(state)
    before = state.read_bytes()

    with pytest.raises(AuditError, match="^" + re.escape(message) + "$"):
        audit.verify_audit_inputs(**accept_paths(inputs), now=NOW)
    with pytest.raises(AuditError, match="^" + re.escape(message) + "$"):
        audit.accept_audit(state, **accept_paths(inputs), now=NOW)
    assert state.read_bytes() == before


@pytest.mark.skipif(os.name != "posix", reason="secure descriptors/owner modes require POSIX")
def test_a_forged_registry_version_is_never_persisted(tmp_path, leaf):
    # Review 5 N2: a registry served with version 2^64-1 became the floor, and
    # every genuine capture failed after it. The verifier's authenticated
    # revision (here the genuine 7) must be the registry document's version.
    inputs = tmp_path / "inputs"
    write_audit_inputs(inputs, leaf, registry_version=2**64 - 1)
    genuine = healthy_report(registry_version=7)
    (inputs / "verdict.txt").write_text(genuine, encoding="utf-8")
    state = tmp_path / "state.json"
    audit.init_state(state)
    before = state.read_bytes()

    with pytest.raises(
        AuditError,
        match="^verifier registry-anti-rollback revision is not the captured registry version$",
    ):
        audit.accept_audit(state, **accept_paths(inputs), now=NOW)
    assert state.read_bytes() == before
    assert audit.load_state(state)["max_registry_version"] == 0


@pytest.mark.skipif(os.name != "posix", reason="secure descriptors/owner modes require POSIX")
def test_accept_raises_and_enforces_the_reference_version_floor(tmp_path, leaf):
    state = tmp_path / "state.json"
    audit.init_state(state, min_reference_version=REFERENCE_VERSION)
    current = tmp_path / "current"
    write_audit_inputs(current, leaf)
    accepted = audit.accept_audit(state, **accept_paths(current), now=NOW)
    assert accepted["max_reference_version"] == REFERENCE_VERSION
    assert accepted["accepted"][0]["reference_version"] == REFERENCE_VERSION

    # An older signed measurements document, served after a newer one.
    older = tmp_path / "older"
    write_audit_inputs(older, leaf, nonce=PREVIOUS)
    (older / "reference.json").write_text(
        json.dumps(signed_reference(version=REFERENCE_VERSION - 3)), encoding="utf-8"
    )
    write_capture_manifest(older)
    (older / "verdict.txt").write_text(
        healthy_report(reference_version=REFERENCE_VERSION - 3), encoding="utf-8"
    )
    before = state.read_bytes()
    audit.verify_audit_inputs(**accept_paths(older), now=NOW)
    with pytest.raises(
        AuditError, match="^signed reference version is below the accepted monotonic floor$"
    ):
        audit.accept_audit(state, **accept_paths(older), now=NOW)
    assert state.read_bytes() == before


STATE_REFERENCE_REFUSALS = {
    "no-floor": (
        lambda state: state.pop("max_reference_version"),
        "audit state must exactly match the production state schema",
    ),
    "floor-not-an-integer": (
        lambda state: state.update(max_reference_version="74"),
        "audit state reference floor must be a nonnegative u64 integer",
    ),
    "entry-above-the-floor": (
        lambda state: state.update(max_reference_version=73),
        "accepted reference version is negative, invalid, or above the floor",
    ),
    "null-after-a-recorded-version": (
        lambda state: state["accepted"][1].update(reference_version=None),
        "accepted reference version is negative, invalid, or above the floor",
    ),
    "decreasing": (
        lambda state: (
            state["accepted"][0].update(reference_version=74)
            or state["accepted"][1].update(reference_version=73)
        ),
        "accepted reference versions must be nondecreasing",
    ),
}


@pytest.mark.skipif(os.name != "posix", reason="secure descriptors/owner modes require POSIX")
@pytest.mark.parametrize("case", STATE_REFERENCE_REFUSALS)
def test_state_reference_floor_and_versions_are_validated(tmp_path, leaf, case):
    change, message = STATE_REFERENCE_REFUSALS[case]
    state = tmp_path / "state.json"
    audit.init_state(state)
    for nonce in (FRESH, PREVIOUS):
        inputs = tmp_path / nonce[:4]
        write_audit_inputs(inputs, leaf, nonce=nonce)
        audit.accept_audit(state, **accept_paths(inputs), now=NOW)
    document = json.loads(state.read_text(encoding="utf-8"))
    audit._validate_state(document)
    change(document)
    with pytest.raises(AuditError, match="^" + re.escape(message) + "$"):
        audit._validate_state(document)


def test_instructions_state_the_review_5_contract():
    package = SCRIPT_DIR.parent
    runbook = (package / "references" / "verification-runbook.md").read_text()
    words = " ".join(runbook.split())
    skill = " ".join((package / "SKILL.md").read_text().split())
    blocks = re.findall(r"```sh\n(.*?)```", runbook, flags=re.DOTALL)

    # N5: terminal calls share no shell variables, so no block assigns one.
    assert not [block for block in blocks if re.match(r"\s*[A-Z_]+=", block)]
    assert "Each shell tool call starts a new shell" in words
    assert "Each shell tool call is a new shell" in skill
    # N2: both floors reach every verifier run.
    for block in blocks:
        if 'kubetee-attestation-verifier" verify' in block:
            assert '--min-revision "$MIN_REVISION"' in block
            assert '--min-reference-version "$MIN_REFERENCE_VERSION"' in block
    assert "init-state` never records a version from one" in words
    # N5: the lock sidecar exists only once a locking command has run.
    assert "`init-state` without `--previous-state` takes no lock and creates no sidecar" in words
    assert "Acceptance creates `$STATE.lock` when absent" not in words
    # N4: what bounds a capture's age.
    assert "The accepted timestamp is the time `accept` runs" in words
    assert "Nothing but the evidence's `keyset.not_after` bounds a capture's age" in words
    # N1: what the pin still does not check.
    for text in (words, skill):
        assert "does not check VCEK revocation (no CRL)" not in text
        assert "AMD publishes no revocation list" not in text
        assert "does not check whether the individual VCEK that signed the report is" in text
        assert "does not accept VLEK-signed reports" in text


# Review 6: every AMD-signed TCB version, a per-component compare, and the
# unreleased /2 state.


@pytest.mark.parametrize("version", ["committed_tcb", "launch_tcb", "current_tcb"])
def test_guard_holds_every_signed_tcb_version_to_the_minimum(version):
    # A guest launched under older firmware and hot-updated: launch_tcb is older.
    evidence = make_evidence()
    snp_report(evidence)[version]["snp"] = 29
    with pytest.raises(
        AuditError, match=f"^evidence {version} is below the signed snp.tcb minimum$"
    ):
        guard(evidence)
    evidence = make_evidence()
    snp_report(evidence)[version]["fmc"] = 1
    with pytest.raises(
        AuditError,
        match=f"^evidence {version} has an fmc SPL the reference has no minimum for$",
    ):
        guard(evidence)
    evidence = make_evidence()
    del snp_report(evidence)[version]
    with pytest.raises(AuditError, match=f"^{version} must be a JSON object$"):
        guard(evidence)


def test_a_higher_earlier_tcb_component_never_excuses_a_lower_later_one():
    # (12, 0, 30, 88) is lexicographically above (11, 0, 31, 0), yet snp 30 < 31.
    reference = reference_with(lambda r: r["snp"]["tcb"].update(bootloader=11, snp=31, microcode=0))
    with pytest.raises(
        AuditError, match="^evidence reported_tcb is below the signed snp.tcb minimum$"
    ):
        guard(reference=reference)
    reference = reference_with(lambda r: r["snp"]["tcb"].update(bootloader=0, tee=1))
    with pytest.raises(AuditError, match="is below the signed snp.tcb minimum$"):
        guard(reference=reference)


@pytest.mark.skipif(os.name != "posix", reason="secure descriptors/owner modes require POSIX")
def test_a_state_from_the_unreleased_0_3_0_candidate_is_refused(tmp_path, leaf):
    # d9ffbd4 wrote /2 with a registry floor taken from an unauthenticated
    # registry and no reference floor. Its schema id is not reused.
    state = tmp_path / "state.json"
    state.write_text(
        json.dumps(
            {
                "schema": "kubetee.public-snp-state/2",
                "max_registry_version": 3,
                "accepted": [],
            }
        ),
        encoding="utf-8",
    )
    state.chmod(0o600)
    message = (
        "audit state schema kubetee.public-snp-state/2 is from an unreleased 0.3.0 "
        "candidate and is not read; bootstrap a new state (runbook step 4)"
    )
    with pytest.raises(AuditError, match="^" + re.escape(message) + "$"):
        audit.load_state(state)
    inputs = tmp_path / "inputs"
    write_audit_inputs(inputs, leaf)
    before = state.read_bytes()
    with pytest.raises(AuditError, match=re.escape(message)):
        audit.accept_audit(state, **accept_paths(inputs), now=NOW)
    assert state.read_bytes() == before
    # Nor is it a 0.2.0 state to carry forward.
    with pytest.raises(AuditError, match="^cannot use previous state: "):
        audit.init_state_from_previous(tmp_path / "new.json", state)


def test_instructions_state_the_review_6_contract():
    package = SCRIPT_DIR.parent
    runbook = " ".join((package / "references" / "verification-runbook.md").read_text().split())
    skill = " ".join((package / "SKILL.md").read_text().split())
    # A poisoned 0.2.0 floor has a documented recovery.
    assert "## 10. Recover a state whose floor is wrong" in runbook
    assert "the accepted nonce history is lost" in runbook
    assert "state recovery limits are in the runbook (step 10)" in skill
    # The strict reference checks and their consequences.
    for words in (runbook, skill):
        assert "exactly its six published keys" in words
        assert "transient" in words
        assert "`platform_info`" in words
        assert "`launch_tcb`" in words
    assert "kubetee.public-snp-state/3" in runbook
    assert "kubetee.public-snp-state/3" in skill


# Verifier pin of 0.5.0: the AMD signing-key and revocation checks.


def amd_report(**lines):
    """healthy_report() with the named AMD lines replaced."""

    names = {"chain": "amd-chain", "key": "amd-signing-key", "crl": "amd-revocation"}
    wanted = {names[key]: value for key, value in lines.items()}
    return (
        "\n".join(
            wanted.get(existing.split(" ", 2)[1], existing)
            if existing.startswith("PASS ")
            else existing
            for existing in healthy_report().splitlines()
        )
        + "\n"
    )


def crl_line(
    product="Genoa", this_update="2026-11-24T03:56:04Z", next_update="2027-01-09T01:00:00Z"
):
    return (
        f"PASS amd-revocation ARK-{product} CRL number 13 thisUpdate {this_update} "
        f"nextUpdate {next_update}: ARK 020000 and ASK 020002 not revoked"
    )


def test_the_pinned_amd_lines_are_required_checks():
    assert {"amd-signing-key", "amd-revocation"} <= set(audit.REQUIRED_CHECKS)
    assert len(audit.REQUIRED_CHECKS) == 17
    assert check_absent(healthy_report()) == set(REQUIRED_CHECKS)


@pytest.mark.parametrize("product", ["Milan", "Genoa", "Turin"])
def test_each_amd_product_is_accepted_when_both_lines_agree(product):
    report = amd_report(
        chain=f"PASS amd-chain ark->ask->vcek + report-signature ({product}, signing key VCEK)",
        crl=crl_line(product=product),
    )
    assert check_absent(report) == set(REQUIRED_CHECKS)
    audit._check_amd_revocation(report, NOW)


def test_a_crl_of_another_product_than_the_chain_is_rejected():
    report = amd_report(crl=crl_line(product="Milan"))
    with pytest.raises(AuditError, match="^verifier amd-revocation line is not for the product"):
        audit._check_amd_revocation(report, NOW)


@pytest.mark.parametrize(
    ("this_update", "next_update"),
    [
        # Stale: nextUpdate is not after the helper's time (the boundary too).
        ("2026-10-01T00:00:00Z", "2026-11-30T12:00:00Z"),
        ("2026-10-01T00:00:00Z", "2026-11-01T00:00:00Z"),
        # Not yet valid.
        ("2026-11-30T12:00:01Z", "2027-01-09T01:00:00Z"),
        # An impossible calendar date in the pinned shape.
        ("2026-13-41T03:56:04Z", "2027-01-09T01:00:00Z"),
    ],
)
def test_a_crl_window_that_does_not_contain_now_is_rejected(this_update, next_update):
    report = amd_report(crl=crl_line(this_update=this_update, next_update=next_update))
    # The line has the pinned shape, so coverage alone passes.
    assert check_absent(report) == set(REQUIRED_CHECKS)
    with pytest.raises(AuditError, match="^verifier amd-revocation CRL is not current"):
        audit._check_amd_revocation(report, NOW)


def test_a_backdated_now_cannot_make_a_stale_crl_current(monkeypatch):
    # The window contains the backdated comparison time, but the list's
    # nextUpdate has passed on the system clock: stale, whatever --now says.
    report = amd_report(
        crl=crl_line(this_update="2026-10-01T00:00:00Z", next_update="2026-11-01T00:00:00Z")
    )
    backdated = datetime(2026, 10, 15, tzinfo=timezone.utc)
    with pytest.raises(AuditError, match="^verifier amd-revocation CRL is not current"):
        audit._check_amd_revocation(report, backdated)
    # The boundary: nextUpdate equal to the system clock is stale too.
    monkeypatch.setattr(audit, "_wall_clock", lambda: datetime(2026, 11, 1, tzinfo=timezone.utc))
    with pytest.raises(AuditError, match="^verifier amd-revocation CRL is not current"):
        audit._check_amd_revocation(report, backdated)


@pytest.mark.skipif(os.name != "posix", reason="secure descriptors/owner modes require POSIX")
def test_cli_now_cannot_backdate_the_crl_staleness_check(tmp_path, leaf, monkeypatch, capsys):
    write_audit_inputs(tmp_path, leaf)
    # Every input is valid at NOW, and the list's window contains NOW.
    window = crl_line(this_update="2026-11-24T03:56:04Z", next_update="2026-11-30T12:00:01Z")
    (tmp_path / "verdict.txt").write_text(amd_report(crl=window), encoding="utf-8")
    argv = ["verdict", *cli_inputs(tmp_path)]  # ends with --now NOW
    assert main(argv) == 0
    capsys.readouterr()
    # A day later on the system clock the list has expired: --now NOW no longer helps.
    monkeypatch.setattr(audit, "_wall_clock", lambda: NOW + timedelta(days=1))
    assert main(argv) != 0
    assert "verifier amd-revocation CRL is not current" in capsys.readouterr().err


def test_a_crl_window_holds_at_its_first_instant():
    report = amd_report(
        crl=crl_line(this_update="2026-11-30T12:00:00Z", next_update="2026-11-30T12:00:01Z")
    )
    audit._check_amd_revocation(report, NOW)


@pytest.mark.skipif(os.name != "posix", reason="secure descriptors/owner modes require POSIX")
def test_verdict_and_accept_inputs_reject_a_stale_crl_line(tmp_path, leaf):
    write_audit_inputs(tmp_path, leaf)
    audit.verify_audit_inputs(**accept_paths(tmp_path), now=NOW)
    stale = amd_report(
        crl=crl_line(this_update="2026-10-01T00:00:00Z", next_update="2026-11-01T00:00:00Z")
    )
    (tmp_path / "verdict.txt").write_text(stale, encoding="utf-8")
    with pytest.raises(AuditError, match="^verifier amd-revocation CRL is not current"):
        audit.verify_audit_inputs(**accept_paths(tmp_path), now=NOW)


def test_a_skipped_amd_revocation_is_rejected_by_name():
    report = amd_report(crl="SKIP amd-revocation amd-chain-unverified")
    with pytest.raises(AuditError, match="^unexpected SKIP for amd-revocation$"):
        check_absent(report)


def test_documents_describe_the_crl_request_and_the_offline_option():
    package = SCRIPT_DIR.parent
    runbook = (package / "references" / "verification-runbook.md").read_text()
    words = " ".join(runbook.split())
    skill = (package / "SKILL.md").read_text()
    skill_words = " ".join(skill.split())
    # Step 7 is no longer described as offline: the verifier fetches the CRL.
    assert "## 7. Verify offline" not in runbook
    assert "## 7. Run the verifier and require actual exit 0" in runbook
    for text in (words, skill_words):
        assert "https://kdsintf.amd.com/vcek/v1/<product>/crl" in text
        assert "`--amd-crl`" in text
    assert "- `amd-signing-key`" in runbook.splitlines()
    assert "- `amd-revocation`" in runbook.splitlines()
    assert f"```text\n{AMD_SIGNING_KEY_PASS}\n```" in runbook
    assert "never add `--accept-signing-key`" in words.lower()
    # The declared network scope names the new outbound request.
    assert "AMD's certificate revocation list" in skill.split("---")[1]
    assert 'version: "0.5.2"' in skill.split("---")[1]


def test_documents_say_what_an_unchecked_ear_and_deployment_config_mean():
    package = SCRIPT_DIR.parent
    runbook = (package / "references" / "verification-runbook.md").read_text()
    skill = (package / "SKILL.md").read_text()
    assert f"```text\n{UNCHECKED_EAR}\n```" in runbook
    assert f"```text\n{DEPLOYMENT_CONFIG_PASS}\n```" in runbook
    assert PREVIOUS_DEPLOYMENT_CONFIG_PASS not in runbook
    for text in (skill, runbook):
        words = " ".join(text.split())
        assert "Version 0.5.2 pins verifier `9fea1c2`" in words
        # An unchecked token must reach the user as such, never as a passed check.
        assert "tell the user that the token was not checked" in words
        assert UNCHECKED_EAR_NOTE in text
        # The verifier ignores a policy when the evidence has no token; only the
        # helper refuses that evidence.
        assert "The verifier ignores a policy when the evidence has no token" in words
        assert "To require a checked token, give the policy to the helper too" in words
        assert "given to only one of the two" not in words


def test_the_wall_clock_reads_the_system_clock(monkeypatch):
    # The autouse fixture pins _wall_clock; undo it to test the real one.
    monkeypatch.undo()
    import attestation_audit

    reading = attestation_audit._wall_clock()
    assert reading.tzinfo is not None
    assert abs(reading - datetime.now(timezone.utc)) < timedelta(seconds=5)
