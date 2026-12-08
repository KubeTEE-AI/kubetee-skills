"""Throwaway TLS material for the attestation tests, made with the openssl CLI.

Every CA, key and leaf is generated at test time in a pytest temporary
directory, names only synthetic subjects and is trusted only by the tests' own
TLS contexts. Nothing here is a fixture file or a real identity.
"""

from __future__ import annotations

import os
import shutil
import ssl
import subprocess
from dataclasses import dataclass
from pathlib import Path

import pytest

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
    # The DER SubjectPublicKeyInfo of the key, exported by the openssl CLI
    # from the private key, not parsed out of the certificate.
    spki: bytes


@dataclass(frozen=True)
class TLSMaterial:
    ca: Path
    replica_a: Identity
    replica_b: Identity
    untrusted: Identity


# CI sets this to "1" so a runner without the openssl CLI fails instead of
# silently skipping every certificate-backed test; local runs keep skipping.
REQUIRE_OPENSSL = "KUBETEE_SKILLS_REQUIRE_OPENSSL"


def openssl_or_skip() -> None:
    if shutil.which("openssl") is not None:
        return
    reason = "the openssl CLI generates the throwaway test certificates"
    if os.environ.get(REQUIRE_OPENSSL) == "1":
        pytest.fail(f"{reason}, and {REQUIRE_OPENSSL}=1 requires it", pytrace=False)
    pytest.skip(reason)


def openssl(directory: Path, *arguments: str) -> None:
    subprocess.run(
        ["openssl", *arguments], cwd=directory, check=True, capture_output=True, timeout=60
    )


def certificate_authority(directory: Path, name: str) -> None:
    (directory / f"{name}.cnf").write_text(CA_CONFIG.format(name=f"synthetic test {name}"))
    openssl(directory, "ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", f"{name}.key")
    openssl(
        directory,
        *("req", "-new", "-x509", "-sha256", "-days", "2", "-key", f"{name}.key"),
        *("-out", f"{name}.pem", "-config", f"{name}.cnf", "-extensions", "ca"),
    )


def leaf(directory: Path, name: str, authority: str, serial: int) -> Identity:
    (directory / f"{name}.cnf").write_text(LEAF_CONFIG.format(name=f"synthetic {name}"))
    openssl(directory, "ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", f"{name}.key")
    openssl(
        directory,
        *("req", "-new", "-sha256", "-key", f"{name}.key", "-out", f"{name}.csr"),
        *("-config", f"{name}.cnf"),
    )
    openssl(
        directory,
        *("x509", "-req", "-sha256", "-days", "2", "-in", f"{name}.csr"),
        *("-CA", f"{authority}.pem", "-CAkey", f"{authority}.key", "-set_serial", str(serial)),
        *("-out", f"{name}.pem", "-extfile", f"{name}.cnf", "-extensions", "leaf"),
    )
    openssl(
        directory,
        "pkey",
        "-in",
        f"{name}.key",
        "-pubout",
        "-outform",
        "DER",
        "-out",
        f"{name}.spki",
    )
    pem = (directory / f"{name}.pem").read_text()
    return Identity(
        directory / f"{name}.pem",
        directory / f"{name}.key",
        ssl.PEM_cert_to_DER_cert(pem),
        (directory / f"{name}.spki").read_bytes(),
    )


def make_tls_material(directory: Path) -> TLSMaterial:
    certificate_authority(directory, "ca")
    certificate_authority(directory, "other-ca")
    return TLSMaterial(
        ca=directory / "ca.pem",
        replica_a=leaf(directory, "replica-a", "ca", 2),
        replica_b=leaf(directory, "replica-b", "ca", 3),
        untrusted=leaf(directory, "untrusted", "other-ca", 4),
    )
