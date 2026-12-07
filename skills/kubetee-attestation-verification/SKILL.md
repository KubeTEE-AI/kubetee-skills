---
name: kubetee-attestation-verification
description: Audit public KubeTEE AMD SEV-SNP v2 attestation evidence.
license: MIT
metadata:
  author: KubeTEE-AI
  version: "0.3.0"
compatibility: Python 3.10+ on POSIX with TLS 1.3; Rust 1.88+; source-built verifier
allowed-tools: Read, Glob, Grep
permissions:
  - "file_read: caller-selected public evidence, verifier output, and audit state"
  - "file_write: caller-selected new capture files and accepted-state updates"
  - "network: public KubeTEE evidence, signed references and validated TLS"
---

# KubeTEE attestation verification

Audit one caller-nonce-bound public AMD SEV-SNP capture using the
**kubetee.attestation.v2** protocol. This is not a generic TDX/GPU, model,
inference-output, or full-system
verifier. All public inputs are unauthenticated until the source-built verifier
checks them; the Python input guard alone is not attestation.

## When to use

- Audit evidence from the [public KubeTEE gateway](https://llm.kubetee.ai) against signed KubeTEE references.
- Require the v2/SNP shape, reject unexpected relay evidence, and bind complete
  verifier output to the exact captured inputs.
- Preserve exact public capture bytes and hashes outside source control, then
  record only successful results in a persistent accepted-audit state.

Do not use for Intel TDX, NVIDIA GPU attestation, model authenticity, response
authenticity, live service benchmarking, or gateway administration.

## Prerequisites

- No API key, login, admin credential, inference request, or billable call.
- POSIX Python 3.10+ using an OpenSSL runtime with TLS 1.3. Secure local
  capture/state uses anchored descriptors, NOFOLLOW, owner checks and atomic
  same-directory replacement; it is intentionally unavailable on Windows.
- Rust/Cargo 1.88+ to build the verifier. There is no published installer or
  prebuilt binary in this contract; the build needs crates.io dependency access.
  A working C compiler and CMake are required for the native `aws-lc-sys`
  dependency. `crypto_nossl`/`rust_crypto` avoid an OpenSSL development package;
  this is not a full pure-Rust build.
- A caller-chosen capture location and separate owner-private state directory,
  both outside this repository.
- Review [the exact verification runbook](references/verification-runbook.md).

Verifier source:
`https://github.com/KubeTEE-AI/kubetee-attestation-verifier` at commit
`77bb4b52c4c2595ed9c2191e4e4d31c2a07184b2`.
The pinned upstream intentionally omits its dependency lockfile at that commit;
this is an upstream source characteristic, not a missing package artifact. After
verifying the exact source HEAD, copy this package's separately generated
[bundled dependency lock](references/verifier-Cargo.lock) into the fresh source
root without clobbering an existing lock, verify its recorded SHA-256
independently, and only then run `cargo build --release --locked`. The commit
pins the outer source and manifests; the separate bundled lock pins resolved
dependency versions and checksums and makes `--locked` possible. Exact
generation/build metadata is in
`references/verifier-build-provenance.json`. Do not pipe a remote script into a
shell or substitute another verifier version.

## Procedure

Run from this skill directory and invoke every runbook command with `terminal`.

1. **Build and inspect the pinned source.** Follow runbook steps 1-2. Confirm
   the full HEAD, install and hash-check the bundled lock without overwriting,
   and confirm Rust, C compiler and CMake prerequisites before requiring the
   locked build to exit 0. Never use `--no-reference-signature` or
   `--allow-kbs-tls-key`; omitting `--signing-key` selects the verifier's
   built-in pin.
2. **Collect before judging.** Run `collect` only into an absent or empty output
   directory. Three fixed public GETs share one 20-second total deadline.
   Name resolution, every connect attempt, the TLS handshake and every read
   draw on it, so a slow or trickling server cannot stretch it. The evidence
   GET's validated TLS 1.3 connection also supplies the DER leaf: the leaf must
   come from the same TLS connection as the evidence. Never substitute separate
   fetch and handshake commands. Each response must be an HTTP 200 identity
   body framed by one `Content-Length` or ended by the server's TLS
   close_notify; `Transfer-Encoding`, a short body and a close without
   close_notify before the body is complete fail (runbook step 3). The request
   nonce, untouched evidence and reference bodies, DER leaf, and manifest
   digest/size entries are the capture contract. The helper never overwrites
   existing bytes and anchors writes against symlink/rename swaps.
3. **Bootstrap state once, not an attestation.** On the first audit only, run
   `init-state` against the selected registry. It creates an empty accepted
   nonce history and an operator-selected registry floor; it is not a historical
   accepted-audit guarantee. Later runs reuse the existing state and do not call
   bootstrap again. If you used version 0.2.0, carry its state forward with
   `init-state --previous-state` instead (runbook step 4): it keeps the old
   floor and accepted nonces and refuses a registry older than that floor.
4. **Guard the exact inputs.** Run `guard` with the nonce stored in the capture
   request. `INPUT-GUARD PASS` is structural only: nonce, v2 labels,
   SNP/runtime/schema, no recognized relay aliases, strict duplicate-free JSON,
   strict future RFC3339 expiry, and EAR-token presence. It verifies no
   signature or cryptographic evidence.
5. **Apply the saved floor and require real verifier exit 0.** Query `state
   --revision` and pass that value to every verifier invocation as
   `--min-revision`. This is mandatory, not an optional historical hint.
   Require the verifier process's actual exit code 0 in its separate terminal
   result before any helper verdict or acceptance command.
6. **Check and accept the same result.** Run bound-input `verdict` for a
   report-only check, then `accept` with the identical inputs after exit 0.
   Both also take collect's `tls_leaf.der` and `manifest.json`. Every bound
   file (request, evidence, reference, registry and leaf) must match the exact
   size and SHA-256 that `collect` recorded in its manifest. Both refuse a
   capture that version 0.2.0 collected, because 0.2.0 read the leaf in a
   separate TLS handshake, not on the connection that carried the evidence:
   collect it again with this version. The manifest is local bookkeeping, not
   authentication: it ties the files of one capture together.
   `verdict` and `accept` also require that leaf's public key to be the
   quote-bound key in the evidence: the SHA-256 of its SubjectPublicKeyInfo
   must equal both the SHA-256 of the key in the evidence's report-data
   statement (`pkix_pubkey_b64url`, which the verifier checks against the
   quote) and the keyset's `spki_sha256` for `llm.kubetee.ai`. The helper
   cannot see which leaf the verifier read, so give the verifier that same
   `$RUN/tls_leaf.der`. `verdict` never changes state. `accept` reruns the
   guard and exact report coverage, binds
   request/evidence/reference/registry/TLS-leaf/report hashes (the leaf as
   `tls_leaf_sha256`) to the nonce and revision, and persists only
   then. `ACCEPT` prints only accepted entry count and registry floor, never
   source evidence or a machine identity.

`RESULT-COVERAGE PASS` and `ACCEPT` require all ten audit checks, one overall
`VERDICT PASS`, no FAIL or unexpected/duplicate status, an exact allowlisted SNP
CHIP_ID PASS, the exact `tls-key-custody` PASS, and the guarded SNP-only
registry SKIP. A missing matching active registry record is a rejection, not an
unavailable-registry evidence gap.

For a present `appraisal.ear_token`, provide the same separately pinned nonempty
JWKS and exact nonempty issuer/profile to both the verifier and helper. The
report must contain the pinned source's exact positive ES256 EAR shape. Without
that appraisal field, only the exact absent-EAR SKIP is valid and EAR policy
inputs are rejected. Python neither verifies an EAR signature nor performs
appraisal; the pinned verifier is the authority.

## Persistent-state contract

- State reads require strict bounded JSON, descriptor-anchored regular files,
  owner-only permissions and a private parent. Accepted writes use an exclusive
  private temporary file, completed writes and fsync followed by one atomic
  same-directory rename. Failed writes preserve the prior bytes and remove the
  temporary file.
- The newest 32 accepted nonces are retained. At capacity, only the oldest
  nonce entry rotates out. The separate maximum accepted registry version never
  rotates or decreases. Replay detection is therefore bounded to retained
  nonces; always generate a fresh nonce rather than intentionally recycling an
  evicted one.
- Bootstrap has no accepted entries except those it carries from a 0.2.0
  state. Missing state, retained-nonce replay, downgrade, malformed
  history/timestamps, and invalid or missing registry versions reject without
  deriving acceptance from a failed report.
- Capture files are individually exclusive, not an atomic multi-file
  generation. SIGKILL or power loss can leave a partial file set or temporary
  state artifact; no claim of atomic multi-file visibility is made. Do not
  reuse an interrupted capture as a verified result.

Version 0.2.0 replaces the former optional previous-nonce assertion and manual
verifier flag with bound inputs plus this mandatory accepted-state lifecycle.

Version 0.3.0 pins verifier `77bb4b5`, requires its `tls-key-custody` check
(ten checks) and captures the TLS leaf on the connection that fetched the
evidence. The pin also brings two verifier rules the helper does not check
itself: SNP release membership and keyset-bound v2 contexts (next section).
`verdict` and `accept` now also take the collected leaf and manifest, and
entries that `accept` adds record `tls_leaf_sha256` in state schema
`kubetee.public-snp-state/2`. A 0.2.0 state is rejected; carry it forward as
procedure step 3 says.

## What a complete PASS does and does not prove

At the pinned source's documented scope, PASS covers the AMD certificate chain
and report signature; v2 quote binding of caller nonce, measurement,
InitData/deployment configuration and keyset; signed SNP measurement/reference
and registry history; active SNP `CHIP_ID` reference policy; and possession by
the quote-bound, in-guest P-256 evidence key. It also compares the TLS leaf's
SPKI with the quote-bound keyset, and `tls-key-custody` requires that leaf's key
to be the quote-bound per-boot key itself. Because `collect` reads the evidence
and the leaf from the same TLS connection, a custody PASS shows that this
connection terminated inside the attested guest that generated the key, so the
attestation cannot be replayed onto another connection.

Custody covers only the connection this run checked: it does not prove that no
other valid certificate exists for the name, and a client that checks only
WebPKI may accept a different key.

`reference-measurement` admits the report through the reference's signed
`release_measurements` allowlist when the document carries one: the launch
measurement and HOST_DATA must equal exactly one entry, and staging and both
generations of a production rollout are entries. So a PASS can come from any
signed release entry, not only the document's current tuple, and the line then
names that entry's image:
`PASS reference-measurement signed release entry <image_ref> launch_measurement+host_data+report_version`.
Compare `<image_ref>` with the release you expect when that matters. The
helper requires one of the two exact PASS shapes but does not check which
release `<image_ref>` names. A reference without the list is matched against
its current tuple.
`request-binding` requires the v2 statement context to be exactly
`llm.kubetee.ai/tls-possession/<keyset_digest>`; evidence bound to any other
context fails.

It does not attest TDX controls, TDX/GPU/PCK/PIID identity, backend execution,
model weights, a particular prompt/completion, or future connections. Public
captures still contain stable terms and identifiers: never commit them, their
manifests, reports, measurements, CHIP_ID values, or live fixtures.

## References and limitations

- Original AMD contract: [SEV Secure Nested Paging Firmware ABI Specification](https://www.amd.com/content/dam/amd/en/documents/developer/56860.pdf).
- Timestamp grammar: [RFC 3339](https://www.rfc-editor.org/rfc/rfc3339.html); comparisons use instants and expire at `not_after <= now`.
- Concrete commands, all capture filenames, EAR flags, exact allowed output and
  state recovery limits are in the runbook.
- The test suite is synthetic/offline only. It does not exercise public
  endpoints, build or execute the Rust verifier, check real evidence, or
  establish live service behavior. Cryptographic authentication remains the
  pinned verifier's responsibility; a structural PASS checks input shape and
  is not a signature check or an attestation badge.
