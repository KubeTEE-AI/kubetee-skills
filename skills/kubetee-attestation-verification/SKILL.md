---
name: kubetee-attestation-verification
description: Audit public KubeTEE AMD SEV-SNP v2 attestation evidence.
license: PolyForm-Shield-1.0.0
metadata:
  author: KubeTEE-AI
  version: "0.5.2"
compatibility: Python 3.10+ on POSIX with TLS 1.3; Rust 1.88+; source-built verifier
allowed-tools: Read, Glob, Grep
permissions:
  - "file_read: caller-selected public evidence, verifier output, and audit state"
  - "file_write: caller-selected new capture files and accepted-state updates"
  - "network: public KubeTEE evidence, signed references, the published gateway configuration and validated TLS; AMD's certificate revocation list, fetched by the verifier from kdsintf.amd.com; building the verifier fetches its source from github.com and its crates from crates.io"
---

# KubeTEE attestation verification

Audit one caller-nonce-bound public AMD SEV-SNP capture using the
**kubetee.attestation.v2** protocol. This is not a generic TDX/GPU, model,
inference-output, or full-system
verifier. All public inputs are unauthenticated until the source-built verifier
checks them; the Python input guard alone is not attestation.

**What is verified: the gateway, not a model.** The audit covers the public
KubeTEE gateway, which runs in a TEE (an AMD SEV-SNP guest). It does not
verify an individual model, which model answered a request, or any answer.

## When to use

- Audit evidence from the [public KubeTEE gateway](https://llm.kubetee.ai) against signed KubeTEE references.
- Require the v2/SNP shape, reject unexpected relay evidence, and bind complete
  verifier output to the exact captured inputs.
- Preserve exact public capture bytes and hashes outside source control, then
  record only successful results in a persistent accepted-audit state.
- Optionally, read the gateway's privacy settings from the configuration file
  it started with, after checking that file's digest against the verified
  hardware report.

Do not use for Intel TDX, NVIDIA GPU attestation, model authenticity, response
authenticity, live service benchmarking, or gateway administration.

## Prerequisites

- No API key, login, admin credential, inference request, or billable call.
- Network access for the verifier to AMD's key distribution service
  (`https://kdsintf.amd.com/vcek/v1/<product>/crl`, TLS 1.2), which serves the
  certificate revocation list, or that list in a file passed with `--amd-crl`.
- POSIX Python 3.10+ using an OpenSSL runtime with TLS 1.3. Secure local
  capture/state uses anchored descriptors, NOFOLLOW, owner checks and atomic
  same-directory replacement; it is intentionally unavailable on Windows.
- Git, to fetch the pinned verifier source.
- Rust/Cargo 1.88+ to build the verifier. There is no published installer or
  prebuilt binary in this contract; the build needs crates.io dependency access.
  A working C compiler and CMake are required for the native `aws-lc-sys`
  dependency. `crypto_nossl`/`rust_crypto` avoid an OpenSSL development package;
  this is not a full pure-Rust build.
- A caller-chosen work directory for the verifier source and build, a capture
  location and a separate owner-private state directory, all outside the
  installed skill directory and outside any repository. Updating the skill
  replaces the skill directory, so nothing kept there survives.
- Review [the exact verification runbook](references/verification-runbook.md).

Verifier source:
`https://github.com/KubeTEE-AI/kubetee-attestation-verifier` at commit
`9fea1c264d79be0d3d225a3b81b801b9b95214ba`.
The pinned commit carries its own Cargo.lock, so the commit fixes the
verifier source, its manifests and the resolved dependency versions and
checksums; this package ships no lock. After verifying the exact source HEAD,
check that the lock in the clone has SHA-256
`22d1b90b900453a4dd1df2250924b8d522bfaa658ed8ae8a9ef66618d7c29323`, and
only then run `cargo build --release --locked`. The build metadata is in
`references/verifier-build-provenance.json`. Do not pipe a remote script into a
shell or substitute another verifier version.

## Procedure

The required result is the hardware audit, steps 1-6 below (runbook
sections 1-9): verifier exit 0,
`VERDICT PASS` covered by `verdict`, and `ACCEPT`. Step 7 is an optional extra
check of the gateway configuration. Its outcome is reported next to the audit
result and never changes it: a passed audit with `CONFIG NOT VERIFIED` is
still a passed audit.

Run from this skill directory and invoke every runbook command with your shell
tool (the tool your agent uses to run a command, whatever its name).
Each shell tool call is a new shell: write literal paths and values where the
runbook shows `$WORK`, `$RUN`, `$STATE`, `$NONCE` or a floor, since a variable set in
one call is gone in the next.

1. **Build and inspect the pinned source.** Follow runbook steps 1-2. Confirm
   the full HEAD, hash-check the Cargo.lock of the clone, and confirm Rust,
   C compiler and CMake prerequisites before requiring the locked build to
   exit 0. Never use `--no-reference-signature`, `--allow-kbs-tls-key` or
   `--accept-signing-key`; omitting `--signing-key` selects the verifier's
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
   `init-state`. It creates an empty accepted nonce history, a registry floor
   and a reference-version floor, 0 unless you pass `--min-revision` and
   `--min-reference-version`. It reads no document, so no unauthenticated
   version becomes a floor; the first `accept` raises both floors to the
   versions the verifier authenticated. It is not a historical accepted-audit
   guarantee. Later runs reuse the existing state and do not call bootstrap
   again. If you used version 0.2.0, carry its state forward with
   `init-state --previous-state` instead (runbook step 4): it keeps the old
   registry floor and accepted nonces.
4. **Guard the exact inputs.** Run `guard` with the nonce stored in the capture
   request. `INPUT-GUARD PASS` is structural only: nonce, v2 labels,
   SNP/runtime/schema, no recognized relay aliases, strict duplicate-free JSON,
   strict future RFC3339 expiry, and EAR-token presence. As defense in depth it
   also applies the verifier's platform rules to the same bytes: an active
   reference of the published schema that is already valid, the report's guest
   policy equal to the signed one with debug and migration agent off, VMPL 0,
   and every AMD-signed TCB version (`reported_tcb`, `committed_tcb`,
   `launch_tcb`, `current_tcb`) at or above the signed minimum, component by
   component. It verifies no signature
   or cryptographic evidence.
5. **Apply the saved floors and require real verifier exit 0.** Query `state
   --revision` and `state --reference-version`, and pass the two values to
   every verifier invocation as `--min-revision` and
   `--min-reference-version`. This is mandatory, not an optional historical
   hint. Require the verifier process's actual exit code 0 in its separate
   shell tool result before any helper verdict or acceptance command. Run the
   runbook's `ear_token` check first: it prints whether `appraisal.ear_token`
   is present. With a token and a separately pinned policy for it, run the
   verifier command that takes the policy; otherwise run the one without. The
   verifier makes one network request here, or two if AMD answers the first with 429 Too Many
   Requests (it then waits the `Retry-After` time, at most 30 seconds, and
   tries once more): it fetches AMD's certificate revocation list from
   `https://kdsintf.amd.com/vcek/v1/<product>/crl` and checks it against the
   AMD root key built into the verifier. The request names the processor
   product and nothing from the capture. Pass `--amd-crl` with a list you
   obtained beforehand to run the verifier with no network (runbook step 7).
6. **Check and accept the same result.** Run bound-input `verdict` for a
   report-only check, then `accept` with the identical inputs after exit 0.
   Both also take the TLS leaf and the manifest that `collect` wrote, as
   `--tls-leaf` and `--manifest` (the runbook gives the paths). Every bound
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
   quote) and the keyset's `spki_sha256` for llm.kubetee.ai. The helper
   cannot see which leaf the verifier read, so give the verifier that same
   collected TLS leaf file. Both require the report's anti-rollback, policy and
   TCB lines to name the captured documents' own versions and values.
   `verdict` never changes state. `accept` reruns the guard and exact report
   coverage, binds request/evidence/reference/registry/TLS-leaf/report hashes
   (the leaf as `tls_leaf_sha256`) to the nonce, registry revision and
   reference version, and persists only then. It records the time `accept`
   runs, not the capture time; only the evidence's `keyset.not_after` bounds a
   capture's age, so accept soon after collecting. `--now` sets the
   comparison time for reproducing an evaluation, but it cannot make an
   expired revocation list current: the list's `nextUpdate` must also be
   after the system clock. `ACCEPT` prints only the
   accepted entry count and the two floors, never source evidence or a machine
   identity.

7. **Optional: read the verified gateway configuration.** After verifier
   exit 0 and a successful `verdict`, you may run `config` with the same bound inputs (runbook step
   9b). It reruns every `verdict` check, takes HOST_DATA from the report the
   verifier's `amd-chain` check covered (never from the gateway's own
   `vm_config` summary), and fetches the InitData and config.yaml that
   kubetee.ai publishes for that HOST_DATA. It then requires all of:
   - SHA-384 of initdata.toml, first 32 bytes, equals the report HOST_DATA;
   - the InitData is the production gateway's, in the generated layout, and
     its agent policy pins exactly one `litellm` container whose image is the
     one the signed reference names for this HOST_DATA;
   - that container's pinned startup reads the mounted config, exits unless
     its SHA-256 equals the pinned `KUBETEE_CONFIG_SHA256`, and starts the
     gateway on that copy only. Because no structural check can prove what
     code does, the whole startup argv (interpreter, script and every
     argument) and the agent policy rules must be ones this version
     reviewed, by SHA-256: a release that changes either is
     `CONFIG NOT VERIFIED` until a skill version that reviewed it is
     installed. The rules must also deny container creation, exec, file
     copies and stdin writes by default, and the policy's per-pod variable
     patterns must be anchored to their own names;
   - SHA-256 of config.yaml equals the pinned `KUBETEE_CONFIG_SHA256`;
   - when the evidence carries `vm_config.initdata_toml`, it is the published
     InitData byte for byte.

   Any mismatch, missing document or unreadable input prints
   `CONFIG NOT VERIFIED` and exits 2; nothing else is printed then, no digest
   and no setting. Report it plainly as "configuration not verified" next to
   the audit result, which stays as steps 1-6 found it. A common cause is that
   the gateway release running now has startup arguments or agent policy rules
   this skill version has not reviewed; a real digest mismatch reports the
   same. "Not verified" means this skill version could not check the
   configuration; it is not, by itself, evidence of a problem, and it is not
   evidence that the settings are as documented either. Do not turn it into a
   failed run, and do not describe the privacy settings as verified. On a verified chain it first prints the attested HOST_DATA,
   the recomputed InitData SHA-384 that matches it, the pinned
   `KUBETEE_CONFIG_SHA256` and the SHA-256 recomputed from the published
   config.yaml (`CONFIG-DIGEST` lines; show these to the user), then each
   privacy setting it read, its value and what that value means, and exits 0 when every one has the documented value or
   3 when one differs, is absent, or is in a form it does not read. Tell the
   user each setting and value in plain words. `--documents <dir>` reads
   initdata.toml and config.yaml from a local directory instead of
   fetching them.

`RESULT-COVERAGE PASS` and `ACCEPT` require all seventeen audit checks
(runbook step 8), one overall `VERDICT PASS`, no FAIL or unexpected/duplicate
status, an exact allowlisted SNP CHIP_ID PASS, the exact `tls-key-custody`,
`registry-signature`, guest-policy, VMPL, TCB and anti-rollback PASS lines, the
`deployment-config` line, the AMD lines of a VCEK-signed report (`amd-chain`,
`amd-signing-key` and an `amd-revocation` line for the same product whose validity window contains the
time the helper runs), and the guarded SNP-only registry SKIP. A missing matching active registry record
is a rejection, not an unavailable-registry evidence gap. Errors repeat a check
name only when the pinned verifier prints it; no other report or document text
is echoed.

`appraisal.ear_token` is an optional extra token next to the hardware report.
The helper accepts exactly one `trustee-ear` line per report:

- **Token present, policy given.** Provide the same separately pinned nonempty
  JWKS and exact nonempty issuer/profile to both the verifier and helper. The
  report must contain the pinned source's exact positive ES256 EAR shape.
- **Token present, no policy given** to either. The report must contain the
  exact SKIP that says the token was not checked. The seventeen checks do not
  depend on the token, so `verdict` and `accept` can pass. Both then also print
  `NOTE trustee-ear token present, not checked: no EAR policy was given`; tell
  the user that the token was not checked, and never describe it as verified.
- **No token.** Only the exact absent-EAR SKIP is valid and EAR policy inputs
  are rejected.

The verifier ignores a policy when the evidence has no token, and its report
then passes. To require a checked token, give the policy to the helper too: it
rejects evidence without one. An incomplete policy is always rejected.
Python neither verifies an EAR signature nor performs appraisal; the pinned
verifier is the authority.

## Persistent-state contract

- State reads require strict bounded JSON, descriptor-anchored regular files,
  owner-only permissions and a private parent. Accepted writes use an exclusive
  private temporary file, completed writes and fsync followed by one atomic
  same-directory rename. Failed writes preserve the prior bytes and remove the
  temporary file.
- The newest 32 accepted nonces are retained. At capacity, only the oldest
  nonce entry rotates out. The separate maximum accepted registry and reference
  versions never rotate or decrease. Replay detection is therefore bounded to retained
  nonces; always generate a fresh nonce rather than intentionally recycling an
  evicted one.
- Bootstrap has no accepted entries except those it carries from a 0.2.0
  state. Missing state, retained-nonce replay, a registry or reference
  downgrade, malformed history/timestamps, and invalid or missing versions
  reject without deriving acceptance from a failed report.
- Capture files are individually exclusive, not an atomic multi-file
  generation. SIGKILL or power loss can leave a partial file set or temporary
  state artifact; no claim of atomic multi-file visibility is made. Do not
  reuse an interrupted capture as a verified result.

Version 0.2.0 replaces the former optional previous-nonce assertion and manual
verifier flag with bound inputs plus this mandatory accepted-state lifecycle.

Version 0.3.0 pins verifier `9f286f1`, requires fifteen checks and captures
the TLS leaf on the connection that fetched the evidence. The new checks are
`tls-key-custody`, `registry-signature` (now checked on the SNP path too),
`reference-anti-rollback`, `snp-guest-policy`, `snp-vmpl` and
`snp-tcb-minimum`. The pin also brings two verifier rules the helper does not
check itself: SNP release membership and keyset-bound v2 contexts (next
section). `verdict` and `accept` now also take the collected leaf and
manifest. State schema `kubetee.public-snp-state/3` adds a reference-version
floor, and entries that `accept` adds record `tls_leaf_sha256` and
`reference_version`. `init-state` no longer reads a registry. A 0.2.0 state is
rejected; carry it forward as procedure step 3 says.

Version 0.4.0 adds `config` (procedure step 7). The verifier pin, the lock,
the capture and the state schema are unchanged.

Version 0.5.0 pins verifier `ae5fdbc` and requires seventeen checks: the new
ones are `amd-signing-key` and `amd-revocation`. The verifier now fetches
AMD's certificate revocation list, so the verifier step makes a network
request (one, or two after a 429 from AMD) unless `--amd-crl` is passed. The pinned commit has its own
Cargo.lock and the package ships none. The capture and the state schema are
unchanged. The pinned verifier also has a `verify-backend` command, for the
Intel TDX evidence a backend returns with a request. This skill does not run
it: every step and the verdict here are about the gateway.

Version 0.5.1 reviewed the startup arguments that the gateway has since release
1.115.1-kubetee.1, so `config` can check that release and every later one that
starts with the same arguments. A capture of an earlier release, or of one with
other arguments, ends with `CONFIG NOT VERIFIED`. `config` also compares
the LiteLLM version of the image before its overlay number, which starts again
with a new LiteLLM version. The verifier pin, the capture and the state schema
are unchanged.

Version 0.5.2 pins verifier `9fea1c2`. `deployment-config` now compares the
InitData document that the evidence carries with HOST_DATA inside the signed
report, and the helper requires that exact line. The verifier pinned before
compared the document with `vm_config.host_data`, an unsigned copy in the same
evidence, so its PASS did not cover the text of that document; the launch
measurement and HOST_DATA were compared with the signed reference then too. A
report made by an earlier pinned verifier is refused: run the verifier again.
Evidence with an EAR token no longer needs a policy: without one the token is
reported as not checked. The seventeen checks, the capture and the state schema are
unchanged. The verifier also has a new `verify-headers` command, for evidence
in the response headers of a request; this skill does not run it. The
verifier's licence is now the PolyForm Shield License 1.0.0.

## What a complete PASS does and does not prove

At the pinned source's documented scope, PASS covers the AMD certificate chain
and report signature, by a VCEK; AMD's certificate revocation list for that
chain, signed by the AMD root key built into the verifier and current, which
lists neither the root nor the intermediate key; v2 quote binding of caller
nonce, measurement and keyset; the InitData document in the evidence, whose SHA-384 (first 32
bytes) is HOST_DATA of that signed report; signed SNP measurement/reference
and registry history, each with a verified Ed25519 signature and a version at
or above the saved floor; an active reference already valid at verification
time; active SNP `CHIP_ID` reference policy; a guest policy equal to the
signed one with debugging and a migration agent disabled; VMPL 0; reported,
committed, launch and current TCB versions each at or above the signed
minimum, with a VCEK whose TCB and hardware-ID extensions certify the reported
TCB's exact values; and possession by the quote-bound,
in-guest P-256 evidence key. It also compares the TLS leaf's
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

`CONFIG VERIFIED` shows that the gateway guest in this report was launched
with that InitData, and that its pinned startup accepts only that
config.yaml. The file is the configuration the gateway starts with. Settings
an operator stores in the gateway database at run time (models, keys, teams
and other database-backed settings) are not in it and are not covered. The
settings reader is deliberately narrow, not a YAML parser: a value in a form it
does not read is reported as differing, never as documented. A quoted, flow or
block node, an anchor, alias or tag, or a CR, NEL, U+2028/2029 or BOM anywhere
in the file makes every setting unreadable, because such a node can carry what
looks like a key line. The published
documents are fetched over validated HTTPS; their integrity comes from the
digests checked against the report, not from the transport.

It does not attest TDX controls, TDX/GPU/PCK/PIID identity, backend execution,
model weights, a particular prompt/completion, or future connections. The
revocation check covers AMD's root and intermediate keys only: the verifier
does not check whether the individual VCEK that signed the report is revoked.
What it checks for the VCEK is that its certificate chains to those keys and
that the reported TCB meets the signed minimum. This skill does not accept
VLEK-signed reports. At
this pin the verifier does not compare `family_id`, `image_id`, `guest_svn` or
`platform_info` (SMT, TSME and the other platform flags), and refuses
rather than judges a report with an FMC TCB component, for which the
reference has no minimum. Public
captures still contain stable terms and identifiers: never commit them, their
manifests, reports, measurements, CHIP_ID values, or live fixtures.

## References and limitations

- Original AMD contract: [SEV Secure Nested Paging Firmware ABI Specification](https://www.amd.com/content/dam/amd/en/documents/developer/56860.pdf).
- Timestamp grammar: [RFC 3339](https://www.rfc-editor.org/rfc/rfc3339.html); comparisons use instants and expire at `not_after <= now`.
- Concrete commands, all capture filenames, EAR flags and exact allowed output
  are in the runbook, and state recovery limits are in the runbook (step 10):
  how to recognize a wrong floor (for example one a forged registry set in
  0.2.0) and bootstrap again with verified floors, losing the accepted nonce
  history.
- The reference checks are strict: the `policy` object under `snp` must have
  exactly its six published keys and the `tcb` object under `snp` exactly its
  five, so if the signed document
  gains a key every client at this version fails until updated. A CDN edge
  still serving an older reference after a newer one was accepted gives a
  transient `reference-anti-rollback` FAIL; collect again rather than
  lowering the floor.
- The test suite is synthetic/offline only. It does not exercise public
  endpoints, build or execute the Rust verifier, check real evidence, or
  establish live service behavior. Cryptographic authentication remains the
  pinned verifier's responsibility; a structural PASS checks input shape and
  is not a signature check or an attestation badge.

## License

Required Notice: Copyright (c) 2026 KubeTEE AI LTD (https://kubetee.ai)

This package is licensed under the PolyForm Shield License 1.0.0:
<https://polyformproject.org/licenses/shield/1.0.0>.
