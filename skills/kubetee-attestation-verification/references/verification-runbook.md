# Public AMD SEV-SNP verification runbook

Run from the `kubetee-attestation-verification` skill directory on POSIX.
Replace placeholder paths deliberately. Keep captures and state outside all Git
worktrees. Invoke each command separately through terminal and inspect its actual
exit code before continuing. No command needs a credential.

Version 0.2.0 removes `guard --previous-nonce` and the manually asserted
`verdict --no-tdx-guard-passed` flag. Bound-input `verdict` is report-only;
`init-state`, `state`, and `accept` implement the mandatory persistent workflow.
The helper source and synthetic tests never build or execute the Rust verifier.

Version 0.3.0 pins verifier `77bb4b5`, requires `tls-key-custody`, and has
`collect` read the TLS leaf from the connection that fetched the evidence.
The pin also admits SNP reports by signed release membership and requires
keyset-bound v2 contexts (step 8). `verdict` and `accept` take the collected
leaf and manifest, and `accept` records the leaf digest in state schema
`kubetee.public-snp-state/2`. A 0.2.0 state is rejected; carry it forward as
step 4 describes.

## 1. Obtain and build the reviewed source pin

There is no installer or prebuilt release in this contract.
The pinned upstream omits its dependency lockfile at commit
`77bb4b52c4c2595ed9c2191e4e4d31c2a07184b2`, so an untouched fresh clone cannot
use `--locked` by itself. This package supplies the exact dependency lock as
`references/verifier-Cargo.lock`.

The outer source commit and bundled dependency lock are distinct: the commit
selects the verifier source and manifests, while the lock fixes resolved crate
versions and checksums for those manifests. Verify the source HEAD first, then
copy this package's lock into that source root and independently verify the
copied bytes before building. Use a fresh clone at an absent `verifier-src`
path; stop rather than reusing a tree or overwriting an existing lockfile.

```sh
git clone https://github.com/KubeTEE-AI/kubetee-attestation-verifier.git verifier-src
```

```sh
git -C verifier-src checkout --detach 77bb4b52c4c2595ed9c2191e4e4d31c2a07184b2
```

```sh
test "$(git -C verifier-src rev-parse HEAD)" = "77bb4b52c4c2595ed9c2191e4e4d31c2a07184b2"
```

```sh
test ! -e verifier-src/Cargo.lock
```

```sh
cp -n references/verifier-Cargo.lock verifier-src/Cargo.lock
```

```sh
python3 -c 'import hashlib,pathlib,sys; actual=hashlib.sha256(pathlib.Path(sys.argv[1]).read_bytes()).hexdigest(); print(actual); sys.exit(actual != "9badc5ce0d907e8cf5615fef2bc5a22081a4a432af820ad255ff14f778cdc3d8")' verifier-src/Cargo.lock
```

```sh
rustc --version
```

```sh
cargo --version
```

```sh
${CC:-cc} --version
```

```sh
cmake --version
```

Run the build with terminal `workdir` set to `/caller/chosen/verifier-src`:

```sh
cargo build --release --locked
```

Require the HEAD check and no-existing-lock check to exit 0, and require the
`cp -n` no-clobber copy to exit 0. The advance absence check is required even
though `cp -n` never silently overwrites: implementations can skip an existing
destination without a failing status. Require the Python SHA-256 command to
print exactly
`9badc5ce0d907e8cf5615fef2bc5a22081a4a432af820ad255ff14f778cdc3d8`
and exit 0; Python 3 is already a prerequisite, so no platform-specific checksum
CLI is assumed. Never build if either identity check fails.

Require Rust/Cargo >=1.88 (the upstream manifest's minimum), a working C
compiler, CMake, crates.io dependency access, and build exit code 0. The
`reqwest`/`rustls` dependency path includes native `aws-lc-sys`; this is not a
full pure-Rust build. The `sev` feature `crypto_nossl` and `jsonwebtoken`
feature `rust_crypto` mean the build does not require an OpenSSL development
package. Cargo 1.97.1 generated the bundled lock with `cargo generate-lockfile`
from upstream manifests that are byte-identical at the pinned commit, and a
release build of the pinned commit with the exact lock was observed on
rustc/cargo 1.97.1; `references/verifier-build-provenance.json` records that
build provenance, not a portable binary hash or a live attestation result.

Omitting `--signing-key` later uses the source's built-in reference-signing-key
pin. Never add `--no-reference-signature` for acceptance. The protocol context
is AMD's [SEV-SNP Firmware ABI specification](https://www.amd.com/content/dam/amd/en/documents/developer/56860.pdf);
Python adds structural guards, not another attestation implementation.

## 2. Select caller-controlled locations

`RUN` must name an absent or empty directory outside source control. `STATE`
must name a file in an owner-private directory outside source control. Require
that parent directory to be owned by the operator and not group/world writable
(the helper enforces this), with no symlink in either selected path. `STATE`
initially does not exist. Keep these locations separate.

```sh
RUN="/caller/chosen/new-empty-capture-dir"
```

```sh
STATE="/caller/chosen/private-state-dir/audit-state.json"
```

Do not derive commands from evidence or execute capture contents.

## 3. Collect exact public bytes

Either let the helper generate one fresh 64-lowercase-hex nonce or supply one
independently generated by the caller. An explicitly empty nonce is invalid;
fresh generation occurs only when the option is omitted.

```sh
python3 scripts/attestation_audit.py collect "$RUN"
```

If the operator supplied a nonce, record it. Otherwise
record printed `NONCE`, and read the stored request nonce:

```sh
NONCE=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1], encoding="utf-8"))["nonce"])' "$RUN/request.json")
```

```sh
printf "%s\n" "$NONCE"
```

Collection performs exactly these public operations on a single 20-second total
monotonic deadline, not independent 20-second budgets:

- one validated TLS 1.3 connection to `llm.kubetee.ai:443` that sends
  `GET /v1/attestation?nonce=<64hex>` and also supplies the DER leaf the server
  presented on that same connection
- `https://kubetee.ai/.well-known/tee-measurements.json`
- `https://kubetee.ai/.well-known/tee-measurements-registry.json`

Name resolution, every connect attempt, the TLS handshake and every read draw
on that one budget. Each read waits at most the time that remains, so a server
that trickles bytes cannot stretch it.

The evidence and the leaf come from the same TLS connection because the
gateway can serve each connection from a different attested guest with its own
TLS key: a leaf from a separate connection can fail `tls-key-custody`. Never
replace `collect` with separate fetch and handshake commands.

Each JSON body is capped at 4 MiB and the DER leaf at 1 MiB. HTTPS uses normal
CA/hostname verification, requires TLS 1.3, forwards no Authorization, and
refuses redirects. Certificate, hostname, protocol, deadline and oversize
errors have no insecure fallback.

The helper parses each response itself, not with `http.client`. It requires
an HTTP/1.0 or HTTP/1.1 status 200 with at most 100 header fields in at most
64 KiB, and an identity body: no `Transfer-Encoding` and no `Content-Encoding`
other than `identity`. The body is framed either by exactly one
`Content-Length`, checked against the cap as soon as the header section ends,
or by the server's TLS close_notify. A body shorter than its `Content-Length`,
a connection that closes without close_notify before the body is complete, any
other status (redirects and 1xx included) and a malformed status line or
header field all fail with a fixed message; only a non-200 status code is
echoed.

The helper anchors the output directory with NOFOLLOW descriptors before any
network operation. It exclusively creates fixed files with mode 0600 and never
replaces existing bytes. It stores untouched response/DER bytes:

- `$RUN/evidence.json`
- `$RUN/reference.json`
- `$RUN/registry.json`
- `$RUN/tls_leaf.der`
- `$RUN/request.json`
- `$RUN/manifest.json`

`manifest.json` lists SHA-256 and size for every file except itself. Verify
those entries independently when needed; this detects later changes but
authenticates neither evidence nor references.

On any create/write/close error the helper removes only newly created capture
files, including a partial manifest, and removes a newly created output
directory only if still empty. These files do not become visible as an atomic
multi-file generation. SIGKILL or power loss can leave a partial file set and
bypass cleanup; never audit an interrupted set as though it were complete.

## 4. Bootstrap the operator floor once

First audit only, after selecting the registry and before any acceptance:

```sh
python3 scripts/attestation_audit.py init-state "$STATE" --registry "$RUN/registry.json"
```

Require exit 0. This records the registry's `version` as the operator-selected
floor and an empty accepted nonce history. It does **not** attest the registry,
accept the capture, consume the nonce, or prove a historical accepted audit.
Bootstrap never replaces existing state. All later audits reuse that state and
skip this step; `accept` fails when prior state is missing.

The state file must keep owner-only permissions (normally 0600) in its private
parent. It is strict duplicate-free JSON capped at 256 KiB. Treat it as audit
state, never as public signed registry evidence. Acceptance creates
`$STATE.lock` when absent, or reuses the safe existing sidecar without changing
its contents. The sidecar must be owner-owned, regular and mode 0600 in the
same private parent. A newly created one is empty. It is private transaction
bookkeeping, not a capture or acceptance evidence, and remains in place after
success or failure. Do not remove it while another acceptance might hold or
await its lock.

### Upgrading from 0.2.0

A 0.2.0 state (schema `kubetee.public-snp-state/1`) is rejected. Do not
bootstrap a fresh one in its place: its floor would come from whatever registry
is served at that moment, so a rollback to an older signed registry would go
undetected. Carry the old state forward instead, once, while no 0.2.0 `accept`
runs. Move it aside in the same private directory:

```sh
OLD_STATE="$STATE.0.2.0"
```

```sh
test ! -e "$OLD_STATE"
```

```sh
mv "$STATE" "$OLD_STATE"
```

Then bootstrap from it in place of the command above:

```sh
python3 scripts/attestation_audit.py init-state "$STATE" \
  --registry "$RUN/registry.json" \
  --previous-state "$OLD_STATE"
```

Require each of these commands to exit 0. The last one prints:

```text
STATE-INIT max_registry_version=<floor> accepted_entries=<count> previous_max_registry_version=<old floor> carried; bootstrap is not an accepted attestation
```

The helper reads the old state under the rules for state (a regular file with
owner-only permissions, normally 0600, in a private parent, reached without
symlinks, strict duplicate-free JSON), requires it to be valid 0.2.0 state
exactly as 0.2.0 checked it, and never modifies it. It refuses to replace an
existing `$STATE`. While it reads the old state and creates the new one, the
helper holds `$STATE.lock`, the lock that `accept` takes in 0.2.0 and in this
version: it waits while an `accept` holds that lock, and fails, creating no
state, if the lock is still held after 10 seconds. It fails, creating no state,
when the registry's `version` is below the old `max_registry_version`: the
registry served now is older than the floor the 0.2.0 state reached, so
investigate rather than bootstrap without `--previous-state`. Otherwise the new
floor is the larger of the two.

The old accepted entries, at most 32, are carried with `tls_leaf_sha256` null,
because 0.2.0 did not bind the leaf. They are carried so that `accept` keeps
refusing their nonces as replays, also in a new capture collected with
`--nonce`. They rotate out first.

Captures that 0.2.0 collected are refused by `verdict` and `accept` (steps 8
and 9) and must be collected again with this version.

## 5. Run the structure-only input guard

```sh
python3 scripts/attestation_audit.py guard "$RUN/evidence.json" \
  --reference "$RUN/reference.json" \
  --registry "$RUN/registry.json" \
  --expected-nonce "$NONCE"
```

Require `INPUT-GUARD PASS structure only; signatures and attestation are NOT
verified`. The guard rejects duplicate JSON keys, non-object references,
invalid/oversize/symlink inputs, mixed/v1 labels, wrong runtime/schema, nonce
mismatch, and recognized relay aliases even when null. It parses
`keyset.not_after` using uppercase `T`, `Z` or `+/-HH:MM`, optional legitimate
fractional seconds, an explicit timezone, and instant comparison. Expiry at
`not_after <= now` rejects. See [RFC 3339](https://www.rfc-editor.org/rfc/rfc3339.html).

The guard also derives whether `appraisal.ear_token` is present from these same
evidence bytes. Structural PASS does not verify a report, AMD chain, reference,
EAR, signature, model, output, or machine identity.

The verifier takes no caller nonce: it binds the envelope's own `nonce` into the
quote. `guard`, `verdict` and `accept` compare that nonce with yours, so never
skip them or pass a nonce other than the one in `$RUN/request.json`.

## 6. Read the mandatory registry floor

Every audit, including the first after bootstrap:

```sh
MIN_REVISION=$(python3 scripts/attestation_audit.py state "$STATE" --revision)
```

```sh
printf "%s\n" "$MIN_REVISION"
```

Every verifier command **must** contain `--min-revision "$MIN_REVISION"`.
After accepted audits this is the monotonically nondecreasing maximum accepted
registry revision. After the first bootstrap it is only the operator-selected
floor described above; do not mislabel that initial floor as an accepted capture.
A concurrent acceptance can advance the floor after this read. The final
`accept` therefore reloads and validates state again under its exclusive lock;
it rejects a newly stale registry revision rather than overwriting the winner.

The read-only state summary contains counts and floor values only, not source
evidence bodies, nonces, CHIP_ID values or model/service claims.

## 7. Verify offline and require actual verifier exit 0

Run the following as its own terminal call. Shell `noclobber` protects the new
report destination. The verifier reads the evidence's own AMD certificate
chain and the exact reference/registry/leaf files.

```sh
set -o noclobber; verifier-src/target/release/kubetee-attestation-verifier verify \
  --evidence "$RUN/evidence.json" \
  --kds=false \
  --reference "$RUN/reference.json" \
  --registry "$RUN/registry.json" \
  --tls-leaf "$RUN/tls_leaf.der" \
  --tls-domain llm.kubetee.ai \
  --min-revision "$MIN_REVISION" \
  > "$RUN/verdict.txt"
```

**Gate 1:** require this actual process's returned `exit_code` to be 0. Do not
mask it with `|| true`, infer it from stdout, or run verdict/accept after a
nonzero exit. A Python report parser cannot turn a failed verifier process into
a successful attestation.

If the evidence has no `appraisal.ear_token`, use that command unchanged. If
that field is present, first pin an Attestation Service JWKS independently and
select exact issuer/profile values. Require the bounded JWKS to be valid strict
JSON with a nonempty object `keys` list, and both strings to be nonempty. Supply
the same pins to the verifier:

```sh
set -o noclobber; verifier-src/target/release/kubetee-attestation-verifier verify \
  --evidence "$RUN/evidence.json" \
  --kds=false \
  --reference "$RUN/reference.json" \
  --registry "$RUN/registry.json" \
  --tls-leaf "$RUN/tls_leaf.der" \
  --tls-domain llm.kubetee.ai \
  --min-revision "$MIN_REVISION" \
  --ear-jwks /caller/pinned/as-jwks.json \
  --ear-issuer "$EAR_ISSUER" \
  --ear-profile "$EAR_PROFILE" \
  > "$RUN/verdict.txt"
```

Do not infer issuer/profile from the token or fetch trust anchors from an
unreviewed assertion. Only the pinned source's ES256 EAR path is in scope. Its
positive report line is exactly:

```text
PASS trustee-ear ES256 pinned-jwks issuer+profile+time+AR4SI submodules=N+SNP-chip-id+launch-measurement
```

where N is a positive decimal integer. This was read from the pinned source.
The helper recognizes that output and the presence of supplied pins; Python
does not validate JWK usability, verify the ES256 signature, or appraise the
EAR. The verifier is the authority for issuer/profile/time/AR4SI/submodule/SNP
CHIP_ID/launch-measurement checks.

For absent EAR, only exact `SKIP trustee-ear optional appraisal absent` is
valid and no EAR policy inputs are accepted. A present EAR requires the exact
positive line instead. Duplicate/malformed SKIPs, policy supplied for absent
EAR, or absent/mismatched evidence-versus-report EAR conditions reject.

**TLS-key custody.** With the pinned verifier, `--tls-leaf` makes
`tls-key-custody` required; an unreadable leaf path is an error (exit 2), not a
skipped check. A passing report contains exactly this line:

```text
PASS tls-key-custody the connection key is the quote-bound per-boot key
```

A `FAIL` or `UNPROVEN` `tls-key-custody` line means the connection's key was not
shown to be the attested key: treat the run as failed. Never add
`--allow-kbs-tls-key`; it reports such a key as `UNPROVEN` instead of failing,
and the helper rejects that report.

A custody PASS proves that the TLS connection that served the evidence and
`tls_leaf.der` terminated inside the attested guest that generated the key, so
the attestation cannot be replayed onto another connection. It does not prove
that no other valid certificate exists for the name: a client that checks only
WebPKI may accept a different key. The guarantee holds only for the connection
this run checked.

## 8. Bind report coverage to the exact inputs (report-only)

Only after Gate 1:

```sh
python3 scripts/attestation_audit.py verdict \
  --request "$RUN/request.json" \
  --evidence "$RUN/evidence.json" \
  --reference "$RUN/reference.json" \
  --registry "$RUN/registry.json" \
  --tls-leaf "$RUN/tls_leaf.der" \
  --manifest "$RUN/manifest.json" \
  --report "$RUN/verdict.txt"
```

For present EAR, append the same three values used by the verifier, with the
pinned JWKS path as the value of `--ear-jwks`:

```sh
--ear-jwks /caller/pinned/as-jwks.json --ear-issuer "$EAR_ISSUER" --ear-profile "$EAR_PROFILE"
```

Require `RESULT-COVERAGE PASS ... state unchanged`. Bounded evidence,
reference, registry, request and report inputs are each capped at 4 MiB.
`--tls-leaf` is `$RUN/tls_leaf.der`, and `--manifest` is the `manifest.json`
that `collect` wrote. Every bound file (request, evidence, reference, registry
and leaf) must match the exact size and SHA-256 that `collect` recorded in its
manifest. `verdict` and `accept` refuse a capture that version 0.2.0 collected,
because 0.2.0 read the leaf in a separate TLS handshake, not on the connection
that carried the evidence: they require the manifest schema
`kubetee.public-snp-capture/2` and exactly the four `request.json` fields that
this version's `collect` writes, with its `network` value. Collect such a
capture again with this version.
`verdict` and `accept` also require that leaf's public key to be the
quote-bound key in the evidence: the SHA-256 of its SubjectPublicKeyInfo must
equal both the SHA-256 of the key in the evidence's report-data statement
(`pkix_pubkey_b64url`, which the verifier checks against the quote) and the
keyset's `spki_sha256` for `llm.kubetee.ai`. The helper reads that key from
the leaf's DER structure and rejects a leaf it cannot read the key from. It
does not validate the certificate again: `collect` did that on the TLS
connection. The helper cannot see which leaf the verifier read,
so give the verifier that same `$RUN/tls_leaf.der`, as in step 7. The
manifest is local bookkeeping, not authentication: it ties the files of one
capture together.

The helper reruns the guard and requires one overall `VERDICT PASS`, no FAIL,
all ten checks below, exactly one evidence-matched EAR outcome, and one
guarded SNP-only registry SKIP:

- `protocol-label`
- `amd-chain`
- `request-binding`
- `deployment-config`
- `reference-signature`
- `reference-measurement`
- `snp-machine-identity`
- `registry-anti-rollback`
- `key-possession`
- `tls-key-custody`

The identity PASS must contain exact allowlisted CHIP_ID output; `UNPINNED`
legacy output is rejected. The `tls-key-custody` PASS must be the exact line
shown in step 7. `SKIP registry-match (no TDX backend relay in this
SNP envelope)` is admitted only because the same evidence passed the no-TDX
guard. The pinned source may additionally emit exact `PASS registry-signature
ed25519`. A passing report has one `keyset_digest sha256:<64hex>` line, and
the helper requires exactly one, equal to the evidence's
`bindings.keyset_digest`, so a report produced from evidence with a different
keyset is rejected. Unknown extra PASS checks, unknown statuses, duplicate
outcomes, or missing required checks fail.

`reference-measurement` has two pinned PASS shapes. A reference without a
signed `release_measurements` list must match its current tuple:

```text
PASS reference-measurement launch_measurement+host_data+report_version
```

With the list, the report's launch measurement and HOST_DATA must equal
exactly one signed entry, and staging and both generations of a production
rollout are entries. The line then names that entry's image:

```text
PASS reference-measurement signed release entry <image_ref> launch_measurement+host_data+report_version
```

So a PASS can come from any signed release entry, not only the current tuple.
The helper requires one of these two exact lines, with an `<image_ref>` in the
verifier's own grammar
(`ghcr.io/kubetee-ai/litellm-database:<tag>@sha256:<64 lowercase hex>`), but
does not check which release it names: compare `<image_ref>` with the release
you expect when that matters. At this pin `request-binding` also requires the
v2 statement context to be exactly
`llm.kubetee.ai/tls-possession/<keyset_digest>`, so evidence bound to any
other context fails.

An unavailable, malformed or signature-invalid registry is an evidence gap.
A valid signed registry with no matching active record is a rejection. Neither
condition may become acceptance by reporting `UNAVAILABLE`, absence, or SKIP.

## 9. Persist the accepted result

Run `accept` only after both actual verifier exit 0 and successful bound-input
verdict. It rechecks the same inputs and has no standalone assertion that
bypasses guard or EAR evidence:

```sh
python3 scripts/attestation_audit.py accept "$STATE" \
  --request "$RUN/request.json" \
  --evidence "$RUN/evidence.json" \
  --reference "$RUN/reference.json" \
  --registry "$RUN/registry.json" \
  --tls-leaf "$RUN/tls_leaf.der" \
  --manifest "$RUN/manifest.json" \
  --report "$RUN/verdict.txt"
```

For present EAR, append the identical three EAR policy arguments used in steps
7-8. On success the helper records accepted timestamp, request nonce, signed
registry version, and SHA-256 of exact request/evidence/reference/registry/
TLS leaf/report bytes (the leaf as `tls_leaf_sha256`). It stores no
model/output claim and requires no live machine ID beyond what the public
report already contained. There is no recording of private source evidence in
state output.

Acceptance rejects missing prior state, retained-nonce replay, registry
downgrade, malformed/non-object/duplicate-key state, invalid negative/u64
versions and malformed or backward timestamps. Report-only verdict operations
and failed acceptance never change state. State preserves at most the newest
32 accepted nonces; at capacity only the oldest nonce entry rotates out. The
maximum accepted registry floor is separate and never rotates or decreases.
This is a bounded replay cache, not permanent replay detection for every nonce
ever accepted.

On POSIX, `$STATE.lock` serializes the complete acceptance transaction using an
exclusive `flock` on a stable descriptor, including state reload, all input and
state validation, replay/floor/timestamp checks, and the atomic rename. The lock
wait has a 10-second local-filesystem bound; unsupported POSIX `flock`
capability, an unsafe sidecar, or timeout fails closed with a sanitized error.
One writer waits for another rather than committing a stale snapshot. After the
first writer releases the lock, the second reloads current state: a lower
revision or retained-nonce replay rejects, while a still-valid writer appends
without losing earlier committed history. The `accept` implementation performs
no network fetch or native verifier call while holding this lock.

State updates use an exclusive private temp file, complete write, file and
parent fsync, then one atomic same-directory rename for acceptance. Initial
bootstrap uses an atomic no-clobber hard-link commit because stdlib has no
portable rename-without-replace operation. Any checked failure before the
commit preserves exact previous bytes, releases the transaction lock, and
removes the temp file. Power loss or SIGKILL can bypass cleanup and directory
rename durability is not guaranteed; read and validate state after
interruption. Never treat a temp file or the lock sidecar as prior accepted
state.

Finally query the read-only summary and current floor:

```sh
python3 scripts/attestation_audit.py state "$STATE"
```

```sh
python3 scripts/attestation_audit.py state "$STATE" --revision
```

`ACCEPT` success covers only this bounded SNP evidence and the one TLS
connection that carried it. It does not establish full TDX/GPU/PCK coverage,
model/output authenticity, other or future connections, or secure deployment.
Do not commit live captures, reports, JWKS pins, measurements, identifiers or
state.
