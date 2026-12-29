# Public AMD SEV-SNP verification runbook

This audit verifies the gateway `llm.kubetee.ai`, not an individual model: no
step shows which model answered a request or that a given answer is authentic.

Run from the `kubetee-attestation-verification` skill directory on POSIX.
Replace placeholder paths deliberately. Keep the verifier source, captures and
state outside the installed skill directory and outside all Git worktrees: an
update of the skill replaces its directory and everything in it. Invoke each
command separately through your shell tool and inspect its actual exit code
before continuing. No command needs a credential. Git, Python 3.10+, Rust/Cargo,
a C compiler and CMake must be installed.

Each shell tool call starts a new shell, so a variable set in one call is empty in
the next. `$WORK`, `$RUN`, `$STATE`, `$OLD_STATE`, `$NONCE`, `$MIN_REVISION`,
`$MIN_REFERENCE_VERSION`, `$EAR_ISSUER` and `$EAR_PROFILE` below are
placeholders: write the literal path or value in place of each one in every
command. An empty `--min-revision ""` is an
argument error, not a zero floor.

Version 0.2.0 removes `guard --previous-nonce` and the manually asserted
`verdict --no-tdx-guard-passed` flag. Bound-input `verdict` is report-only;
`init-state`, `state`, and `accept` implement the mandatory persistent workflow.
The helper source and synthetic tests never build or execute the Rust verifier.

Version 0.3.0 pins verifier `9f286f1`, requires fifteen checks, and has
`collect` read the TLS leaf from the connection that fetched the evidence.
The pin admits SNP reports by signed release membership, requires keyset-bound
v2 contexts, always checks the registry's Ed25519 signature, compares the
report's guest policy, VMPL and reported TCB with the signed reference, and
enforces a floor for the reference's own `version` (step 8). `verdict` and
`accept` take the collected leaf and manifest. State schema
`kubetee.public-snp-state/3` records the leaf digest and the reference version
of each accepted entry, and keeps a reference-version floor next to the
registry floor. `init-state` reads no document. A 0.2.0 state is rejected;
carry it forward as step 4 describes. Schema `kubetee.public-snp-state/2` was
written only by an unreleased 0.3.0 candidate, whose `init-state` took the
registry floor from an unauthenticated registry: it is refused and not
migrated, so bootstrap a new state in its place.

Version 0.3.1 changes the instructions only; the helper, the verifier pin and
the bundled lock are those of 0.3.0. Commands are run with "your shell tool"
(no tool name is assumed), the verifier is cloned and built under `$WORK`
outside the installed skill directory, and step 7 starts with a command that
prints whether `appraisal.ear_token` is present.

Version 0.4.0 adds step 9b, `config`: it checks the published gateway
configuration against the HOST_DATA of the verified report and prints the
privacy settings read from it. Nothing else changes.

Version 0.5.0 pins verifier `ae5fdbc` and requires seventeen checks. The two
new ones are `amd-signing-key` and `amd-revocation`: the verifier fetches
AMD's certificate revocation list in step 7, so that step is no longer
offline unless you pass `--amd-crl`. The pinned commit carries its own
`Cargo.lock`, so the package no longer ships one: step 1 checks the SHA-256 of
the lock in the clone. The capture and the state schema are unchanged, and a
capture made with 0.3.0 or later is still accepted. The pinned verifier also
has a `verify-backend` command for backend evidence; no step of this runbook
runs it.

Version 0.5.2 pins verifier `9fea1c2`. `deployment-config` now compares the
InitData document in the evidence with HOST_DATA inside the signed report,
where the verifier pinned before used an unsigned copy, and step 8 requires
that exact line: a report made by an earlier pinned verifier is refused.
Evidence with an EAR token no longer needs an EAR policy (step 7). The seventeen checks, the
capture and the state schema are unchanged, and a capture made with 0.3.0 or
later is still accepted. No step runs the verifier's `verify-headers` command.

## 1. Obtain and build the reviewed source pin

There is no installer or prebuilt release in this contract.
The pinned commit carries its own `Cargo.lock`
(commit `9fea1c264d79be0d3d225a3b81b801b9b95214ba`), so the commit fixes both
the verifier source and the resolved crate versions and checksums. Nothing is
copied into the source tree. As a second check that does not depend on Git,
verify the SHA-256 of that lock before building.

`WORK` must name an existing directory that you chose outside the installed
skill directory, for example `/caller/chosen/kubetee-verifier-work`. Never clone
into the skill directory: the next update of the skill would delete the source
and the built verifier. Use a fresh clone at an absent `$WORK/verifier-src`
path; stop rather than reusing a tree.
The commands below still run from the skill directory, which is where
`references/` and `scripts/` are.

```sh
git clone https://github.com/KubeTEE-AI/kubetee-attestation-verifier.git "$WORK/verifier-src"
```

```sh
git -C "$WORK/verifier-src" checkout --detach 9fea1c264d79be0d3d225a3b81b801b9b95214ba
```

```sh
test "$(git -C "$WORK/verifier-src" rev-parse HEAD)" = "9fea1c264d79be0d3d225a3b81b801b9b95214ba"
```

```sh
test -f "$WORK/verifier-src/Cargo.lock"
```

```sh
python3 -c 'import hashlib,pathlib,sys; actual=hashlib.sha256(pathlib.Path(sys.argv[1]).read_bytes()).hexdigest(); print(actual); sys.exit(actual != "22d1b90b900453a4dd1df2250924b8d522bfaa658ed8ae8a9ef66618d7c29323")' "$WORK/verifier-src/Cargo.lock"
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

Run the build in the source directory. If your shell tool has a working-directory
setting, set it to the literal `$WORK/verifier-src` path and run:

```sh
cargo build --release --locked
```

Otherwise run `cd "$WORK/verifier-src" && cargo build --release --locked` as one
call, with the literal path.

Require the HEAD check and the lock-present check to exit 0. Require the
Python SHA-256 command to print exactly
`22d1b90b900453a4dd1df2250924b8d522bfaa658ed8ae8a9ef66618d7c29323`
and exit 0; Python 3 is already a prerequisite, so no platform-specific checksum
CLI is assumed. Never build if either identity check fails.

Require Rust/Cargo >=1.88 (the upstream manifest's minimum), a working C
compiler, CMake, crates.io dependency access, and build exit code 0. The
`reqwest`/`rustls` dependency path includes native `aws-lc-sys`; this is not a
full pure-Rust build. The `sev` feature `crypto_nossl` and `jsonwebtoken`
feature `rust_crypto` mean the build does not require an OpenSSL development
package. A release build of a fresh clone of the pinned commit with its own
lock (`--locked`) was observed on rustc/cargo 1.97.1; `references/verifier-build-provenance.json` records that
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
initially does not exist. Keep these locations separate. For example:

- `$RUN`: `/caller/chosen/new-empty-capture-dir`
- `$STATE`: `/caller/chosen/private-state-dir/audit-state.json`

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
python3 -c 'import json,sys; print(json.load(open(sys.argv[1], encoding="utf-8"))["nonce"])' "$RUN/request.json"
```

Use the printed 64-hex value as `$NONCE` in later commands.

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

## 4. Bootstrap the operator floors once

First audit only, before any acceptance:

```sh
python3 scripts/attestation_audit.py init-state "$STATE"
```

Require exit 0 and
`STATE-INIT max_registry_version=0 max_reference_version=0 accepted_entries=0; bootstrap is not an accepted attestation`.
This creates two floors and an empty accepted nonce history. It reads no
registry or reference: a served document is unauthenticated until the
verifier checks its signature, so `init-state` never records a version from
one. The first `accept` raises each floor to the registry and reference
version that the verifier authenticated. To start from floors you already
trust, for example from an earlier installation, add
`--min-revision <registry version>` and
`--min-reference-version <reference version>`. Bootstrap does **not** attest
anything, accept the capture, consume the nonce, or prove a historical
accepted audit. It never replaces existing state. All later audits reuse that
state and skip this step; `accept` fails when prior state is missing.

The state file must keep owner-only permissions (normally 0600) in its private
parent. It is strict duplicate-free JSON capped at 256 KiB. Treat it as audit
state, never as public signed registry evidence. `init-state` without
`--previous-state` takes no lock and creates no sidecar. `accept` and
`init-state --previous-state` take the lock first: their first run creates
`$STATE.lock` when absent, even when the command then fails (for example
`accept` before any `init-state`), or reuses the safe existing sidecar without
changing its contents. The sidecar must be owner-owned, regular and mode 0600 in the
same private parent. A newly created one is empty. It is private transaction
bookkeeping, not a capture or acceptance evidence, and remains in place after
success or failure. Do not remove it while another acceptance might hold or
await its lock.

### Upgrading from 0.2.0

A 0.2.0 state (schema `kubetee.public-snp-state/1`) is rejected. Do not
bootstrap a fresh one in its place: it would start from floor 0, so a rollback
to an older signed registry than the one 0.2.0 accepted would go undetected. Carry the old state forward instead, once, while no 0.2.0 `accept`
runs. Move it aside in the same private directory, as `$OLD_STATE`, the state
path with `.0.2.0` appended:

```sh
test ! -e "$OLD_STATE"
```

```sh
mv "$STATE" "$OLD_STATE"
```

Then bootstrap from it in place of the command above:

```sh
python3 scripts/attestation_audit.py init-state "$STATE" --previous-state "$OLD_STATE"
```

Require each of these commands to exit 0. The last one prints:

```text
STATE-INIT max_registry_version=<floor> max_reference_version=<reference floor> accepted_entries=<count> previous_max_registry_version=<old floor> carried; bootstrap is not an accepted attestation
```

The helper reads the old state under the rules for state (a regular file with
owner-only permissions, normally 0600, in a private parent, reached without
symlinks, strict duplicate-free JSON), requires it to be valid 0.2.0 state
exactly as 0.2.0 checked it, and never modifies it. It refuses to replace an
existing `$STATE`. While it reads the old state and creates the new one, the
helper holds `$STATE.lock`, the lock that `accept` takes in 0.2.0 and in this
version: it waits while an `accept` holds that lock, and fails, creating no
state, if the lock is still held after 10 seconds. It reads no registry. The
new registry floor is the old `max_registry_version`, or `--min-revision` when
that is larger. 0.2.0 kept no reference floor, so the new one is
`--min-reference-version` (default 0) until the first `accept` raises it.

The old accepted entries, at most 32, are carried with `tls_leaf_sha256` and
`reference_version` null, because 0.2.0 bound neither. They are carried so that `accept` keeps
refusing their nonces as replays, also in a new capture collected with
`--nonce`. They rotate out first.

Captures that 0.2.0 collected are refused by `verdict` and `accept` (steps 8
and 9) and must be collected again with this version.

0.2.0 did not check the registry signature on the SNP path, so its floor can
be one a forged registry set. `--previous-state` carries the floor unchanged.
If every later run fails as step 10 describes, recover there.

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
mismatch, and recognized relay aliases even when null. It also applies the
verifier's own platform rules to the same bytes, as defense in depth: the
reference must be schema `kubetee.tee-measurements/2` with status `active`, a
u64 `version` and a `not_before` that is not in the future. The report's guest
policy must equal the reference's `snp.policy.guest_policy`, with the debug
(bit 19) and migration-agent (bit 18) bits clear, and its VMPL must be 0. Each
SPL (bootloader, TEE, SNP, microcode) of each AMD-signed TCB version
(`reported_tcb`, `committed_tcb`, `launch_tcb` and `current_tcb`) must be at
least the reference's `snp.tcb` minimum, compared component by component: a
guest launched under older firmware and then updated fails on its
`launch_tcb`. A report with an FMC SPL is refused, because the reference has
no minimum for it. Its messages repeat no document content.

These checks are strict on purpose, and so are the verifier's. `snp.policy`
must have exactly its six published keys and `snp.tcb` exactly its five: if
the signed document gains a key, every client at this version fails until it
is updated. Do not loosen the check locally; report it. It parses
`keyset.not_after` using uppercase `T`, `Z` or `+/-HH:MM`, optional legitimate
fractional seconds, an explicit timezone, and instant comparison. Expiry at
`not_after <= now` rejects. See [RFC 3339](https://www.rfc-editor.org/rfc/rfc3339.html).

The guard also derives whether `appraisal.ear_token` is present from these same
evidence bytes. Structural PASS does not verify a report, AMD chain, reference,
EAR, signature, model, output, or machine identity.

The verifier takes no caller nonce: it binds the envelope's own `nonce` into the
quote. `guard`, `verdict` and `accept` compare that nonce with yours, so never
skip them or pass a nonce other than the one in `$RUN/request.json`.

## 6. Read the two mandatory floors

Every audit, including the first after bootstrap:

```sh
python3 scripts/attestation_audit.py state "$STATE" --revision
```

```sh
python3 scripts/attestation_audit.py state "$STATE" --reference-version
```

Each prints one integer. Every verifier command **must** contain
`--min-revision` with the first and `--min-reference-version` with the second,
written as literal numbers. After accepted audits these are the monotonically
nondecreasing maximum accepted registry revision and reference version. After
the first bootstrap they are only the operator floors described above (0 by
default); do not mislabel an initial floor as an accepted capture.
A concurrent acceptance can advance a floor after this read. The final
`accept` therefore reloads and validates state again under its exclusive lock;
it rejects a newly stale registry or reference version rather than overwriting
the winner.

The read-only state summary contains counts and floor values only, not source
evidence bodies, nonces, CHIP_ID values or model/service claims.

## 7. Run the verifier and require actual exit 0

**One network request, or two.** With the pinned verifier this step is not
offline. If AMD answers 429 Too Many Requests, the verifier waits the
`Retry-After` time (10 seconds when none is given, at most 30) and sends the
same request once more. A `Retry-After` longer than 30 seconds or not given
in seconds (for example an HTTP date) gets no retry, and that or a second
failure is a FAIL.
The verifier fetches AMD's certificate revocation list for the processor
product of the report from `https://kdsintf.amd.com/vcek/v1/<product>/crl`
(AMD's key distribution service, over TLS 1.2, the newest version that host
offers). The request names the product (for example `Genoa`) and nothing from
the capture. The verifier accepts the list only if it is signed by the AMD
root key built into the verifier and is current, and fails if it lists the
root or the intermediate key of the report's chain. A list that cannot be
fetched is a FAIL, never a skipped check.

To run this step with no network, obtain that list beforehand and add
`--amd-crl /caller/fetched/product.crl` to the command below. The verifier
checks the file the same way, so a wrong or stale file fails.

First find out whether the evidence carries an EAR token, because a token can
be checked only by the second command below. This prints `ear_token present` or
`ear_token absent`, by the same rule as the guard (the key `ear_token` inside an `appraisal` object):

```sh
python3 -c 'import json,sys; a=json.load(open(sys.argv[1],encoding="utf-8")).get("appraisal"); print("ear_token present" if isinstance(a,dict) and "ear_token" in a else "ear_token absent")' "$RUN/evidence.json"
```

Run the following as its own shell tool call. Shell `noclobber` protects the new
report destination. The verifier reads the evidence's own AMD certificate
chain (`--kds=false`: no certificate is fetched) and the exact
reference/registry/leaf files. Never add `--accept-signing-key`: without it
the verifier accepts a VCEK-signed report only, which is what the helper
requires.

```sh
set -o noclobber; "$WORK/verifier-src/target/release/kubetee-attestation-verifier" verify \
  --evidence "$RUN/evidence.json" \
  --kds=false \
  --reference "$RUN/reference.json" \
  --registry "$RUN/registry.json" \
  --tls-leaf "$RUN/tls_leaf.der" \
  --tls-domain llm.kubetee.ai \
  --min-revision "$MIN_REVISION" --min-reference-version "$MIN_REFERENCE_VERSION" \
  > "$RUN/verdict.txt"
```

**Gate 1:** require this actual process's returned `exit_code` to be 0. Do not
mask it with `|| true`, infer it from stdout, or run verdict/accept after a
nonzero exit. A Python report parser cannot turn a failed verifier process into
a successful attestation.

If the check above printed `ear_token absent`, use that command unchanged. If
it printed `ear_token present` and you have no policy for the token, use that
command unchanged too: the token is then not checked, and the report says so in
exactly this line:

```text
SKIP trustee-ear token present, not checked: no policy given
```

The seventeen checks of step 8 do not depend on the token, so the audit can
still pass. `verdict` and `accept` then also print this line; tell the user that
the token was not checked:

```text
NOTE trustee-ear token present, not checked: no EAR policy was given
```

To have the token checked,
first pin an Attestation Service JWKS independently and
select exact issuer/profile values. Require the bounded JWKS to be valid strict
JSON with a nonempty object `keys` list, and both strings to be nonempty. Supply
the same pins to the verifier:

```sh
set -o noclobber; "$WORK/verifier-src/target/release/kubetee-attestation-verifier" verify \
  --evidence "$RUN/evidence.json" \
  --kds=false \
  --reference "$RUN/reference.json" \
  --registry "$RUN/registry.json" \
  --tls-leaf "$RUN/tls_leaf.der" \
  --tls-domain llm.kubetee.ai \
  --min-revision "$MIN_REVISION" --min-reference-version "$MIN_REFERENCE_VERSION" \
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
positive line when you give the policy, and the exact not-checked line when you
give none. The verifier ignores a policy when the evidence has no token, and its
report then passes. To require a checked token, give the policy to the helper
too: it rejects evidence without one. Duplicate/malformed SKIPs, a policy given to the helper for absent EAR, or
absent/mismatched evidence-versus-report EAR conditions reject.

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

If you gave the verifier an EAR policy, append the same three values, with the
pinned JWKS path as the value of `--ear-jwks`; if not, append nothing:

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
all seventeen checks below, exactly one evidence-matched EAR outcome, and one
guarded SNP-only registry SKIP:

- `protocol-label`
- `amd-chain`
- `amd-signing-key`
- `amd-revocation`
- `request-binding`
- `deployment-config`
- `reference-signature`
- `reference-anti-rollback`
- `reference-measurement`
- `snp-machine-identity`
- `snp-guest-policy`
- `snp-vmpl`
- `snp-tcb-minimum`
- `registry-signature`
- `registry-anti-rollback`
- `key-possession`
- `tls-key-custody`

These lines must have the pinned verifier's exact shape, and the values they
name must be the captured documents' own:

```text
PASS amd-chain ark->ask->vcek + report-signature (<Milan, Genoa or Turin>, signing key VCEK)
PASS amd-revocation ARK-<product> CRL number <n> thisUpdate <time> nextUpdate <time>: ARK <serial> and ASK <serial> not revoked
PASS reference-signature ed25519
PASS reference-anti-rollback version <reference version> status active not_before <reference not_before> floor Some(<n>)
PASS snp-guest-policy 0x<report policy, 16 hex> equals the signed guest_policy; debug and migrate_ma disabled
PASS snp-vmpl 0 equals the signed vmpl
PASS snp-tcb-minimum reported_tcb bootloader=<b> tee=<t> snp=<s> microcode=<m> >= signed minimum bootloader=<b> tee=<t> snp=<s> microcode=<m>; committed_tcb, launch_tcb and current_tcb also meet it
PASS registry-signature ed25519
PASS registry-anti-rollback chain-links revision <registry version> transition <64 hex> floor Some(<n>)
```

The `amd-signing-key` line must be exactly:

```text
PASS amd-signing-key VCEK (accepted: VCEK)
```

The `deployment-config` line must be exactly:

```text
PASS deployment-config sha384(vm_config.initdata_toml)[..32] is HOST_DATA of the SNP report
```

It means that the InitData document in the evidence is the one the guest was
launched with. The verifier also refuses evidence whose own
`vm_config.host_data` differs from the report's.

The `amd-revocation` line must name the product of the `amd-chain` line, and
its `thisUpdate` to `nextUpdate` window must contain the time `verdict` or
`accept` runs, so a report made with a list that has since gone stale is
refused: run the verifier again. The list itself is not a captured file; the
verifier authenticated it, and the helper reads only this line.

The reference version and `not_before` must be `reference.json`'s, the
revision must be `registry.json`'s `version`, the policy and `reported_tcb`
values the evidence report's, and the minimum the reference's `snp.tcb`. These
are the versions `accept` records, so a version the verifier did not
authenticate is never persisted. A registry whose signature fails gives
`FAIL registry-signature` and `SKIP registry-anti-rollback
registry-unauthenticated`, which the helper rejects. With a reference whose
signature failed, the verifier says `unauthenticated reference` instead of
`signed` in the guest-policy, VMPL and TCB lines and in the release-entry
`PASS reference-measurement` line, and the helper rejects those lines too.

A floor is a floor: a CDN edge that still serves reference version N-1 after
you accepted version N gives `FAIL reference-anti-rollback: reference version
N-1 is below the verifier's accepted floor N`. That FAIL is transient. Do not
lower the floor: collect again later, until the edge serves the current
document.

The identity PASS must contain exact allowlisted CHIP_ID output; `UNPINNED`
legacy output is rejected. The `tls-key-custody` PASS must be the exact line
shown in step 7. `SKIP registry-match (no TDX backend relay in this
SNP envelope)` is admitted only because the same evidence passed the no-TDX
guard. A passing report has one `keyset_digest sha256:<64hex>` line, and
the helper requires exactly one, equal to the evidence's
`bindings.keyset_digest`, so a report produced from evidence with a different
keyset is rejected. Unknown extra PASS checks, unknown statuses, duplicate
outcomes, or missing required checks fail. An error names a check only when it
is one the pinned verifier prints: the report is not authenticated, so other
text from it is never repeated.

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

If you gave an EAR policy, append the identical three arguments used in steps
7-8. On success the helper records accepted timestamp, request nonce, signed
registry and reference versions, and SHA-256 of exact request/evidence/reference/registry/
TLS leaf/report bytes (the leaf as `tls_leaf_sha256`). The accepted timestamp
is the time `accept` runs (or its `--now`), not the capture time. `--now`
cannot backdate the revocation-list check: the list's `nextUpdate` must be
after both `--now` and the system clock. Nothing but
the evidence's `keyset.not_after` bounds a capture's age: `verdict` and
`accept` admit it while that instant is still in the future, so run them soon
after `collect`. It stores no
model/output claim and requires no live machine ID beyond what the public
report already contained. There is no recording of private source evidence in
state output.

Acceptance rejects missing prior state, retained-nonce replay, registry or
reference downgrade, malformed/non-object/duplicate-key state, invalid negative/u64
versions and malformed or backward timestamps. Report-only verdict operations
and failed acceptance never change state. State preserves at most the newest
32 accepted nonces; at capacity only the oldest nonce entry rotates out. The
maximum accepted registry and reference versions are separate and never
rotate or decrease.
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

Finally query the read-only summary and current floors:

```sh
python3 scripts/attestation_audit.py state "$STATE"
```

It prints
`STATE accepted_entries=<count> max_registry_version=<floor> max_reference_version=<floor>`.

`ACCEPT` success covers only this bounded SNP evidence and the one TLS
connection that carried it. It does not establish full TDX/GPU/PCK coverage,
model/output authenticity, other or future connections, or secure deployment.
The revocation check covers AMD's root and intermediate keys only: the
verifier does not check whether the individual VCEK that signed the report is
revoked. For the VCEK it checks that the certificate chains to those keys and
that the reported TCB meets the signed minimum. This skill does not accept
VLEK-signed reports. At this pin
the verifier does not compare `family_id`, `image_id`,
`guest_svn` or `platform_info` (SMT, TSME and the other platform flags), and
has no minimum for TCB components other than the four above;
`--kds=false` uses the AMD chain the evidence carries.
Do not commit live captures, reports, JWKS pins, measurements, identifiers or
state.

## 9b. Optional: read the verified gateway configuration

This step is optional. The audit's result is sections 7-9 of this runbook
(verifier exit 0, `verdict` and `accept`; procedure steps 5-6 in `SKILL.md`); this step adds a configuration check next to it and
never changes it. Run it only after verifier exit 0 (Gate 1) and a successful
`verdict`, with the same inputs (append the same EAR arguments when you gave an
EAR policy):

```sh
python3 scripts/attestation_audit.py config \
  --request "$RUN/request.json" \
  --evidence "$RUN/evidence.json" \
  --reference "$RUN/reference.json" \
  --registry "$RUN/registry.json" \
  --tls-leaf "$RUN/tls_leaf.der" \
  --manifest "$RUN/manifest.json" \
  --report "$RUN/verdict.txt"
```

`config` first reruns every check `verdict` makes and fetches nothing if one
fails. It then reads HOST_DATA from `evidence.snp.attestation_report.host_data`
(32 bytes, covered by the verifier's `amd-chain` report-signature check) and
GETs, over validated TLS 1.3 without redirects, each capped at 1 MiB and
sharing one 20-second deadline:

```
https://kubetee.ai/.well-known/tee-gateway-configs/<host_data>/initdata.toml
https://kubetee.ai/.well-known/tee-gateway-configs/<host_data>/config.yaml
```

The chain it checks:

| Step | Requirement |
|---|---|
| HOST_DATA | `sha384(initdata.toml)[:32]` equals the report HOST_DATA |
| InitData | the generated layout (`algorithm = "sha384"`, `version = "0.1.0"`, `[data]` with `role`, `aa.toml`, `cdh.toml`, `policy.rego`); role `litellm`; on Python 3.11+ `tomllib` must parse the same values |
| Agent policy | one `policy_data` block; exactly one `litellm` container; the rules (the text before `policy_data`) have a SHA-256 this version reviewed, and deny `CreateContainerRequest`, `ExecProcessRequest`, `CopyFileRequest` and `WriteStreamRequest` by default, with no `AllowRequestsFailingPolicy` or `SetPolicyRequest` default of `true`; `hostname_regex`, `pod_name_regex` and `initdata_env_regex` are anchored to their own variable names |
| Image | the container's pinned image is the `image_ref` the signed reference names for this HOST_DATA (its current tuple or one release entry) |
| Startup | the pinned argv is `python -I -S -c <script> --config /run/kubetee-confidential/config.yaml …` with no later `--config` or `-c` argument; the whole argv has a SHA-256 this version reviewed (over its compact JSON array, `json.dumps(args, separators=(",", ":"))`), and the script contains the lines that read `/etc/litellm/config.yaml`, exit unless its SHA-256 equals `KUBETEE_CONFIG_SHA256`, and write it to `/run/kubetee-confidential/config.yaml` |
| Config | `sha256(config.yaml)` equals the one `KUBETEE_CONFIG_SHA256` value pinned in the container's environment |
| Served copy | when present, `evidence.vm_config.initdata_toml` equals the published InitData byte for byte |

Output on a verified chain:

```
CONFIG-DIGEST attested HOST_DATA <64 hex> (from the AMD-signed SNP report the verifier passed)
CONFIG-DIGEST recomputed sha384(initdata.toml) <96 hex> (first 32 bytes match the attested HOST_DATA)
CONFIG-DIGEST pinned KUBETEE_CONFIG_SHA256 <64 hex> (from the litellm container's environment in the InitData agent policy)
CONFIG-DIGEST recomputed sha256(config.yaml) <64 hex> (matches the pinned digest)
CONFIG-CHAIN PASS image <image_ref> pinned by the InitData agent policy is the one the signed reference names
CONFIG-CHAIN PASS the litellm container's pinned startup refuses a config whose sha256 is not KUBETEE_CONFIG_SHA256 and serves only that file
CONFIG-CHAIN PASS startup argv sha256 <hex> and agent policy rules sha256 <hex> are ones this version reviewed
CONFIG-CHAIN PASS the evidence's vm_config.initdata_toml is the published one
PRIVACY as-documented <setting> = <value>: <meaning>
...
PRIVACY listed litellm_settings.callbacks = [...]: in-process callbacks the gateway loads; judge each name
PRIVACY not-in-config MCP tool-call arguments and results: the attested image (gateway release <LiteLLM version>-kubetee.<N>) removes them from usage rows in its privacy module, not through a config setting; this check reads the config only and does not show it
CONFIG VERIFIED; all 10 privacy settings as documented
```

The settings it reads, with the documented value:

| Setting | Documented | Meaning |
|---|---|---|
| `general_settings.store_prompts_in_spend_logs` | `false` | prompts and responses are not written to the spend logs |
| `litellm_settings.turn_off_message_logging` | `true` | message content is kept out of logging callbacks |
| `general_settings.disable_requester_ip_address_logging` | `true` | the caller's IP address is not logged |
| `litellm_settings.cache` | `false` | responses are not cached |
| `litellm_settings.log_raw_request_response` | `false` | raw provider requests and responses are not logged |
| `litellm_settings.json_logs_include_request` | `false` | JSON logs do not include the request |
| `litellm_settings.set_verbose` | `false` | verbose debug logging is off |
| `litellm_settings.success_callback` | `[]` | no external logging callback runs on success |
| `litellm_settings.failure_callback` | `[]` | no external logging callback runs on failure |
| `model_list` | `[]` | no model or provider credential is defined in the file |

MCP tool-call arguments and results: from gateway release `1.112.2-kubetee.27` the
image's privacy module removes them from usage rows and keeps the tool name,
server name, cost and session id; the config no longer excludes that metadata
as a whole. `config` reads the release from the tag of the attested image (the
one the signed reference names, pinned by digest). It compares the LiteLLM
version first and then the number after `kubetee.`, which starts again with a
new LiteLLM version. For `1.112.2-kubetee.27` and later
it prints a `PRIVACY not-in-config` line, never counted as a setting it read,
because a config check cannot verify code. For an earlier release, or a tag
that does not name its release in this plain form, it requires
`general_settings.spend_logs_metadata_fields.exclude` = `[mcp_tool_call_metadata]`
as an eleventh setting.

The four `CONFIG-DIGEST` lines are what to show the user: the attested
HOST_DATA, the InitData digest that matches it, the config digest the InitData
pins and the one recomputed from the published `config.yaml`. They are printed
only after every `verdict` check and every link of the chain passed; on any
failure nothing is printed on standard output, and the error names no digest.

Exit codes: 0, chain verified and every setting as documented; 3, chain
verified and a setting differs, is absent, or is in a form the reader does not
read (`PRIVACY DIFFERS` names it; tell the user); 2, `CONFIG NOT VERIFIED`:
the chain failed, a document is missing (for example a release whose
configuration was never published) or an input is unreadable. Exit 2 is never
a configuration pass, and no privacy setting is printed with it. It does not
turn a passed audit into a failed one: report the audit as passed and the
configuration as not verified. A common cause is a running gateway release
whose startup argv or policy rules this skill version has not reviewed (next
paragraph), and a real digest mismatch reports the same; on its own it is not, by itself, evidence of a problem, and not evidence
that the settings are as documented either.

Why reviewed digests: whether the pinned `KUBETEE_CONFIG_SHA256` is enforced
depends on what the startup argv and the policy rules do, which no
structural check can prove. Each skill version lists the digests it reviewed.
A gateway release that changes the argv or the rules is reported as
`CONFIG NOT VERIFIED` until a skill version that reviewed it is installed
(a change to any argument after the script counts too: the gateway CLI also
reads `-c` as `--config`);
read the script and rules in the published `initdata.toml` if you want to
judge them yourself.

The settings reader reads only plain scalars and block lists of plain names in
the layout the chart renders. A comment, tab, anchor, tag, quoted or flow key,
merge key, document marker or repeated key on the way to a setting makes that
setting unreadable, so it is reported as differing rather than as documented.
A quoted, flow or block node, an anchor, alias or tag, or a CR, NEL,
U+2028/U+2029 or BOM anywhere in the file makes every setting unreadable,
because such a node can carry text that looks like a key line.

`--documents <dir>` reads `initdata.toml` and `config.yaml` from a local
directory instead of fetching them, for example a copy kept with the capture.
The check is the same.

Scope: the file is the configuration the gateway starts with. Database-backed
settings (models, keys, teams and settings stored at run time) are outside it.
The audit covers the gateway guest in this report, not a model or an answer.

## 10. Recover a state whose floor is wrong

A floor can be wrong only when something other than a verified `accept`
raised it: a 0.2.0 state carried forward after 0.2.0 persisted a forged
registry version, or a floor an operator passed to `init-state` by mistake.
Recognize it:

- every verifier run against freshly collected genuine documents fails with
  `FAIL registry-anti-rollback: registry rejected: anti-rollback: served
  revision <N> is below the verifier's accepted floor <F>` (or the
  `reference-anti-rollback` equivalent), and
- `state "$STATE" --revision` (or `--reference-version`) prints that `<F>`,
  which is above any version the publisher has signed. A forged 0.2.0 floor
  is typically 18446744073709551615.

A transient CDN FAIL (step 8) looks similar but clears on a later capture;
this does not. Recover only after establishing the right floors yourself:

1. Collect a new capture (step 3) and run the verifier on it (step 7) with
   `--min-revision 0 --min-reference-version 0`. Require exit 0. Its
   signature-checked `PASS registry-anti-rollback ... revision <N>` and
   `PASS reference-anti-rollback version <M>` lines name the current signed
   versions. Compare them with a source you trust independently, for example
   an earlier accepted state of your own.
2. Move the wrong state aside in the same private directory, under a new name
   (check first that the new name does not exist), and keep it for your own
   records.
3. Bootstrap a new state with the floors you established:

```sh
python3 scripts/attestation_audit.py init-state "$STATE" --min-revision "$MIN_REVISION" --min-reference-version "$MIN_REFERENCE_VERSION"
```

Then continue from step 5 with a new capture. Recovery has a limit: the
accepted nonce history is lost. The new state does not refuse the old state's nonces as replays, so
never reuse a nonce, and keep letting `collect` generate fresh ones. The
`$STATE.lock` sidecar stays in place and is reused.
