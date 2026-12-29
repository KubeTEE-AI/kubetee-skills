# Compatibility and release status

This file distinguishes source compatibility from an actually published client artifact. Do not read an intended package name as evidence of Hub availability.

## Initial package matrix

| Package | Version | Runtime target | Source status | Hub publication | Client installation read-back |
|---|---|---|---|---|---|
| `kubetee-gateway-quickstart` | 0.1.0 | OpenAI-compatible KubeTEE client gateway | Released | Replaced on the production Skills Hub by 0.1.1 | Not performed |
| `kubetee-gateway-quickstart` | 0.1.1 | OpenAI-compatible KubeTEE client gateway | Released | Replaced on the production Skills Hub by 0.2.0 | Not performed |
| `kubetee-gateway-quickstart` | 0.2.0 | OpenAI-compatible KubeTEE client gateway | Released | Replaced on the production Skills Hub by 0.2.1 (its catalog sha256 was `ff0df5ccabd18022e4b4ad80d29ec69600bd54146b67b91c9b32bc6a0f95716f`, source `1b7ea4f`) | Not performed |
| `kubetee-gateway-quickstart` | 0.2.1 | OpenAI-compatible KubeTEE client gateway | Released (PolyForm Shield) | On the production Skills Hub since 2026-12-19 (catalog sha256 `d048f2cb442500e3ff8b6f700864a3b68832e25bcb8afd5ab6124882091e486a`, source `c1f9392`) | Not performed |
| `kubetee-model-discovery` | 0.1.0 | Client-scoped LiteLLM model list | Released | Replaced on the production Skills Hub by 0.1.1 | Not performed |
| `kubetee-model-discovery` | 0.1.1 | Client-scoped LiteLLM model list | Released | Replaced on the production Skills Hub by 0.2.0 | Not performed |
| `kubetee-model-discovery` | 0.2.0 | Client-scoped LiteLLM model list | Released | Replaced on the production Skills Hub by 0.2.1 (its catalog sha256 was `4bc86b0cf7d0f5966a5331020e4401b87549a49ae7a9f3a70664e202b094056a`, source `1b7ea4f`) | Not performed |
| `kubetee-model-discovery` | 0.2.1 | Client-scoped LiteLLM model list | Released (PolyForm Shield) | Replaced on the production Skills Hub by 0.2.2 (was there since 2026-12-19; its catalog sha256 was `80ea957eba8fd22797248339c06931668795b5fe7ff5828c4123225f99935117`, source `c1f9392`) | Not performed |
| `kubetee-model-discovery` | 0.2.2 | Client-scoped LiteLLM model list | Released (PolyForm Shield; auto routing, TEE wording, modes and routes) | On the production Skills Hub since 2026-12-28 (catalog sha256 `d372e969136b07d6e45ed832a6736ca83df18dcb0a8bbf00106512042e80b975`, source `901bf3a`) | Not performed |
| `kubetee-request-troubleshooting` | 0.1.0 | LiteLLM chat completion and streaming diagnostics | Released | Replaced on the production Skills Hub by 0.1.1 | Not performed |
| `kubetee-request-troubleshooting` | 0.1.1 | LiteLLM chat completion and streaming diagnostics | Released | Replaced on the production Skills Hub by 0.2.0 | Not performed |
| `kubetee-request-troubleshooting` | 0.2.0 | LiteLLM chat completion and streaming diagnostics | Released | Replaced on the production Skills Hub by 0.2.1 (its catalog sha256 was `0d86510dfead0359a29e83e728f1192ce30f064529e8051b44644f9e6fb06f0b`, source `1b7ea4f`) | Not performed |
| `kubetee-request-troubleshooting` | 0.2.1 | LiteLLM chat completion and streaming diagnostics | Released (PolyForm Shield) | On the production Skills Hub since 2026-12-19 (catalog sha256 `99fc20842d911a9f9b13c1fdc13f300f5c8c1f42812f944978a0d46cab9c76b3`, source `c1f9392`) | Not performed |
| `kubetee-attestation-verification` | 0.2.0 | `kubetee.attestation.v2` and the independent KubeTEE verifier | Released | Replaced on the production Skills Hub by 0.3.0 (was there since 2026-11-30) | Not performed |
| `kubetee-attestation-verification` | 0.3.0 | `kubetee.attestation.v2` and the independent KubeTEE verifier | Released | Replaced on the production Skills Hub by 0.3.1 | Not performed |
| `kubetee-attestation-verification` | 0.3.1 | `kubetee.attestation.v2` and the independent KubeTEE verifier | Released | Replaced on the production Skills Hub by 0.4.0 (its catalog sha256 was `6a654f758eb7a450ef59e1e245c4c66a04807ba4eadfa65565fa6ccc8a3a8b80`, source `1b7ea4f`) | Not performed |
| `kubetee-attestation-verification` | 0.4.0 | `kubetee.attestation.v2`, the independent KubeTEE verifier and the published gateway configuration | Released | Replaced on the production Skills Hub by 0.5.0 (was there since 2026-12-14; its catalog sha256 was `b6ce46e85a6fe7b3ea811aac973915977a337deef641660426448897af6c7e32`, source `e09f3b2`) | Not performed |
| `kubetee-attestation-verification` | 0.5.0 | `kubetee.attestation.v2`, the independent KubeTEE verifier at `ae5fdbc` (AMD revocation list) and, as an optional step, the published gateway configuration | Released (PolyForm Shield) | Replaced on the production Skills Hub by 0.5.1 (was there since 2026-12-19; its catalog sha256 was `9e95f88beea805a222d537cd8cef8917aa0ec2e4c3742a061613bbb4c7390d11`, source `c1f9392`) | Not performed |
| `kubetee-attestation-verification` | 0.5.1 | `kubetee.attestation.v2`, the independent KubeTEE verifier at `ae5fdbc` (AMD revocation list) and, as an optional step, the published gateway configuration | Released (PolyForm Shield; `config` reviewed for the startup arguments since gateway release `1.115.1-kubetee.1`) | On the production Skills Hub since 2026-12-28 (catalog sha256 `8757012cd03296b90c49ffbd488bd21dd90ec0c9963c800ab61de0f1d762713b`, source `8896a21`) | Not performed |
| `kubetee-attestation-verification` | 0.5.2 | `kubetee.attestation.v2`, the independent KubeTEE verifier at `9fea1c2` and, as an optional step, the published gateway configuration | Source only (current verifier) | Not submitted | Not performed |
| `kubetee-video-generation` | 0.1.0 | OpenAI-style videos API (create, poll, download) | Released | Replaced on the production Skills Hub by 0.1.2 (was there since 2026-12-11) | Not performed |
| `kubetee-video-generation` | 0.1.1 | OpenAI-style videos API (create, poll, download) | Superseded by 0.1.2 | Not published | Not performed |
| `kubetee-video-generation` | 0.1.2 | OpenAI-style videos API (create, poll, download) | Released | Replaced on the production Skills Hub by 0.1.3 (its catalog sha256 was `89ec7500b6404872764d317410cf0dfadc0af01c9b770b37a4ac0a037840d8e0`, source `1b7ea4f`) | Not performed |
| `kubetee-video-generation` | 0.1.3 | OpenAI-style videos API (create, poll, download) | Released (PolyForm Shield) | On the production Skills Hub since 2026-12-19 (catalog sha256 `22793663218d7023f09b78c65de608b6c1caae89f93b18cb3de7214e6b864189`, source `c1f9392`) | Not performed |
| `kubetee-image-generation` | 0.1.0 | OpenAI-style image generation and edit API | Released | Replaced on the production Skills Hub by 0.1.2 (was there since 2026-12-11) | Not performed |
| `kubetee-image-generation` | 0.1.1 | OpenAI-style image generation and edit API | Superseded by 0.1.2 | Not published | Not performed |
| `kubetee-image-generation` | 0.1.2 | OpenAI-style image generation and edit API | Released | Replaced on the production Skills Hub by 0.1.3 (its catalog sha256 was `8e4e9bf14c1dc96c518e69f44aca7f374f9877b73d0dfa6d68dc25fe184c270f`, source `1b7ea4f`) | Not performed |
| `kubetee-image-generation` | 0.1.3 | OpenAI-style image generation and edit API | Released (PolyForm Shield) | Replaced on the production Skills Hub by 0.1.4 (was there since 2026-12-19; its catalog sha256 was `cf5c70d497498dcbc849db6cad44588beda81ace0905c1668038cf593444822b`, source `c1f9392`) | Not performed |
| `kubetee-image-generation` | 0.1.4 | OpenAI-style image generation and edit API | Released (PolyForm Shield; several listed models) | On the production Skills Hub since 2026-12-28 (catalog sha256 `64168e7633f96148f09d25d8316a521baf8385bf40ced028d0c113c48b11dbb6`, source `901bf3a`) | Not performed |
| `kubetee-decisions` | 0.1.0 | Decision routes `/v1/systemone` and `/v1/decisions` | Released | Replaced on the production Skills Hub by 0.1.2 (was there since 2026-12-11) | Not performed |
| `kubetee-decisions` | 0.1.1 | Decision routes `/v1/systemone` and `/v1/decisions` | Superseded by 0.1.2 | Not published | Not performed |
| `kubetee-decisions` | 0.1.2 | Decision routes `/v1/systemone` and `/v1/decisions` | Released | Replaced on the production Skills Hub by 0.1.3 (its catalog sha256 was `f2ee86c1e1e366f80e48a1589f3de0d8eedbdfc409396ef7dff9a6e69530cffe`, source `1b7ea4f`) | Not performed |
| `kubetee-decisions` | 0.1.3 | Decision routes `/v1/systemone` and `/v1/decisions` | Released (PolyForm Shield) | Replaced on the production Skills Hub by 0.1.4 (was there since 2026-12-19; its catalog sha256 was `e2062ad3bee97ffd513a88061952251e8c2681dc0963d693dec8ebc8db953b00`, source `c1f9392`) | Not performed |
| `kubetee-decisions` | 0.1.4 | Decision routes `/v1/systemone` and `/v1/decisions` | Released (PolyForm Shield; several listed models) | On the production Skills Hub since 2026-12-28 (catalog sha256 `a3d9caee10b3e0fdf1d1fc1852d5803c208756d6f8d95e36d7d8da84981f2a70`, source `901bf3a`) | Not performed |

The first four published versions (`kubetee-gateway-quickstart`,
`kubetee-model-discovery` and `kubetee-request-troubleshooting` 0.1.0, and
`kubetee-attestation-verification` 0.2.0) were put on the production Skills Hub
before this file recorded publications, so their source commit, package SHA-256, Hub index
revision and scanner report are not listed here. Published 0.2.0 has the two
majors that 0.3.0 fixes: on the SNP path its verifier pin does not check the
registry signature, and it compares neither the guest policy, VMPL nor TCB.

The three 0.1.1 versions change only `metadata.version`. The Hub sets a
skill's scan-passed flag only when a new version is approved, so each of the
three 0.1.0 skills needs a new version in the same release as attestation
0.3.0.

The three generation and decision packages are tested offline with synthetic
responses only. Their 0.1.0 versions were built from `main` commit
`5d4115a06179e02eb77921a3af36e4e43625eb2e`. The 0.1.1 versions fix findings of an
independent review of 0.1.0: a rejected status request for a video ID is no
longer reported as a charged failed job unless the reply is the job's own
error; image output names are checked before the billable request; a streamed
decision request is refused; input files must be regular files whose content
matches their image type; and the three packages declare the same file
permissions, because they carry the same client.

## Changes after the end-to-end test of 2026-12-11

A tester followed each of the seven `SKILL.md` files with a customer key. The
gateway packages 0.1.1 and attestation 0.3.0 are marked released because the
Hub's public skill list named those versions on that day. The versions below
fix what the test found.

Gateway packages 0.2.0 (`kubetee-gateway-quickstart`, `kubetee-model-discovery`,
`kubetee-request-troubleshooting`; one shared client):

- The synthetic probe is capped at 512 tokens, not 20, and takes
  `--max-tokens N` (1 to 2048). With 20 tokens a reasoning model spent the whole
  cap on reasoning and returned no answer. The result says so with
  `cap_reached_before_answer`.
- `stream` reads what each arrival delivers. Before, it waited for a full read
  buffer, so a short stream always counted as one burst and was reported
  `INCONCLUSIVE`. The result also carries `finish_reason`. Reasoning deltas
  count as streamed output, as they did before.
- `models --details` adds, for each ID of the key, the mode, token window and
  per-token prices that the public catalog publishes, read without the key.
  Plain `models` still prints IDs only, and the document no longer says
  otherwise.
- `catalog` prints the same fields for every published model. It needs no
  key and sends none.
- The stream probe ends after 300 seconds overall and prints at most 64
  entries of each time list.
- The troubleshooting table says that an unknown model name answers 400 and a
  blocked or out-of-scope model 403; 404 is a wrong route or resource ID.

Attestation 0.3.1 changes instructions only (same helper, verifier pin and
lock): commands run with "your shell tool" in place of a tool name, Git is a
listed prerequisite, the verifier is cloned and built in a work directory
outside the installed skill, the runbook gives the command that prints whether
`appraisal.ear_token` is present, and the document states that the audit
covers the gateway and not an individual model.

Attestation 0.4.0 adds `config`: after a verified report, it checks the gateway
configuration published on kubetee.ai against the report's HOST_DATA through
the InitData agent policy, prints the attested HOST_DATA and the config
digests it recomputed, then the privacy settings read from that config. It
fails closed: a missing document or any mismatch is `CONFIG NOT VERIFIED`. The
verifier pin, the lock, the capture and the state schema are unchanged.

Attestation 0.5.0 moves the verifier pin to `ae5fdbc`. The verifier now checks
AMD's certificate revocation list for the root and intermediate keys and
prints which AMD key signed the report, so the helper requires seventeen
checks: `amd-signing-key` and `amd-revocation` are new, and the `amd-chain`
line names the processor product. The verifier fetches the list from
`kdsintf.amd.com`, the audit run's one destination outside KubeTEE (building
the verifier also fetches its source from github.com and its crates from
crates.io): one request, or two when AMD answers 429 and the verifier
retries once after `Retry-After`; `--amd-crl` takes a file for a run with no network. The
helper requires the list's validity window to contain the time it runs. Only
VCEK-signed reports are accepted. The pinned commit has its own `Cargo.lock`,
so the package ships none and the runbook checks the lock's SHA-256 in the
clone. The capture and the state schema are unchanged. 0.4.0 was on
the production Skills Hub from 2026-12-14; 0.5.0 replaced it on 2026-12-19.

Generation and decision packages 0.1.2 (0.1.1 was not published):

- Images returned beyond the requested count are not written, and
  `extra_images_skipped` reports their number.
- A decision request with a key outside the documented ones is refused before
  sending.
- The decisions document describes `score` as the number returned, which can
  be a fraction, and says that `confidence` and `legend` are passed through
  with no confirmed meaning.
- The video document says that, through the command line, a job rejected after
  acceptance shows as a request error on the status check.

Still in 0.1.2 (nothing was released in between), the generation and decision
packages no longer carry a model ID. One keyless read of the public price list
gives the model and its price: the one public model of the command's kind is
used, none is an error that names the list, several are listed and the user
chooses with `--model`. A billable command needs `--approved-model` with the
ID the price step printed, or the user's own `--model`, so a request is never
sent with a model the user was not shown. A gateway model rename therefore
needs no new package. No package, and neither shared client, names a model, a
vendor or a product; a test enforces it. (Since model discovery 0.2.2 the
test allows one name in one document: see below.)

A live test of the unreleased versions found two more defects, fixed without
a version change:

- The stream verdict counted chunks read, so a short answer delivered in one
  instant was called `STREAMING`. The verdict now rests on delta arrival
  times, counted from the moment the request is sent: `STREAMING` needs at
  least 8 deltas at 4 or more distinct times spread over at least 0.3
  seconds; `BUFFERED` is at least 8 deltas within 0.05 seconds after a wait
  of at least 1 second; anything else is `INCONCLUSIVE`. The stream probe
  asks for a longer answer so that there is something to measure, and the
  output reports the measured spread.
- The generation documents said a model with no price in the list could be
  submitted after the user accepted an unknown cost. The client refuses that,
  as intended; the documents now say so. `--approve-unpublished-price`
  applies only to a listed video model with no single per-second price.

## Release of 2026-12-19: all seven skills, PolyForm Shield

The public Hub catalog lists all seven versions of this release, read on
2026-12-23. The ZIPs built from `c1f9392` are the release's ZIPs, byte for byte.

Owner decision of 2026-12-19: KubeTEE's own code moves to the PolyForm Shield
License 1.0.0 (licensor KubeTEE AI LTD), and all seven skills ship in one
release. Every package's bytes changed, so each needed a version above the one
on the Hub:

| Package | On the Hub before | Released | What changed in the package |
|---|---|---|---|
| `kubetee-gateway-quickstart` | 0.2.0 | 0.2.1 | Licence |
| `kubetee-model-discovery` | 0.2.0 | 0.2.1 | Licence |
| `kubetee-request-troubleshooting` | 0.2.0 | 0.2.1 | Licence |
| `kubetee-video-generation` | 0.1.2 | 0.1.3 | Licence |
| `kubetee-image-generation` | 0.1.2 | 0.1.3 | Licence |
| `kubetee-decisions` | 0.1.2 | 0.1.3 | Licence |
| `kubetee-attestation-verification` | 0.4.0 | 0.5.0 | Licence, verifier pin `ae5fdbc` and the items below |

Licence, in every package: `license: PolyForm-Shield-1.0.0` in place of `MIT`,
and a closing section with the licensor's `Required Notice:` line and the URL
of the licence terms, because a package reaches clients without the
repository's `LICENSE` file. No helper or instruction changes otherwise.

Attestation 0.5.0, besides the verifier pin described above:

- `--now` can no longer backdate the revocation-list check: the list's
  `nextUpdate` must be after both the comparison time and the system clock.
- The `config` step (step 7, added in 0.4.0) is optional. The required result
  is the hardware audit, steps 1-6. `CONFIG NOT VERIFIED` is reported next to
  a passed audit and does not turn it into a failed run. It usually means that
  the running gateway release has startup arguments or policy rules this skill
  version has not reviewed; that is not by itself evidence of a problem.
- Wording: the gateway "runs in a TEE"; the revocation paragraph says what the
  verifier checks for the VCEK (chain and TCB minimum) and that it does not
  check the VCEK's own revocation.

## Model discovery 0.2.2: auto routing

Instructions only; the helper is unchanged. The document describes
`kubetee/auto-tee`, the gateway's auto-routing name, as an option for a user who
does not want to pick a model: offered only when the key's own list has it,
charged at the price of the model that answers, with the chosen tier in the
response header `x-litellm-complexity-router-tier`.

The rule that no package names a model, a vendor or a product stays. The test
allows this one name, in this one document, because it is the gateway's own
name and not a model. The models behind it are not named in the package: it
points to <https://kubetee.ai/models>, so a change of that set needs no new
package.

## Source changes of 2026-12-23: TEE wording, modes, several models of a kind

Instructions only; no helper changed. On the Hub since 2026-12-28.

- Model discovery, still 0.2.2 (not submitted before): an ID that ends in
  `-tee` names a model that runs in a TEE, and nothing is claimed for any other
  ID. A table says which request each `mode` takes: an embedding model such as
  `qwen/qwen3-embedding-8b-tee` takes `/v1/embeddings`, and a decision model
  such as `jaredpalmer/kev-4b-tee` takes `/v1/decisions` or `/v1/systemone`,
  never a chat request.
- Decisions 0.1.4 and image generation 0.1.4: the public price list now has two
  decision models and two image models, so the documents no longer say that it
  has one. They say to pass the user's choice as `--model ID`. Versions 0.1.3
  and earlier stop with a message that says the same, and send nothing.
- Video generation stays at 0.1.3: the list has one video model.

The packages still name no model; the two names above are in this file only.

## Source changes of 2026-12-28: corrections after a check against production

On the Hub since 2026-12-28.

- Attestation 0.5.1 reviewed the startup arguments that the gateway has since
  release `1.115.1-kubetee.1`. With 0.5.0 the optional `config` step ends with
  `CONFIG NOT VERIFIED` on that release and later; the hardware audit, steps
  1-6, passes with both. The digest of the earlier startup arguments is
  dropped, because the production gateway no longer runs it. The helper also
  compares the LiteLLM version of the image before its overlay number, which
  starts again with a new LiteLLM version. One broken sentence in the runbook
  is repaired.
- Decisions, instructions only, still 0.1.4 (not submitted before): not every
  model reports `coverage`, on either route. The document said to use
  `systemone` for a very long text; it now says that `null` means unknown.

## Attestation 0.5.2: the current verifier

Not on the Hub yet.

- The verifier pin moves from `ae5fdbc` to `9fea1c2`, with its own
  `Cargo.lock`. The verifier's licence is now the PolyForm Shield License
  1.0.0.
- `deployment-config` compares the InitData document in the evidence with
  HOST_DATA inside the signed report. The verifier pinned before compared it
  with an unsigned copy in the same evidence. The text of the line changed, and
  the helper requires the new text exactly, so a report made by an earlier
  pinned verifier is refused. A saved capture is still accepted once the new
  verifier has run on it.
- Evidence with an EAR token no longer needs an EAR policy. Without one the
  verifier prints that the token was not checked, and the helper accepts that
  one line only for evidence that carries a token and only when no policy was
  given. `verdict` and `accept` then print a `NOTE` line that says so. With a
  policy the positive line is required, as before.
- `protocol-label`, `request-binding` and `key-possession` now need the
  verifier's exact text. Before, the helper checked only their names.
- The seventeen required checks, the capture and the state schema are
  unchanged.

## Client support boundaries

All packages are designed to expose the open Agent Skills package shape: root `SKILL.md`, YAML frontmatter, and optional accompanying files. Support for invoking a skill is not implied by support for downloading it.

| Consumer | What must be proved before a supported claim |
|---|---|
| Claude Code / Cursor / other `skills`-CLI clients | Public discovery or source selection, install of the exact approved package, archive digest/member inspection, correct destination, documented removal |
| Direct LiteLLM invocation | Exact skill ID, target provider, mapped tools/injected instructions, mocked protocol shape, then an explicitly authorized real small request |
| Hermes | A working path through the current Hermes Agent Skills installer. Curl, ZIP inspection, or success in another agent is not a substitute |

No publication, production credential use, billable model completion, live gateway mutation, or client-system installation has been performed merely by adding source files.

## Evidence update policy

At publication, this file records the source commit, package SHA-256, Hub URL/index revision, independent scanner report, and the selected client's actual test result. It also records unsupported or untested lanes and known service/version boundaries. Revocation is reported separately from the fact of installed-copy removal.
