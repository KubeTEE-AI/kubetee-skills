# Compatibility and release status

This file distinguishes source compatibility from an actually published client artifact. Do not read an intended package name as evidence of Hub availability.

## Initial package matrix

| Package | Version | Runtime target | Source status | Hub publication | Client installation read-back |
|---|---|---|---|---|---|
| `kubetee-gateway-quickstart` | 0.1.0 | OpenAI-compatible KubeTEE client gateway | Released | On the production Skills Hub | Not performed |
| `kubetee-gateway-quickstart` | 0.1.1 | OpenAI-compatible KubeTEE client gateway | In development | Pending exact-digest approval | Not performed |
| `kubetee-model-discovery` | 0.1.0 | Client-scoped LiteLLM model list | Released | On the production Skills Hub | Not performed |
| `kubetee-model-discovery` | 0.1.1 | Client-scoped LiteLLM model list | In development | Pending exact-digest approval | Not performed |
| `kubetee-request-troubleshooting` | 0.1.0 | LiteLLM chat completion and streaming diagnostics | Released | On the production Skills Hub | Not performed |
| `kubetee-request-troubleshooting` | 0.1.1 | LiteLLM chat completion and streaming diagnostics | In development | Pending exact-digest approval | Not performed |
| `kubetee-attestation-verification` | 0.2.0 | `kubetee.attestation.v2` and the independent KubeTEE verifier | Released | On the production Skills Hub since 2026-11-30 | Not performed |
| `kubetee-attestation-verification` | 0.3.0 | `kubetee.attestation.v2` and the independent KubeTEE verifier | In development | Pending exact-digest approval | Not performed |
| `kubetee-video-generation` | 0.1.0 | OpenAI-style videos API (create, poll, download) | Released | On the production Skills Hub since 2026-12-11 | Not performed |
| `kubetee-video-generation` | 0.1.1 | OpenAI-style videos API (create, poll, download) | In development | Pending exact-digest approval | Not performed |
| `kubetee-image-generation` | 0.1.0 | OpenAI-style image generation and edit API | Released | On the production Skills Hub since 2026-12-11 | Not performed |
| `kubetee-image-generation` | 0.1.1 | OpenAI-style image generation and edit API | In development | Pending exact-digest approval | Not performed |
| `kubetee-decisions` | 0.1.0 | Decision routes `/v1/systemone` and `/v1/decisions` | Released | On the production Skills Hub since 2026-12-11 | Not performed |
| `kubetee-decisions` | 0.1.1 | Decision routes `/v1/systemone` and `/v1/decisions` | In development | Pending exact-digest approval | Not performed |

The four published versions were put on the production Skills Hub before this
file recorded publications, so their source commit, package SHA-256, Hub index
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
