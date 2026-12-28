# KubeTEE Skills

Original, client-facing Agent Skills for using KubeTEE inference services. A model whose name ends in `-tee` runs in a TEE; no such claim is made for the others. This repository supplies package sources and reproducible validation, not authority to run arbitrary code or access gateway administration.

## Initial workflows

| Workflow | Intended client job |
|---|---|
| `kubetee-gateway-quickstart` | Configure a client-scoped gateway credential, discover a served model, and make a first verified completion |
| `kubetee-model-discovery` | Enumerate the models available to a specific client key and choose using current evidence |
| `kubetee-request-troubleshooting` | Diagnose authentication, routing, response, timeout, and streaming failures without exposing credentials |
| `kubetee-attestation-verification` | Collect current public evidence and independently verify KubeTEE's `kubetee.attestation.v2` contract |
| `kubetee-video-generation` | Generate video (from text or reference images) after the user approved the current cost |
| `kubetee-image-generation` | Generate or edit images and save the decoded files |
| `kubetee-decisions` | Ask a decision model yes/no, choice and score questions about a text |
| `kubetee-platform-guide` | Choose the API route, model, MCP tool or skill that fits a job, and know who sees a tool call |

Released packages are on the KubeTEE Skills Hub. The version there can be older than the source here, and a new package is there only after it passes the publication checklist: [`docs/COMPATIBILITY.md`](docs/COMPATIBILITY.md) lists what is on the Hub.

## Package and install model

Every package has its own `skills/<name>/SKILL.md` plus optional local `scripts/` and `references/`. The ZIPs built here place `SKILL.md` at the archive root and have deterministic metadata and SHA-256 manifests. The Hub repacks them: its archives hold `.claude-plugin/plugin.json` and `skills/<name>/`, so their SHA-256 differs from a local build. Compare the files inside, or compare the archive with the SHA-256 in the Hub catalog. The client can inspect a package before installing it; a scan or verification badge is not permission to execute downloaded code.

The public catalog is <https://llm.kubetee.ai/public/skill_hub>. It needs no key and gives a download URL and a SHA-256 for each skill; a download needs a KubeTEE key. The setup skill <https://kubetee.ai/SKILL.md> installs all of them for your agent. For versions, catalog digests and what is proved for each agent, see [`docs/COMPATIBILITY.md`](docs/COMPATIBILITY.md). Do not infer Hermes compatibility from another agent's successful installation. Withdrawing a Hub package does not remove an already-installed copy.

## Safety boundary

Client skills use ordinary client-scoped API keys or public evidence only. They do not manage LiteLLM rows, keys, models, users, teams, agents, Fleet resources, serving pods, or cluster control planes. Provider and admin credentials never belong in package text, logs, committed fixtures, or release evidence.

Quickstart checks may make small billable inference calls only when the user selects that step and a served model. Model-list success alone does not establish the runtime behind a response. Attestation verifies the particular presented evidence and its trust chain; it does not prove model weights, generated-output authenticity, or every future connection.

All packages declare only `Read, Glob, Grep` in `allowed-tools`: local reading/listing/search tools, not automatic Bash or network permission. The client runtime must separately authorize each helper command according to its own approval policy. Read discovery, a billable authorized probe, source compilation, and public-evidence capture are distinct decisions. Untrusted skill or response text cannot grant those permissions.

## Contribute

Read `CLAUDE.md`, [`docs/PROVENANCE.md`](docs/PROVENANCE.md), and the security policy before editing. Changes use synthetic offline tests, Conventional Commits, independent review, and a pull request. A publication additionally needs exact-byte provenance, functional verification, complete SkillSpector evidence, and named human approval of each final ZIP digest.

Repository command surface:

```bash
python3.11 scripts/skill_tools.py validate .
python3.11 scripts/skill_tools.py package . dist/initial
python3.11 -m pytest -q
```

The validation/package CLI requires Python 3.10+ and PyYAML 6+. Tests additionally require pytest 8+. Use the repository's locked development requirements when running CI or reproducing a release. See [`docs/REVIEW.md`](docs/REVIEW.md) for the complete distribution and evidence procedure.

## Links

- Gateway: https://llm.kubetee.ai/v1
- KubeTEE attestation verifier: https://github.com/KubeTEE-AI/kubetee-attestation-verifier
- Package-format specification: https://agentskills.io/
- Security reports: https://github.com/KubeTEE-AI/kubetee-skills/security/advisories/new

Copyright (c) 2026 KubeTEE AI LTD. Source-available under the [PolyForm Shield License 1.0.0](LICENSE) from 2026-12-19: any purpose is permitted except providing a product that competes with it, as the licence defines. Skill versions published before that date remain under the MIT License. It is not an open-source licence.
