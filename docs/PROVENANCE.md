# Provenance and licensing

## Project ownership

The package sources in this repository are authored for KubeTEE-AI and distributed under the repository's licence (PolyForm Shield License 1.0.0 from 2026-12-19; MIT for versions published before) unless a file or package manifest states otherwise. Source changes and Hub publications are tracked separately. A repository release or tag does not by itself establish Hub publication.

## External reference, not current upstream dependency

The initial design reviewed [`BerriAI/litellm-skills`](https://github.com/BerriAI/litellm-skills) at main commit `b13e7fc1bf2c3149625bcf5964fee2881fd3d027` (2026-05-07). That repository was inspected for Agent Skills package shape and workflow ideas. Its primarily administrative catalog is not installed wholesale or treated as the current KubeTEE API contract. Any meaningful copied or adapted text must record the source path and commit here and retain the applicable MIT notice.

KubeTEE client workflows are defined from actual KubeTEE public documentation, pinned verifier sources, and read-only checks against the live service. Commands that cannot be verified are not published as supported client behavior.

## Per-package records

Before publication, `docs/evidence/` records for every candidate:

- package name and semantic version;
- source repository, commit, tree path, and exact SHA-256 for each distribution;
- original-authorship statement or third-party source path/commit;
- copyright and licence text required for redistribution;
- tested client/runtime and gateway compatibility, including checks not run;
- review and scan report identifiers, independent review resolution, and named human approval.

Packages reference public source and public verifier repositories by URL rather than vendoring their build trees. These outbound repositories have their own licences and trust decisions. Fetching a source reference is not a substitute for auditing the resulting downloaded artifact.

## Verifier source pin and dependency lock

The attestation package builds
`https://github.com/KubeTEE-AI/kubetee-attestation-verifier` at commit
`9fea1c264d79be0d3d225a3b81b801b9b95214ba`. That commit carries its own
`Cargo.lock` (SHA-256
`22d1b90b900453a4dd1df2250924b8d522bfaa658ed8ae8a9ef66618d7c29323`), so the
commit fixes the source, the manifests and the resolved dependencies. The
package no longer ships `verifier-Cargo.lock`: versions up to 0.4.0 carried a
Cargo-generated lock because the commits they pinned had none. A
`cargo build --release --locked` of a fresh clone of the pinned commit was
observed on rustc/cargo 1.97.1. The commit, the manifest and lock digests and
the build-use contract are recorded in
`skills/kubetee-attestation-verification/references/verifier-build-provenance.json`.

The upstream verifier and workspace members are licensed under the PolyForm
Shield License 1.0.0 (copyright KubeTEE AI LTD), from its
[`LICENSE` at the pinned commit](https://github.com/KubeTEE-AI/kubetee-attestation-verifier/blob/9fea1c264d79be0d3d225a3b81b801b9b95214ba/LICENSE).
The verifier commits pinned by package versions up to 0.5.1 are Apache-2.0.
The package references that source by URL and does not vendor it.

## Modification policy

Every substantive content, instruction, script, dependency, or packaging change creates a new candidate. Reuse neither a previous hash/approval nor a stale scanner baseline. Changes to upstream KubeTEE contracts, user-reported incompatibilities, and scanner findings each trigger a new review.
