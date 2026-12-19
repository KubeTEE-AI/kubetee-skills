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

## Generated verifier dependency lock

`skills/kubetee-attestation-verification/references/verifier-Cargo.lock` is
Cargo-generated dependency-resolution data, not original KubeTEE client source
or a copied upstream source file. Cargo 1.97.1 generated it with
`cargo generate-lockfile` from
`https://github.com/KubeTEE-AI/kubetee-attestation-verifier` at commit
`6284a62d4d6d16979b29d5c33e692698090f4fef`. The package now pins commit
`9f286f141c34b9c8792a64f95e591b217fa8196d`. Neither commit has an upstream
`Cargo.lock`, and both workspace manifests (`Cargo.toml` and
`kubetee-ea/Cargo.toml`) are byte-identical at the two commits, so the lock
applies unchanged. A `cargo build --release --locked` of the pinned commit with
this exact lock was observed on rustc/cargo 1.97.1.
The exact lock, upstream manifest digest, generation command and commit, and
build-use contract are recorded in the adjacent `verifier-build-provenance.json`.

The upstream verifier and workspace members are Apache-2.0 licensed, from its
[`LICENSE` at the pinned commit](https://github.com/KubeTEE-AI/kubetee-attestation-verifier/blob/9f286f141c34b9c8792a64f95e591b217fa8196d/LICENSE),
which is unchanged since the lock-generation commit.
This generated lock record does not replace that license or change the client
package's original-source licensing.

## Modification policy

Every substantive content, instruction, script, dependency, or packaging change creates a new candidate. Reuse neither a previous hash/approval nor a stale scanner baseline. Changes to upstream KubeTEE contracts, user-reported incompatibilities, and scanner findings each trigger a new review.
