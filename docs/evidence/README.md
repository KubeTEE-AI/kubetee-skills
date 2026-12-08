# Publication evidence

Create dated directories only for a specific source commit and candidate set. Each record should contain the source commit, package SHA-256 and byte sizes, archive members, offline functional results, independent verdicts, complete SkillSpector reports, licence/provenance analysis, and the named human approval decision.

Do not include credentials, private prompts, raw production attestation captures, private machine identity, or confidential customer data in this public repository. External private evidence must use a separately approved retention location and be referenced without exposing it. Synthetic test fixtures must remain distinguishable from live read-backs.

Do not add candidate ZIPs to source control unless a release decision explicitly requires an immutable release attachment. Deterministic ZIPs belong in the ignored `dist/` tree or a deliberate release asset. A hash references only the original candidate, not a mutable tag or an unspecified latest archive.
