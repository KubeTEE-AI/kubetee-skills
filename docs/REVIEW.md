# Review and publication procedure

The unit of approval is an immutable ZIP, not a directory name or a high-level request to publish. Source review and client installation are separate gates.

## 1. Source and evidence

1. Identify each intended `skills/*/SKILL.md` entry, its original author, external sources, runtime prerequisites, network origins, credentials, and meaningful behavior.
2. Read `docs/PROVENANCE.md`. Preserve required copyright/licence text. No copied snippet or administration-only workflow may enter a client package merely because its source is MIT licensed.
3. Confirm no secrets, live private prompts, private source fixtures, or real production attestation identities are present. Use synthetic fixtures and independent public references only.
4. Record the exact source commit after review. Uncommitted changes are not release candidates.

## 2. Repository and packaging

Use the locked Python 3.11 development environment:

```bash
uv venv .venv --python 3.11
uv pip sync --python .venv/bin/python --require-hashes requirements-dev.lock
.venv/bin/python -m pytest -q
.venv/bin/ruff check scripts shared tests
.venv/bin/ruff format --check scripts shared tests
.venv/bin/python -m compileall -q scripts shared tests
.venv/bin/python scripts/skill_tools.py validate .
.venv/bin/python scripts/skill_tools.py package . dist/candidate
```

Packaging rejects a stale nonempty output directory. Do not delete an existing approved archive to make room for a different candidate; use a new output directory. Inspect every selected ZIP for root `SKILL.md`, expected optional files, regular-file permissions, safe relative paths, and stable equal-input bytes.

For each result, retain:

- source commit and diff boundary;
- test command, exit status, test count, linter/formatter result;
- archive byte size and SHA-256;
- complete archive member list and source-to-archive byte comparison;
- repository validation and independently reviewed verdicts.

## 3. SkillSpector

Run NVIDIA SkillSpector v2.13.7 from its reviewed source and lock, or a newer explicitly reviewed scanner version, on every candidate ZIP separately in JSON and SARIF modes:

```bash
SCANNER=/absolute/path/to/reviewed/skillspector-venv/bin/skillspector
for ARCHIVE in CANDIDATE.zip; do
  for FORMAT in json sarif; do
    env -i HOME="$HOME" PATH="/usr/local/bin:/usr/bin:/bin:/opt/homebrew/bin" \
      PYTHONNOUSERSITE=1 TMPDIR="${TMPDIR:-$HOME/.hermes/cache/scratch}" \
      "$SCANNER" scan "$ARCHIVE" --no-llm --fail-on-findings \
      --fail-on-incomplete --min-coverage 100 \
      --format "$FORMAT" --output "CANDIDATE.${FORMAT}"
  done
done
```

The `env -i` boundary intentionally removes `PYTHONPATH`, `PYTHONHOME`, `VIRTUAL_ENV`, and provider/admin credentials; `PYTHONNOUSERSITE=1` excludes user-site imports. Do not "fix" a scanner dependency failure by installing unreviewed packages into this isolated environment. Resolve the reviewed lockfile/native extension mismatch first. A nonzero status without a completed report is a failed scan, not a clean finding set.

Both command exit statuses must be zero and the reports must show complete 100% coverage, no skipped relevant component, zero unsuppressed findings, **zero ledger exceptions, and zero scope exclusions**. Check the actual JSON `issues`, SARIF `results`, and the report's inspection metadata rather than root-level convenience fields. A heuristic `recommendation` is not a waiver. Any unresolved finding, incomplete coverage, scanner error, stale report, or artifact/report digest mismatch blocks publication. Preserve only this accepted run in the release packet; keep failed setup attempts out of the accepted evidence.

Record provenance: scanner version/commit, dependency lock, Python/platform, no-LLM/no-inference posture, dependency-inspection mode, and whether any online service was contacted. Do not send private material to an external inference endpoint for semantic scanning without explicit disclosure approval.

## 4. Independent review and sign-off

An independent reviewer checks all changed source plus packaging behavior, with at least:

- meaningful first-use and failure-value tests;
- credential secrecy and no unintended credential forwarding;
- TLS, redirects, response bounds, timeouts, and human-readable error escaping;
- exact source claims and no overstated attestation guarantees;
- package portability, archive selection, reproducibility, and negative controls;
- no unrelated edits or unreviewed untracked files.

After review and scans, the named human approver receives each candidate's exact SHA-256, source commit, meaningful status, limitations, and compatibility evidence. Approval applies only to those exact bytes. General authorization to build the catalog does not approve artifacts that did not exist yet.

## 5. Hub publication and client acceptance

Resolve the live Skill Hub schema before publishing. Create the package through its controlled import/upload API with explicit source/digest/review metadata rather than relying on provider defaults or a public marketplace installer. Read back the uploaded bytes and independently recompute their digest. A server-generated ZIP/frontmatter transform is a new candidate and must be reviewed and scanned again.

Public-index opt-in is a separate deliberate decision. Verify anonymous discovery only for approved public packages, authenticated content download when applicable, and withdrawal visibility. Upload success alone does not prove an anonymous index listing or that a client can install.

Test each selected client in an isolated workspace at constrained privileges. Compare the installed archive with the published digest, inspect files before invocation, and test first-use behavior on synthetic fixtures. A billable inference call, mutation, or production verifier run requires explicit scope and target authorization. Document commands proving Cursor, other `skills`-CLI agents, and Hermes separately; do not substitute a Python inventory inspection for an end-to-end agent installation test.

Publication/withdrawal is not remote uninstallation. Installed copies require a separate client-side cleanup path and exact files for removal.
