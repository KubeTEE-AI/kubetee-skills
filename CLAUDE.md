# KubeTEE client skills repository

Read this repository's `README.md`, `SECURITY.md`, `docs/PROVENANCE.md`, and `docs/REVIEW.md` before changing packages. The root workspace publication policy is `../docs/claude/KUBETEE-SKILLS.md`; it governs publication, independent review, and exact-digest approval.

## Scope

- Produce original client skills for KubeTEE users. Do not reproduce the older BerriAI/LiteLLM administrative skill catalog or turn those documented endpoints into client operations.
- Client packages may call `https://llm.kubetee.ai` and the specifically documented public KubeTEE evidence/reference origins. Never address backend serving pods, cluster resources, internal API hosts, or gateway administration. During an audit run one request (two if AMD answers 429 and the verifier retries once) goes to a host outside KubeTEE, and no package helper makes it; building the verifier also fetches its source from GitHub and its crates from crates.io: the source-built attestation verifier fetches AMD's certificate revocation list from `kdsintf.amd.com` (or reads it from `--amd-crl`). The attestation package's instructions name that request.
- Credentials come only from the user's approved client-key environment or secret store. Never read a gateway master/admin key to test a client skill. Never commit a credential, live prompt, raw production attestation capture, or private machine identity.
- Do not manage models, keys, users, teams, grants, or hub submissions from a client skill. Publication is a separately approved operator workflow.
- `allowed-tools` is preapproval metadata, not an enforcement boundary. Keep it to read/list/search tools unless a genuinely needed execution grant is independently approved. Capability declarations document intent, not permission to disclose data or bypass command consent.
- Do not create auto-run consent for inference. A client-scoped model may be called only after an exact current scoped ID is selected and the user has approved the potentially billable probe.

## Repository conventions

- One independent package per `skills/kubetee-<client-job>/`, with `SKILL.md` at the package root in source and distribution. Use valid YAML, a lowercase Kebab `kubetee-` name, and `metadata.version` semantic version text.
- Keep source documentation, project tests, and helper-tool revisions in this repository rather than the LiteLLM gateway source. Changes here cannot publish a gateway image or reload the gateway.
- Keep Python runtime helpers standard-library-only on Python 3.10+. Reject redirects, restrict URL origins, require TLS 1.3+ on public HTTPS, use bounded body reads and timeouts, and expose sanitized useful errors. Do not include pluggable authentication, admin routes, arbitrary headers, unbounded payload selection, or retries of possibly completed work.
- `shared/kubetee_gateway_client.py` is the gateway-client source of truth. Packaged copies are synchronized only by `scripts/sync_gateway_client.py --write`. Default invocation must only check parity; packaging and tests verify exact copies.
- The attestation package is a bounded AMD SEV-SNP public-evidence audit. Do not imply full-session inference verification, whole-TDX/GPU coverage, or model-output authenticity. Keep the source-built verifier pinned, by commit and by the SHA-256 of that commit's `Cargo.lock`; a structural guard is not signature verification. Negative and synthetic tests must cover caller guards and all required output checks.
- Use Conventional Commits (`feat(skills): ...`, `fix(gateway): ...`, `test(attestation): ...`). Do not commit or push unless authorized; never include root-workspace files in this repository's commit.

## Build and tests

Use the locked Python 3.11 development environment. New or changed behavior follows RED-GREEN: a meaningful synthetic test fails before the fix and passes after it. No test may make inference calls, contact live services, or use production evidence.

```bash
python3.11 -m venv .venv
.venv/bin/python -m pip install uv==0.13.5
.venv/bin/uv pip sync --python .venv/bin/python --require-hashes requirements-dev.lock
export PYTHONDONTWRITEBYTECODE=1
.venv/bin/python -m pytest -q
.venv/bin/ruff check scripts shared tests
.venv/bin/ruff format --check scripts shared tests
PYTHONPYCACHEPREFIX="$(pwd)/.venv/compile-cache" .venv/bin/python -m compileall -q scripts shared tests
.venv/bin/python scripts/skill_tools.py validate .
.venv/bin/python scripts/skill_tools.py package . dist/candidate
```

CI uses `actions/checkout@v6.0.1`, `actions/setup-python@v6.1.0`, and `astral-sh/setup-uv@v7.5.0`, pinned to immutable commits in `.github/workflows/ci.yml`. It runs Linux, macOS, and Windows, checks archive reproducibility, and has no service credentials or endpoint access needed for tests. The POSIX-only FIFO test is explicitly skipped on Windows; keep the other validation behavior cross-platform.

Development dependencies are locked in `requirements-dev.lock`. Refresh intentionally with `uv pip compile --generate-hashes --universal` under uv 0.13.5 and review the complete lock diff. `ruff` belongs in locked CI, not as an unversioned claim. Do not leave broad exception suppressions or write a green test that merely satisfies an assertion.

## Candidate and publication workflow

1. Inspect the whole repository change for secrets, copied vendor text, accidental root paths, forbidden endpoints, and unrelated files.
2. Obtain independent spec-compliance and security/logic review of the actual change. Fix blockers and rerun the affected reviews and the complete tests.
3. Produce candidate ZIPs to fresh, separate output directories. Confirm byte-for-byte reproducibility, expected root `SKILL.md`, member paths, file sizes, and SHA-256. Output directories are intentionally non-clobbering; use a fresh path for a new build.
4. Scan the actual ZIP with SkillSpector 2.13.7 using `--no-llm --fail-on-findings --fail-on-incomplete --min-coverage 100`, JSON and SARIF. Retain both completed reports and source/runtime provenance. Zero active unsuppressed findings are required; SAFE prose never waives a finding. Clear an ambient incompatible `PYTHONPATH` for the pinned scanner environment, and treat nonzero/no-report results as blocked, never clean.
5. Record dated evidence and obtain named approval for the exact source commit and every ZIP digest. The initial request to build/publish is not approval of bytes that did not exist yet.
6. Use portable ZIP upload or public GitHub import only after approval. Admin upload/import bypasses submission review, so an auditable publication uses a deliberately scoped contributor submission, followed by a separate admin approval. No anonymous-index change is bundled with uploaded bytes.
7. Retrieve the archived proposal/published bytes and compare the exact digest. Hub repacking may change them; a new archive is a new candidate requiring rescan and approval.
8. Keep upload, approval, public visibility, anonymous-index enablement, read-back, and isolated client installation as separate recorded states. Anonymous discovery requires the Fleet `public_skills_index` opt-in under a separately reviewed gateway configuration rollout; no Skill Hub upload itself authorizes it.
9. Never claim an unexecuted live client key discovery, billable call, attestation verification, public download, or agent installation was performed. Synthetic tests and health/readiness observations prove only their respective scopes.

Local caches, `.venv`, `dist`, and incidental logs stay out of source. Review `git status --short` and the staged diff before every commit. Do not reset unrelated user changes in this repository or any sibling workspace.
