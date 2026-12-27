# fp_auth: agent and contributor instructions

fp_auth is the FuzzyPeanut native credential provider: a Rust HTTPS workload that owns local passwords,
TOTP seeds, recovery codes and passkeys in its own PostgreSQL database. Identity, in the
[platform repository](https://github.com/fuzzypeanut/fuzzypeanut), owns canonical actors and sessions;
fp_auth proves local credentials to it. Read the platform's AGENTS.md, SPECIFICATION.md and
docs/security.md before changing behavior. They bind this repository too.

- Never weaken a security property to make a test pass: fresh step-up verification, single-use ceremonies,
  origin and RP binding, constant-time comparisons, encrypted TOTP seeds, Argon2 password hashes,
  transactional credential events. Use mature libraries; never implement cryptography here.
- Public contracts and data ownership do not change in this repository without the matching platform
  change. No platform source is copied in; the platform is pinned in `compat/suite.json` and fetched
  by `tests/compat.sh`.
- This repository is the sole authoritative credential-provider implementation under PRD 0052. Changes land here only; the platform's former internal copy is removed and must not return. Preserve verified signed-release bootstrap and the existing identity security gates.
- Migrations are forward-only and run with the migration role; the runtime role cannot change the schema.
- Everything runs in pinned containers: `docker build .`, `bash tests/compat.sh`, `bash tools/licenses.sh`.
  Never claim a check passed that you did not run.
- Every compatibility bug becomes a regression test under `tests/compat/`, and its counterpart in each
  other repository involved (`compat/README.md`).
- Sign off every commit (`git commit -s`). Apache-2.0; keep `THIRD_PARTY_LICENSES.md` current. Never commit
  secrets, keys, real deployment state or private addresses.
