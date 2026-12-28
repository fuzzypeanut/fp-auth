# Platform compatibility

`suite.json` is the pinned suite manifest: the exact platform fp_auth is qualified against, and the exact
releases of other components it is qualified together with (`components`, each
`{"id": ..., "repository": ..., "version": ..., "commit": ...}`). Move it only in a pull request whose CI
passes.

`bash tests/compat.sh` fetches the pinned platform and runs the conformance suite (`tests/run.sh`): the
real fp_auth and Identity binaries over TLS against PostgreSQL provisioned the way the platform deploys it,
covering password, TOTP, recovery codes, passkeys, enrollment, authenticator replacement and
administrator reset. CI runs it on every pull request and push on AMD64 and ARM64.
`bash tests/compat.sh latest` does the same against the newest platform (its latest release tag, or `main`
until the platform publishes releases); CI runs it weekly so a platform change that breaks fp_auth is
reported before a release depends on it.

`bash tests/install.sh` (CI only) goes further on AMD64: the pinned platform's own installer builds and starts this
fp_auth, and the first administrator enrolls, signs in, opens every application and recovers in Chromium. The installer
starts fp_auth as part of the platform, so it is not admitted by the Registry as an application is.

Until the platform publishes signed releases (PRD 0040), Identity is built from the platform source at the
pinned commit. When releases exist, the suite manifest names released images instead.

## Every compatibility bug becomes a regression test

When fp_auth and the platform (or another component) turn out to be incompatible:

1. Add a test under `tests/compat/` that fails on the incompatible combination and passes on the fixed
   one, and name the issue it covers.
2. Add the counterpart test to every other repository involved (for Identity, the platform repository),
   so each side keeps the pairing working on its own CI.
3. Fix the bug, and move `suite.json` to the combination that now passes.

Each `tests/compat/*.sh` runs from the repository root with `FP_PLATFORM_DIR` (the platform checkout),
`FP_PLATFORM_COMMIT` and `FP_COMPAT_MODE` (`pinned` or `latest`). It runs its tools in pinned containers
and exits non-zero on failure.
