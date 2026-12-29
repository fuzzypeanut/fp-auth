# fp_auth

Bundled Rust authentication provider for local password, TOTP, single-use recovery codes and passkeys. The identity service owns canonical actor IDs and platform sessions. Local authentication requires no external identity provider.

This is the native credential provider of [FuzzyPeanut](https://github.com/fuzzypeanut/fuzzypeanut). It was split from `components/fp-auth` of the platform repository with its history (PRD 0052, pilot) and follows the layout of the [plugin template](https://github.com/fuzzypeanut/plugin-template-rust) with the provider option. The platform repository no longer has a copy: its installer builds this repository at the commit pinned in the platform's own `compat/suite.json`. The platform builds and publishes the image with its own releases; this repository publishes nothing ([PRD 0095](https://github.com/fuzzypeanut/fuzzypeanut/blob/main/prds/Todo/0095-stable-releases.md) R-1).

## Develop and test

You need Docker (with Compose), bash and git. Everything else runs in pinned containers.

```bash
docker build -t fp-auth:dev .   # static musl binary in a scratch image, for the host architecture
bash tests/compat.sh            # conformance against Identity at the platform commit pinned in compat/suite.json
bash tests/compat.sh latest     # the same against the latest platform
bash tools/licenses.sh          # license policy; regenerates THIRD_PARTY_LICENSES.md
```

CI runs the image build and the pinned conformance suite on AMD64 and ARM64, the license policy, DCO and public-history checks on every pull request, and the latest-platform conformance weekly. The `Install` workflow also installs the pinned platform with this fp_auth on AMD64 and drives enrollment, sign-in and administrator recovery in Chromium. See [compat/README.md](compat/README.md); every compatibility bug becomes a regression test under `tests/compat/` here and in each other repository involved. An administrator protects `main` with `bash tools/protect-main.sh`.

## Configure and operate

Provision the `fp_auth` database and independent credentials. Run `fp-auth migrate` with the migration role. Serve with the runtime role and mount `FP_DATABASE_URL_FILE`, the PostgreSQL CA, and `/run/fp/tls.{crt,key}`. Set `FP_BROWSER_ORIGIN` to the exact approved HTTPS browser origin, which fixes the WebAuthn relying-party ID. Set `FP_IDENTITY_ORIGIN` and mount its CA via `FP_IDENTITY_CA_FILE`. Configure the exact provider binding via `FP_PROVIDER_ID`, `FP_PROOF_ISSUER` and `FP_LOCAL_ISSUER`. Mount the dedicated Ed25519 signing key and TOTP encryption key via `FP_PROOF_PRIVATE_KEY_FILE` and `FP_TOTP_KEY_FILE`. The TOTP key file contains 32 random bytes encoded as unpadded base64url. Retain the credential database and its key under approved custody.

In the separate operator boundary run `fp-auth operator bootstrap LOGIN PASSWORD_FILE TOTP_FILE RECOVERY_FILE` once. Use a strong password, random 160-bit base32 TOTP secret, and two to twelve independent random 256-bit unpadded base64url recovery codes, one per line. Bind the returned provider subject to the intended canonical actor using the identity operator. Assign administrative authority separately. Subsequent accounts use `operator add-account` with the same file inputs. Schedule `operator prune-budgets` to clean old attempts and expired ceremonies.

Login and recovery enforce the configured origin and return a host-only Secure HttpOnly session cookie. Enrollment requires fresh credentials and a one-use, three-minute server-held ceremony bound to an HttpOnly cookie. Assertions require user verification and the configured RP/origin. The verification fixture uses a software authenticator. Browser/device compatibility and real deployment remains an integration gate.

## Limits of failed attempts

fp_auth counts failed attempts for each minute: 60 for one client address and 8 for one account over all addresses. An IPv6 address counts as its /64 network. An attempt is counted before it is checked and given back when the factors were right, so successful sign-ins use up neither limit. Passkey sign-ins and enrollment invitations name no account, so they count for the address only. An address can begin 600 passkey sign-ins in a minute. Above a limit the answer is `429` with `Retry-After: 60`. Unknown sign-in names are counted like real ones.

The Gateway states the client's address in a proof that it signs with its session key, and replaces whatever the client sent. Mount the Gateway's public key and name it in `FP_GATEWAY_KEY_FILE`. The proof has a type, audience and scope of its own, so fp_auth accepts no other proof of the Gateway here. Without the key or a valid proof, fp_auth counts the address of the connection. Behind a Gateway, all clients then share one limit. A proof is valid for a few seconds, so keep the clocks of both in step. If the proofs of the Gateway arrive expired, the log says so once in a minute. Apply migration 0011 first.

### Known browsers

After a sign-in the browser gets a random token in the cookie `__Host-fp_browser`, and fp_auth keeps only its digest. Attempts for that account from that browser have a limit of their own, 8 failed ones in a minute. They do not count for the address or the account, so others who fail there do not keep the member out. The cookie replaces no factor.

- It lasts 90 days from the last sign-in, and each sign-in replaces it. Signing out keeps it. An account has at most 20 such browsers; the one that signed in longest ago gives way.
- It helps only the accounts that signed in on that browser. fp_auth sets it only after a complete sign-in and treats an unknown one like none, so it tells nobody which accounts exist.
- It ends when the password or the authenticator changes, when an administrator or the operator resets the account, and when Identity refuses the account a session, for example because it is suspended.
- fp_auth does not learn that a member was removed from an organization. The cookie then stays until one of the events above or its time, and opens nothing.

What remains: while the 8 failed attempts of a minute for an account are used up, its owner cannot sign in with a password on a new browser. A passkey still works, because it counts for the address only. Passkey sign-ins do not use the cookie, so when an address has used up its 60, they wait for the next minute. Apply migration 0012 first.

### Places

Eight requests run at once, because each password hash needs 19 MiB. A hash keeps its place until it ends, also when the caller has left. Other requests wait for a place: a sign-in for at most six seconds, every other request for one. After that the answer is `503`.

One client address has at most 4 of the places and 128 requests in hand, with those that wait. Its further requests wait behind its own ones, not before those of others. This holds for every request that needs a place, with sign-outs. An IPv6 address counts as its /56 network here, because providers give a customer up to 256 networks of 64 bits. All addresses together have 1,024 requests in hand.

What remains: somebody with eight or more IPv4 addresses or /56 networks can still fill all 1,024, and then everybody gets `503` until there is room again. With fewer, the sign-ins of others take longer. People who share an address share its places and its queue, so one of them can keep the others waiting there, also on a known browser.

## Single use of codes

Signing in spends the verification code or recovery code in one transaction with the creation of the session at Identity. If Identity does not answer, or the caller gives up, the code stays valid. If Identity refuses the account, the code is spent. The session leaves fp_auth only after the commit, so one code never gives two sessions. A session that Identity created for a lost request expires unused: its handle was never sent. If the answer is lost after the commit, the code is spent and a new one is needed. When a caller drops the connection after its factors were right and before the answer, `credential_event` records `sign_in_dropped` for the account.

Known limit: every other step that asks for a code spends it before its own work. These are a password change, new recovery codes, an authenticator replacement, a device password, passkey enrollment and removal, and the administrator changes that ask for a code. If such a step fails or its answer is lost, wait for a new verification code before you try again. If you used a recovery code to replace the authenticator, use another one.

## Recovery-code rotation

The Account screen can replace recovery codes after fresh password and TOTP verification against the local account bound to the current platform session. Apply the credential migration and deploy the matching Identity and Gateway before using the feature. Rotation commits the replacement digests and a credential event together. Only the successful response returns plaintext codes. If the response is lost, fresh verification can replace the codes again.

Password changes use the same step-up checks. fp_auth compares the verified password hash at the write boundary and commits the replacement and a credential event together. The new password applies to subsequent sign-ins. Administrators can use account suspension to revoke current sessions during incident response.

## Authenticator replacement

The Account screen can replace an exposed or lost TOTP authenticator. Start requires the password plus a current authenticator code or an unused recovery code for the local account bound to the current session. fp_auth stores the new seed encrypted in a ten-minute, single-use ceremony bound to that session and shows it once. Confirming a code from the new seed revokes the account's other platform sessions through Identity, then replaces the seed and all recovery codes in one transaction and returns the new codes once. A concurrent confirmation of the same ceremony is rejected. Cancelled, superseded and expired ceremonies leave the current authenticator active. If Identity revocation fails before the commit, nothing changes and the ceremony can be retried. Apply migration 0008 and deploy the matching Identity and Gateway first. The provider's existing `identity:revoke` scope covers the revocation call. `operator prune-budgets` also removes expired ceremonies. Operator recovery of the initial administrator is separate.

Remove all passkeys from the Account screen after the same step-up verification. The credential provider advances the registration generation and clears registered passkeys and pending challenges in one transaction. Sign in afterward with the local password and authenticator, or enroll a replacement passkey.

For protected administrator management, set `accountRoleAdministration: true` in the administrative Gateway JSON alongside its dedicated `accountAdministrationKey` and local provider settings. Admit the local credential workload for `identity:manage-account-administrators` in Identity's trust bundle. A current operator-appointed administrator must complete fresh local verification for each browser change. Operator-appointed accounts retain their out-of-band recovery path. For administrator authenticator resets (`POST /api/v1/admin/accounts/authenticator-reset`), also admit it for `identity:reset-account-authenticator`. Any account administrator, after fresh local verification, can reset another account except the operator-appointed anchor; the provider retires the native credentials Identity returns.

## Initial enrollment

Set `FP_ENROLLMENT_PROVIDER_ID` in the Identity Compose environment or `services.identity.enrollmentProviderId` in the identity-foundation Helm chart to the configured local provider ID. Admit its existing workload key for `identity:enroll-local` in Identity's trust bundle. Set `localEnrollment: true` in the Gateway JSON on the administrative origin and on the origin where the recipient will enroll. The administrator issues the invitation to an unbound canonical account and shares its code privately. The recipient chooses a login and password, configures the generated TOTP key, verifies an authenticator code and saves their recovery codes before completing enrollment.

The credential provider rolls back its local write when Identity rejects binding. If Identity commits and the local commit fails, the same invitation can resume before expiry for the same assigned subject. A completed credential can only be used to sign in or recovered through the applicable credential operation. If the invitation expires with a binding and no committed credential, the operator recovery path can migrate that binding after verifying account ownership.

## Local release candidate verification

Run `bash tools/candidate.sh amd64` or `bash tools/candidate.sh arm64` on a native Docker host with Buildx, OCI export support, Git and jq. This checks the committed revision. CI exercises both platforms. The scanner must enumerate Rust dependencies and report no HIGH or CRITICAL vulnerabilities. The check verifies OCI descriptors, the revision, architecture, SPDX inventory and provenance, then signs the index with a disposable key and rejects changed bytes. No key or artifact is published. Trusted bootstrap and production release authorization remain separate PRD 0052 and 0040 gates.

For a combined candidate, set `FP_CANDIDATE_OUT` to a new directory on each native runner. At the same Git revision, use another new output directory and run `bash tools/candidate.sh index AMD64_DIRECTORY ARM64_DIRECTORY RUN_NUMBER`. The platform's pinned OCI merger checks the source and revision of both native images. The provider checks the scan against each image configuration, compares the separate notices with the embedded files and verifies the attestations before signing the combined index. CI keeps the test signature, disposable public key and OCI layout for one day. The test key has no bootstrap or release authority.
