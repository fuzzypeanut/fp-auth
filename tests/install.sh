#!/usr/bin/env bash
# Installs the platform pinned in compat/suite.json with this checkout as its credential provider (PRD 0052 R-4). The
# platform's own Compose installer builds fp_auth from here instead of from its own pin, starts it for both Shells
# before any administrator exists, and installs the default applications through the Registry and the controller. Then,
# in Chromium with the platform's own browser test: the first administrator enrolls, signs in to both Shells and opens
# every application, and after an operator recovery the old credentials fail and the same account enrolls again.
#
#   bash tests/install.sh
#
# fp_auth is not a Registry package: the installer starts it as part of the platform, because nobody can sign in to
# approve anything before it runs. So this test covers its real installation path, not Registry admission of fp_auth.
#
# CI ONLY: it installs a complete platform on this host (Compose project "fuzzypeanut", ports 8443 and 8444) and needs
# a disposable machine. It refuses to run unless CI=true. Optional: FP_BUILD_CACHE (BuildKit cache for the platform
# images, such as type=gha), FP_EVIDENCE.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."
[[ "${CI:-}" == true ]] || { echo 'tests/install.sh installs a whole platform; it runs only in CI (CI=true).' >&2; exit 2; }
python=python@sha256:168d3a5d10f2152f8e8d77b6843ac82c22a846cfefeef7afdf9aa630404e82a7
suite() { sed -n "s/.*\"$1\": \"\([^\"]*\)\".*/\1/p" compat/suite.json | head -1; }
work=$(mktemp -d)
chmod 0755 "$work"
platform=$work/platform state=$work/state
export FP_HOME=$work/fuzzypeanut FP_CARGO_JOBS=4 FP_COMPONENT_DIR_FP_AUTH=$PWD
evidence=${FP_EVIDENCE:-$work/evidence}
mkdir -p "$evidence" "$state"
step() { printf '\n== %s\n' "$*"; }
installer() { bash "$platform/tools/installer/suite.sh" "$@"; }

diagnostics() {
    [[ $? == 0 ]] && return
    installer status || true
    for container in $(docker ps -aq --filter label=com.docker.compose.project=fuzzypeanut) \
                     $(docker ps -aq --filter label=fuzzypeanut.io/execution); do
        echo "== $(docker inspect --format '{{.Name}} {{.State.Status}}' "$container")"
        docker logs --tail 40 "$container" 2>&1 || true
    done
}
trap diagnostics EXIT

step "Platform $(suite commit)"
git init -q "$platform"
git -C "$platform" fetch -q --depth 1 "$(suite repository)" "$(suite commit)"
git -C "$platform" -c advice.detachedHead=false checkout -q FETCH_HEAD
# The installer signs locally built images by digest, which needs the containerd image store.
if ! docker info --format '{{json .DriverStatus}}' | grep -q io.containerd.snapshotter.v1; then
    if sudo test -f /etc/docker/daemon.json; then sudo cat /etc/docker/daemon.json; else echo '{}'; fi |
        docker run --rm -i --network none "$python" python -c 'import json, sys
config = json.load(sys.stdin); config.setdefault("features", {})["containerd-snapshotter"] = True; print(json.dumps(config))' \
        >"$work/daemon.json"
    sudo install -m 0644 "$work/daemon.json" /etc/docker/daemon.json
    sudo systemctl restart docker
fi
docker build -q -t fp-ci-browser:local -f "$platform/components/shell/tests/Dockerfile" "$platform/components/shell" >/dev/null

step 'Installing the platform with its own installer (Compose) and this fp_auth'
started=$(date +%s)
# CI logs are public, and the installer ends with the first administrator's one-time enrollment invitation. The log gets
# the output without any line that is only such a 43-character token; the check fails if the invitation shows anyway.
installer install 2>&1 | tee "$work/install.out" |
    sed -u -E '/^[[:space:]]*[A-Za-z0-9_-]{43}[[:space:]]*$/d' | tee "$work/install.log"
shown=0
grep -qF -f "$FP_HOME/runtime/credentials/enrollment-invitation" "$work/install.log" || shown=$?
[[ -s "$FP_HOME/runtime/credentials/enrollment-invitation" && $shown == 1 ]] ||
    { echo 'FAIL the log shows the enrollment invitation, or that could not be checked' >&2; exit 1; }
grep -qF "fp-auth: the local checkout $PWD (FP_COMPONENT_DIR_FP_AUTH)" "$work/install.out" ||
    { echo 'FAIL the installer did not build fp_auth from this checkout' >&2; exit 1; }
image=$(docker image inspect "fuzzypeanut-fp-auth:$(cat "$FP_HOME/tag")" --format '{{.Id}}')
for service in fp-auth admin-auth; do
    container=$(docker ps -q --filter label=com.docker.compose.project=fuzzypeanut \
        --filter "label=com.docker.compose.service=$service" --filter label=com.docker.compose.oneoff=False)
    [[ -n "$container" && "$(docker inspect --format '{{.Image}}' "$container")" == "$image" ]] ||
        { echo "FAIL $service does not run the fp_auth image built from this checkout" >&2; exit 1; }
done
installer health
echo "PASS the platform installed in $(( $(date +%s) - started )) s and both Shells use this fp_auth"

# The controller can attach a workload network during any browser request.
# Use the pinned installer's isolated Chromium network for every phase.
browser_image=fp-ci-browser:local
# shellcheck source=/dev/null
source "$platform/tools/installer/tests/browser.sh"
browser() {
    browser_run \
        -e FP_APP_ORIGIN=https://fp-app.localhost:8443 -e FP_ADMIN_ORIGIN=https://fp-admin.localhost:8444 \
        -e FP_ORGANIZATION=household -v "$state:/state" -v "$evidence:/evidence" \
        -v "$platform/tools/installer/tests/suite-browser.mjs:/fixture-test/test.mjs:ro" -- /fixture-test/test.mjs "$1"
}
invitation() { install -m 0600 "$FP_HOME/runtime/credentials/enrollment-invitation" "$state/enrollment-invitation"; }

step 'Enrolling and signing in with the platform'"'"'s own browser test'
invitation
browser enroll
browser signin
browser apps

step 'Recovering the first administrator'
installer recover-administrator >/dev/null
invitation
browser recover
printf '\nThe pinned platform installs with this fp_auth, and enrollment, sign-in and recovery work in Chromium.\n'
