#!/usr/bin/env bash
# Platform compatibility (pinned suite manifest plus a scheduled run against the latest platform).
#   bash tests/compat.sh          against the platform commit pinned in compat/suite.json
#   bash tests/compat.sh latest   against the newest platform: its latest v* release tag, else main
# Everything runs in pinned containers; the host needs only Docker (with Compose), bash and git.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."
mode=${1:-pinned}
suite() { sed -n "s/.*\"$1\": \"\([^\"]*\)\".*/\1/p" compat/suite.json | head -1; }
repository=$(suite repository)
pinned=$(suite commit)
work=$(mktemp -d "${TMPDIR:-/tmp}/fp-auth-compat.XXXXXXXX")
trap 'rm -rf -- "$work"' EXIT
step() { printf '\n== %s\n' "$*"; }

case "$mode" in
    pinned) commit=$pinned ;;
    latest)
        tag=$(git ls-remote --tags --refs "$repository" 'v*' | sed 's|.*refs/tags/||' | sort -V | tail -1)
        if [[ -n "$tag" ]]; then
            # An annotated tag's peeled entry (^{}) names its commit; a lightweight tag names it directly.
            commit=$(git ls-remote "$repository" "refs/tags/$tag" "refs/tags/$tag^{}" | sort -k2 | tail -1 | cut -f1)
        else
            tag=main
            commit=$(git ls-remote "$repository" refs/heads/main | cut -f1)
        fi
        echo "Latest platform: $tag at $commit (pinned: $pinned)" ;;
    *) echo "usage: bash tests/compat.sh [pinned|latest]" >&2; exit 2 ;;
esac
[[ "$commit" =~ ^[0-9a-f]{40}$ ]] || { echo "FAIL could not resolve the platform commit"; exit 1; }

step "Dependency boundary"
# PRD 0052 acceptance 3: no path, submodule or relative-copy dependency on the platform repository.
if grep -nE '(^|[{ ,])path *=' Cargo.toml || [[ -e .gitmodules ]]; then
    echo "FAIL fp_auth must not depend on platform source by path or submodule"; exit 1
fi
echo "PASS Cargo.toml has no path dependencies and the repository has no submodules"

step "Platform $commit"
git init -q "$work/platform"
git -C "$work/platform" fetch -q --depth 1 "$repository" "$commit"
git -C "$work/platform" -c advice.detachedHead=false checkout -q FETCH_HEAD
echo "PASS fetched the platform at $commit"

step "Conformance against Identity at $commit"
FP_PLATFORM_DIR="$work/platform" bash tests/run.sh
echo "PASS fp_auth conformance with Identity and the PostgreSQL deployment at $commit"

step "Regression tests (tests/compat)"
count=0
for test in tests/compat/*.sh; do
    [[ -e "$test" ]] || continue
    FP_PLATFORM_DIR="$work/platform" FP_PLATFORM_COMMIT="$commit" FP_COMPAT_MODE="$mode" bash "$test"
    echo "PASS $test"
    count=$((count + 1))
done
echo "PASS $count compatibility regression tests"

echo
echo "NOT RUN installation of a released fp_auth by a released platform's installer: neither has published"
echo "        a release yet (PRD 0040, PRD 0052 R-5 and R-6). tests/install.sh installs the pinned platform from"
echo "        source with this fp_auth, in CI."
printf '\nCompatibility checks passed against platform %s (%s).\n' "$commit" "$mode"
