#!/usr/bin/env bash
# PRD 0052 R-5. Native, local-only release rehearsal. No credentials or registry writes.
set -euo pipefail
cd "$(dirname "$0")/.."
case "${1:-}" in
    amd64|arm64|index|index-amd64) arch=$1 ;;
    *) echo 'Usage: bash tools/candidate.sh amd64|arm64, index-amd64 AMD64 NUMBER or index AMD64 ARM64 NUMBER' >&2; exit 2 ;;
esac
revision=$(git rev-parse HEAD)
python=python@sha256:168d3a5d10f2152f8e8d77b6843ac82c22a846cfefeef7afdf9aa630404e82a7
scanner=aquasec/trivy@sha256:6c905f47039ccead7e05e9c452b9a880e02d5a410d7eb6b70fa71fd9f7f54a36
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
source="$work/source/components/fp-auth"
mkdir -p "$source" "$work/oci"
git archive "$revision" | tar -x -C "$source"
# Reuse the release tooling from the compatibility pin. The source tree for
# the license inventory contains only this provider and its locked graph.
platform=$(jq -er '.platform.commit' "$source/compat/suite.json")
[[ "$platform" =~ ^[0-9a-f]{40}$ ]]
git init -q "$work/platform"
git -C "$work/platform" remote add origin https://github.com/fuzzypeanut/fuzzypeanut
git -C "$work/platform" fetch -q --depth=1 --filter=blob:none origin "$platform"
git -C "$work/platform" checkout -q "$platform" -- tools/distribution/{notices.sh,notices,describe_image.py,release-image.py}
distribution=$work/platform/tools/distribution
if [[ "$arch" == index || "$arch" == index-amd64 ]]; then
    arm_mount=()
    if [[ "$arch" == index ]]; then
        [[ $# == 4 && "$4" =~ ^[1-9][0-9]*$ ]] || { echo 'Usage: bash tools/candidate.sh index AMD64 ARM64 NUMBER' >&2; exit 2; }
        arm_mount=(-v "$(realpath "$3"):/arm64:ro")
        number=$4
    else
        [[ $# == 3 && "$3" =~ ^[1-9][0-9]*$ ]] || { echo 'Usage: bash tools/candidate.sh index-amd64 AMD64 NUMBER' >&2; exit 2; }
        number=$3
    fi
    mkdir "${FP_CANDIDATE_OUT:?Set FP_CANDIDATE_OUT to a new directory}"
    docker run --rm -i --user "$(id -u):$(id -g)" --network none --read-only --cap-drop ALL \
        --security-opt no-new-privileges --tmpfs /tmp:rw,noexec,nosuid,size=32m,mode=1777 \
        -v "$(realpath "$2"):/amd64:ro" "${arm_mount[@]}" -v "$source:/source:ro" \
        -v "$distribution/release-image.py:/merge.py:ro" -v "$FP_CANDIDATE_OUT:/candidate" \
        "$python" sh -se -- "$revision" "$number" "$arch" <<'INDEX'
revision=$1
number=$2
target=$3
base=$(python -c 'import tomllib; print(tomllib.load(open("/source/Cargo.toml", "rb"))["package"]["version"])')
set -- merge fp-auth "$base-dev.$number" https://github.com/fuzzypeanut/fp-auth "$revision" /amd64/fp-auth.oci.tar
if [ "$target" = index-amd64 ]; then
    set -- --amd64-only "$@"
else
    set -- "$@" /arm64/fp-auth.oci.tar
fi
digest=$(python -B /merge.py "$@" /candidate/layout)
cd /candidate/layout
python -B /source/tools/check-candidate.py "$target" "$revision"
# Sign the actual image index. The OCI layout's index.json only points at it.
index="blobs/sha256/${digest#sha256:}"
sh /source/tools/test-sign-index.sh "$index" /candidate
echo "PASS fp-auth $target $digest for $revision (test key only)"
INDEX
    exit 0
fi
cp "$source/LICENSE" "$source/NOTICE" "$work/source/"
bash "$distribution/notices.sh" "$work/source" fp-auth "$arch" "$work/notices"
cp "$source/Dockerfile" "$work/Dockerfile"
printf '\nCOPY --from=fp-notices / /usr/share/licenses/fuzzypeanut/fp-auth/\n' >>"$work/Dockerfile"
# The classic Docker image store cannot export attestations. Use an isolated
# builder on both developer machines and hosted runners.
builder="fp-auth-candidate-${work##*.}"
docker buildx create --name "$builder" --driver docker-container >/dev/null
trap 'docker buildx rm "$builder" >/dev/null; rm -rf -- "$work"' EXIT
export SOURCE_DATE_EPOCH
SOURCE_DATE_EPOCH=$(git log -1 --format=%ct "$revision")
docker buildx build --builder "$builder" --platform "linux/$arch" --tag "ghcr.io/fuzzypeanut/fp-auth:git-$revision" --provenance=mode=max --sbom=true \
    --label "org.opencontainers.image.revision=$revision" \
    --label "org.opencontainers.image.description=FuzzyPeanut fp-auth: development release, not for production" \
    --label org.opencontainers.image.source=https://github.com/fuzzypeanut/fp-auth \
    --label org.opencontainers.image.licenses=Apache-2.0 \
    --build-context "fp-notices=$work/notices" --file "$work/Dockerfile" \
    --output "type=oci,dest=$work/image.tar,rewrite-timestamp=true" "$source"
tar -xf "$work/image.tar" -C "$work/oci"
docker run --rm --cap-drop ALL --security-opt no-new-privileges -v "$work/oci:/image:ro" "$scanner" \
    image --no-progress --input /image --scanners vuln --severity HIGH,CRITICAL --exit-code 1 \
    --format json --list-all-pkgs >"$work/report.json"
jq -e '[.Results[] | select(.Type == "rustbinary") | .Packages[]] | length > 0' "$work/report.json" >/dev/null ||
    { echo "No Rust dependency inventory in scan" >&2; exit 1; }
docker run --rm -i --network none --read-only --cap-drop ALL --security-opt no-new-privileges \
    --tmpfs /tmp:rw,noexec,nosuid,size=16m -v "$work/oci:/image:ro" -v "$source/tools:/tools:ro" \
    -v "$work/image.tar:/candidate.tar:ro" -v "$distribution/describe_image.py:/describe_image.py:ro" \
    "$python" sh -se -- "$arch" "$revision" <<'CHECK'
(cd /image && python -B /tools/check-candidate.py "$1" "$2")
# Require the full notice bundle and its target dependencies in BuildKit's SPDX attestation.
python -B /describe_image.py /candidate.tar "$1" "$2"
sh /tools/test-sign-index.sh /image/index.json /tmp
CHECK
if [[ -n "${FP_CANDIDATE_OUT:-}" ]]; then
    mkdir "$FP_CANDIDATE_OUT"
    tar --sort=name --owner=0 --group=0 --numeric-owner --mtime="@$SOURCE_DATE_EPOCH" \
        -cf "$FP_CANDIDATE_OUT/fp-auth.notices.tar" -C "$work/notices" .
    mv "$work/report.json" "$FP_CANDIDATE_OUT/fp-auth.vulnerabilities.json"
    mv "$work/image.tar" "$FP_CANDIDATE_OUT/fp-auth.oci.tar"
fi
echo "PASS linux/$arch candidate $revision (test key only)"
