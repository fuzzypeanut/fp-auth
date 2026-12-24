#!/usr/bin/env bash
# PRD 0052 R-5. Native, local-only release rehearsal. No credentials or registry writes.
set -euo pipefail
cd "$(dirname "$0")/.."
case "${1:-}" in amd64|arm64) arch=$1 ;; *) echo 'Usage: bash tools/candidate.sh amd64|arm64' >&2; exit 2 ;; esac
revision=$(git rev-parse HEAD)
python=python@sha256:168d3a5d10f2152f8e8d77b6843ac82c22a846cfefeef7afdf9aa630404e82a7
scanner=aquasec/trivy@sha256:6c905f47039ccead7e05e9c452b9a880e02d5a410d7eb6b70fa71fd9f7f54a36
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
mkdir "$work/source" "$work/oci"
git archive "$revision" | tar -x -C "$work/source"
# The classic Docker image store cannot export attestations. Use an isolated
# builder on both developer machines and hosted runners.
builder="fp-auth-candidate-${work##*.}"
docker buildx create --name "$builder" --driver docker-container >/dev/null
trap 'docker buildx rm "$builder" >/dev/null; rm -rf -- "$work"' EXIT
docker buildx build --builder "$builder" --platform "linux/$arch" --tag "ghcr.io/fuzzypeanut/fp-auth:git-$revision" --provenance=mode=max --sbom=true \
    --label "org.opencontainers.image.revision=$revision" \
    --label org.opencontainers.image.source=https://github.com/fuzzypeanut/fp-auth \
    --label org.opencontainers.image.licenses=Apache-2.0 \
    --output "type=oci,dest=$work/image.tar" "$work/source"
tar -xf "$work/image.tar" -C "$work/oci"
docker run --rm --cap-drop ALL --security-opt no-new-privileges -v "$work/oci:/image:ro" "$scanner" \
    image --no-progress --input /image --scanners vuln --severity HIGH,CRITICAL --exit-code 1 \
    --format json --list-all-pkgs >"$work/report.json"
jq -e '[.Results[] | select(.Type == "rustbinary") | .Packages[]] | length > 0' "$work/report.json" >/dev/null ||
    { echo "No Rust dependency inventory in scan" >&2; exit 1; }
docker run --rm -i --network none --read-only --cap-drop ALL --security-opt no-new-privileges \
    --tmpfs /tmp:rw,noexec,nosuid,size=16m -v "$work/oci:/image:ro" -v "$work/source/tools:/tools:ro" \
    "$python" sh -se -- "$arch" "$revision" <<'CHECK'
python -B /tools/check-candidate.py "$1" "$2"
cd /tmp
openssl genpkey -algorithm ED25519 -out test.key
openssl pkey -in test.key -pubout -out test.pub
openssl pkeyutl -sign -rawin -inkey test.key -in /image/index.json -out signature
verify() { openssl pkeyutl -verify -rawin -pubin -inkey test.pub -in "$1" -sigfile signature; }
verify /image/index.json
cp /image/index.json changed
printf ' ' >>changed
if verify changed >/dev/null 2>&1; then echo 'Changed index accepted' >&2; exit 1; fi
CHECK
echo "PASS linux/$arch candidate $revision (test key only)"
