#!/bin/sh
# Run only in the candidate check container, whose /tmp is a private tmpfs.
set -eu
index=$1 out=$2
openssl genpkey -algorithm ED25519 -out /tmp/test.key
openssl pkey -in /tmp/test.key -pubout -out "$out/test.pub"
openssl pkeyutl -sign -rawin -inkey /tmp/test.key -in "$index" -out "$out/index.sig"
verify() { openssl pkeyutl -verify -rawin -pubin -inkey "$out/test.pub" -in "$1" -sigfile "$out/index.sig"; }
verify "$index"
cp "$index" /tmp/changed
printf ' ' >>/tmp/changed
if verify /tmp/changed >/dev/null 2>&1; then echo 'Changed index accepted' >&2; exit 1; fi
