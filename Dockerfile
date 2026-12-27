# fp_auth workload image: a static musl binary in an empty (scratch) image.
# Builds natively for the runner's architecture; CI currently builds linux/amd64 (#246).
FROM rust@sha256:c0a38f5662afdb298898da1d70b909af4bda4e0acff2dc52aea6360a9b9c6956 AS build
ENV CARGO_BUILD_JOBS=4
WORKDIR /src
RUN apt-get update && apt-get install -y --no-install-recommends musl-tools=1.2.5-3.1~deb13u1 && rm -rf /var/lib/apt/lists/*
RUN cargo install --locked cargo-auditable@0.7.8
COPY Cargo.toml Cargo.lock ./
COPY migrations/ migrations/
COPY src/ src/
RUN target="$(uname -m)-unknown-linux-musl" && \
    rustup target add "$target" && \
    CC=musl-gcc cargo auditable build --target "$target" --locked --release && \
    install -m 0555 "target/$target/release/fp-auth" /fp-auth

FROM scratch
COPY --from=build /fp-auth /usr/local/bin/fp-auth
COPY LICENSE NOTICE THIRD_PARTY_LICENSES.md /usr/share/licenses/fp-auth/
USER 999:999
EXPOSE 8443
ENTRYPOINT ["/usr/local/bin/fp-auth"]
