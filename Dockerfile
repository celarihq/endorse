# The image of endorse-server, built by .github/workflows/image.yml.
#
# Both base images are named by digest, so a build of one commit always
# starts from the same files. The first builds the server; the second is
# what it runs in, and has no shell or package manager.

FROM rust:1.100.1-trixie@sha256:df62ac7989cb1de3fe91497ed50fdb5148534baafcb75bdabef0a5f7b965f7a2 AS build

# cargo-about writes out the licences of the crates built into the server,
# which their terms ask to go wherever the program does. The download is
# checked against the checksum its release publishes.
ARG CARGO_ABOUT_VERSION=0.9.3
ARG CARGO_ABOUT_SHA256=3ad1e94ea1e63d69d1961f4fb15ccbbe9575d906111f96d2cb4dce6df48f71b4
RUN set -eux; \
    name="cargo-about-${CARGO_ABOUT_VERSION}-x86_64-unknown-linux-musl"; \
    curl -fsSL -o /tmp/cargo-about.tar.gz \
        "https://github.com/EmbarkStudios/cargo-about/releases/download/${CARGO_ABOUT_VERSION}/${name}.tar.gz"; \
    echo "${CARGO_ABOUT_SHA256}  /tmp/cargo-about.tar.gz" | sha256sum -c -; \
    mkdir /tmp/cargo-about; \
    tar -xzf /tmp/cargo-about.tar.gz -C /tmp/cargo-about; \
    install -m 0755 "$(find /tmp/cargo-about -type f -name cargo-about)" /usr/local/cargo/bin/cargo-about; \
    rm -rf /tmp/cargo-about /tmp/cargo-about.tar.gz; \
    cargo about --version

WORKDIR /src
COPY . .

# Every crate the lock file names, in one step: the two after it use the
# network for nothing. cargo-about reads the whole workspace's dependencies
# before it picks the server's, so it needs more than the build downloads.
RUN cargo fetch --locked
RUN cargo build --release --frozen -p endorse-server

# The notices come from the crates' own files, never from a service. It
# fails if any crate's licence can't be found or isn't one about.toml
# accepts.
RUN cargo about generate --frozen --fail \
        --config about.toml \
        --manifest-path crates/endorse-server/Cargo.toml \
        --output-file THIRD-PARTY-NOTICES.txt \
        about.hbs

# The folder for the audit log, owned by the user the server runs as. A
# volume mounted there for the first time takes that owner.
RUN mkdir -p /out/var/lib/endorse

FROM gcr.io/distroless/cc-debian13:nonroot@sha256:46bae1955087b0be4992274c775bbc94896c664fad4a45c0ab0cbbb6d4cf47ea

LABEL org.opencontainers.image.title="endorse-server" \
      org.opencontainers.image.description="A server that signs for endorse clients with keys it holds" \
      org.opencontainers.image.source="https://github.com/CelariHQ/endorse" \
      org.opencontainers.image.licenses="AGPL-3.0-only"

COPY --from=build /src/target/release/endorse-server /usr/local/bin/endorse-server
COPY --from=build /src/LICENSE /src/THIRD-PARTY-NOTICES.txt /usr/share/doc/endorse-server/
COPY --from=build --chown=nonroot:nonroot /out/var/lib/endorse /var/lib/endorse

ENTRYPOINT ["/usr/local/bin/endorse-server"]
CMD ["--config", "/etc/endorse/endorse-server.toml"]
