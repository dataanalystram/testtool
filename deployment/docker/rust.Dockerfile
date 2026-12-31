# syntax=docker/dockerfile:1.12
# Axiom API server and worker images (M8).
#   docker build -f deployment/docker/rust.Dockerfile --target server -t axiom-server .
#   docker build -f deployment/docker/rust.Dockerfile --target worker -t axiom-worker .
# Base images are pinned by digest. Runtime: distroless cc (glibc + libgcc + CA certificates),
# non-root (uid 65532), no shell, no package manager. The binaries never enable `test-impls`
# (the integration guards enforce it; axiom-config refuses such a binary outside local profiles).

FROM docker.io/library/rust:1.101.0-bookworm@sha256:2c873f08f668851095c2df73442a1a3097ba696d5a3ad46b05b52b69cf6b2e19 AS build
WORKDIR /src
ENV CARGO_TERM_COLOR=never CARGO_INCREMENTAL=0 RUSTUP_TOOLCHAIN=1.101.0
COPY . .
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/src/target \
    cargo build --release --locked -p axiom-server --bins \
 && mkdir -p /out \
 && cp target/release/axiom-server target/release/axiom-worker /out/

# M0.5: distroless Debian 12 images are deprecated and no longer rebuilt (upstream issue
# GoogleContainerTools/distroless#2129, builds removed Sept 2026), so no fixed debian12 digest will
# ever be published. Runtime moved to the supported Debian 13 cc image (index digest read from
# gcr.io on 31 Dec 2026). The binaries are built on bookworm (glibc 2.36) and run on trixie's newer
# glibc (backward compatible).
FROM gcr.io/distroless/cc-debian13:nonroot@sha256:147226966a55b5d45e282d5c504872f2b0abcc2ef2a3a7eba44f8e175f872bdd AS runtime-base
LABEL org.opencontainers.image.source="https://github.com/dataanalystram/testtool" \
      org.opencontainers.image.licenses="LicenseRef-Axiom-Proprietary"
USER 65532:65532
ENV RUST_LOG=info AXIOM_BIND_ADDR=0.0.0.0:8080 AXIOM_ADMIN_ADDR=0.0.0.0:9090

FROM runtime-base AS server
LABEL org.opencontainers.image.title="axiom-server"
COPY --from=build --chown=0:0 --chmod=0555 /out/axiom-server /usr/local/bin/axiom-server
USER 65532:65532
EXPOSE 8080 9090
HEALTHCHECK NONE
ENTRYPOINT ["/usr/local/bin/axiom-server"]
CMD ["serve"]

FROM runtime-base AS worker
LABEL org.opencontainers.image.title="axiom-worker"
COPY --from=build --chown=0:0 --chmod=0555 /out/axiom-worker /usr/local/bin/axiom-worker
USER 65532:65532
EXPOSE 9090
HEALTHCHECK NONE
ENTRYPOINT ["/usr/local/bin/axiom-worker"]
