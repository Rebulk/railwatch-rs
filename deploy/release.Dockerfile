# Keep the cross-linker pinned. Its bundled Rust 1.93 predates Laravel Rust.
FROM ghcr.io/rust-cross/cargo-zigbuild@sha256:d8313491ec5798de0633fdc1c5753761bff79967bea69076020dc78121b2cca8

# Match CI. Install once as root so both release builds can run as the
# checkout owner with read-only access to the toolchain.
ENV RUSTUP_TOOLCHAIN=1.99.1
RUN rustup toolchain install 1.99.1 --profile minimal --no-self-update \
    --target x86_64-unknown-linux-musl,aarch64-unknown-linux-musl
