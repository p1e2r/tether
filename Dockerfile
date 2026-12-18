# Tether server image: tetherd and the web client it serves at /web/.
FROM rust:1-bookworm AS build
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY crates ./crates
# Only the server and the protocol are needed in the image.
RUN sed -i 's#members = .*#members = ["crates/tether-proto", "crates/tetherd"]#' Cargo.toml \
 && cargo build --release -p tetherd

# The web client and the console's script: crates/tether-web and
# crates/tether-console built to WebAssembly.
FROM rust:1-bookworm AS web
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY crates ./crates
RUN sed -i 's#members = .*#members = ["crates/tether-proto", "crates/tether-web", "crates/tether-console", "crates/xtask"]#' Cargo.toml \
 && cargo run -q -p xtask -- web /web

# An empty /data owned by the server's user, for the final image (it has no
# shell to make one).
FROM debian:bookworm-slim AS data
RUN mkdir -p /data && chown 10001:10001 /data && chmod 700 /data

# Distroless: glibc, CA roots and nothing else (no shell or package manager),
# about 50 MB smaller than debian-slim. User 10001 as before, so existing
# data volumes keep working.
FROM gcr.io/distroless/cc-debian12
COPY --from=data --chown=10001:10001 /data /data
COPY --from=build /src/target/release/tetherd /usr/local/bin/tetherd
COPY --from=web /web /usr/share/tether/web
USER 10001:10001
ENV TETHER_DATA=/data TETHER_BIND=0.0.0.0:21800
VOLUME /data
EXPOSE 21800 21800/udp
HEALTHCHECK --interval=30s --timeout=3s CMD ["/usr/local/bin/tetherd", "health"]
ENTRYPOINT ["/usr/local/bin/tetherd"]
