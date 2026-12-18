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
COPY packaging/web ./packaging/web
RUN sed -i 's#members = .*#members = ["crates/tether-proto", "crates/tether-web", "crates/tether-console"]#' Cargo.toml \
 && sh packaging/web/build.sh /web

FROM debian:bookworm-slim
# CA roots for outbound TLS (sign-in providers later), taken from the build image.
COPY --from=build /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt
RUN useradd -r -u 10001 -d /data tether && mkdir -p /data && chown tether /data
COPY --from=build /src/target/release/tetherd /usr/local/bin/tetherd
COPY --from=web /web /usr/share/tether/web
USER tether
ENV TETHER_DATA=/data TETHER_BIND=0.0.0.0:21800
VOLUME /data
EXPOSE 21800
HEALTHCHECK --interval=30s --timeout=3s CMD ["bash", "-c", "exec 3<>/dev/tcp/127.0.0.1/21800"]
ENTRYPOINT ["/usr/local/bin/tetherd"]
