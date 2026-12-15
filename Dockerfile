# Tether server image.
FROM rust:1-bookworm AS build
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY crates ./crates
# Only the server and the protocol are needed in the image.
RUN sed -i 's#members = .*#members = ["crates/tether-proto", "crates/tetherd"]#' Cargo.toml \
 && cargo build --release -p tetherd

FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates && rm -rf /var/lib/apt/lists/* \
 && useradd -r -u 10001 -d /data tether && mkdir -p /data && chown tether /data
COPY --from=build /src/target/release/tetherd /usr/local/bin/tetherd
USER tether
ENV TETHER_DATA=/data TETHER_BIND=0.0.0.0:21800
VOLUME /data
EXPOSE 21800
HEALTHCHECK --interval=30s --timeout=3s CMD ["/bin/sh", "-c", "exec 3<>/dev/tcp/127.0.0.1/21800 || exit 1"]
ENTRYPOINT ["/usr/local/bin/tetherd"]
