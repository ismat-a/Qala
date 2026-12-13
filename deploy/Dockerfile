# Production image: builds the qala binary and runs it as an unprivileged user on a small base.
#   docker build -f deploy/Dockerfile -t qala .
#   docker run --env-file /etc/qala/env -p 127.0.0.1:8080:8080 qala
# Configuration comes only from the environment (docs/deploy.md); nothing secret is baked in.

FROM rust:1.100.0-bookworm AS build
WORKDIR /src
COPY . .
RUN cargo build --release --locked -p qala-cli \
 && install -m 0755 target/release/qala /usr/local/bin/qala

FROM debian:bookworm-slim
RUN apt-get update \
 && apt-get install -y --no-install-recommends ca-certificates \
 && rm -rf /var/lib/apt/lists/* \
 && useradd --system --uid 10001 --home-dir /var/lib/qala --create-home qala
COPY --from=build /usr/local/bin/qala /usr/local/bin/qala
USER qala
WORKDIR /var/lib/qala
EXPOSE 8080
# Inside a container the listener must not be loopback; publish the port only to the proxy.
ENTRYPOINT ["qala"]
CMD ["serve", "--listen", "0.0.0.0:8080"]
