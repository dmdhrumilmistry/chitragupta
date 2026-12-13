# syntax=docker/dockerfile:1

# ---- build ----
FROM rust:1-bookworm AS build
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY src ./src
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/src/target \
    cargo build --release --locked --bin chitragupta \
    && cp target/release/chitragupta /usr/local/bin/chitragupta

# ---- runtime ----
FROM debian:bookworm-slim
# git: Kubera reads repository history with it. ca-certificates: TLS to
# GitHub and to the APIs that verify found secrets.
RUN apt-get update \
    && apt-get install -y --no-install-recommends git ca-certificates tini \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --create-home --uid 10001 chitragupta
COPY --from=build /usr/local/bin/chitragupta /usr/local/bin/chitragupta
USER chitragupta
WORKDIR /home/chitragupta
ENV BIND=0.0.0.0:8000 \
    LOG_FORMAT=json
EXPOSE 8000
ENTRYPOINT ["/usr/bin/tini", "--", "chitragupta"]
CMD ["serve"]
