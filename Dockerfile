# syntax=docker/dockerfile:1

ARG RUST_VERSION=1.100.1
ARG APP_NAME=rs-auth

################################################################################
FROM rust:${RUST_VERSION}-alpine AS build
ARG APP_NAME
WORKDIR /app

RUN apk add --no-cache \
    clang \
    cmake \
    curl \
    git \
    lld \
    make \
    musl-dev \
    pkgconfig

COPY Cargo.toml Cargo.lock ./
COPY crates ./crates
COPY migrations ./migrations
COPY src ./src

RUN --mount=type=cache,target=/app/target/ \
    --mount=type=cache,target=/usr/local/cargo/git/db \
    --mount=type=cache,target=/usr/local/cargo/registry/ \
    cargo build --locked --release --bin "${APP_NAME}" && \
    cp ./target/release/"${APP_NAME}" /bin/server

################################################################################

FROM alpine:3.24 AS final

ARG UID=10001
RUN apk upgrade --no-cache && \
    apk add --no-cache postgresql18-client && \
    adduser \
    --disabled-password \
    --gecos "" \
    --home "/nonexistent" \
    --shell "/sbin/nologin" \
    --no-create-home \
    --uid "${UID}" \
    appuser

COPY --from=build /bin/server /bin/server

RUN chmod +x /bin/server && \
    mkdir -p /var/backups/rs-auth && \
    chown appuser:appuser /var/backups/rs-auth

USER appuser

CMD ["/bin/server"]
