FROM rust:1-slim-trixie AS build
# rusqlite's "bundled" feature compiles SQLite from source, so a C compiler is needed
RUN apt-get update \
    && apt-get install -y --no-install-recommends build-essential \
    && rm -rf /var/lib/apt/lists/*
WORKDIR /app
COPY Cargo.toml Cargo.lock ./
COPY src ./src
RUN cargo build --release

FROM debian:trixie-slim
# SQLite database lives here; compose mounts a named volume at /data
RUN mkdir -p /data && chown nobody:nogroup /data
COPY --from=build /app/target/release/api /usr/local/bin/api
USER nobody
CMD ["api"]