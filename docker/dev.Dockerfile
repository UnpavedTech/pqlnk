FROM rust:1-bookworm
RUN apt-get update && apt-get install -y --no-install-recommends jq sqlite3 && rm -rf /var/lib/apt/lists/*
RUN rustup component add clippy rustfmt
