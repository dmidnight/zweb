FROM rust:1.96-bookworm AS build
WORKDIR /receiver
COPY apps/orchard/Cargo.toml apps/orchard/Cargo.lock ./
COPY apps/orchard/src src
COPY apps/orchard/tests tests
RUN cargo test --locked && cargo build --release --locked --bin web5-orchard

FROM debian:bookworm-slim
COPY --from=build /receiver/target/release/web5-orchard /usr/local/bin/
USER 1000:1000
CMD ["web5-orchard","serve"]
