FROM oven/bun:1.4.5 AS console
ARG ZWEB_BRAND=Zweb
WORKDIR /app
COPY package.json bun.lock ./
COPY apps apps
COPY packages packages
COPY tools tools
COPY examples examples
RUN --mount=type=cache,target=/root/.bun/install/cache bun install --frozen-lockfile
RUN bun run apps/console/build.ts

FROM rust:1.96-bookworm AS native
WORKDIR /app
COPY crates/proofs crates/proofs
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/app/crates/proofs/target,sharing=locked \
    cargo build --locked --release --manifest-path crates/proofs/Cargo.toml --bin zweb-proofs \
    && install -m 0755 crates/proofs/target/release/zweb-proofs /usr/local/bin/zweb-proofs
COPY crates/identity crates/identity
COPY crates/authority crates/authority
COPY crates/hybrid-signature crates/hybrid-signature
COPY crates/discovery crates/discovery
COPY backend backend
COPY db db
COPY examples examples
# Rebuild the application even on a checkout with mtimes older than the Cargo cache.
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/app/backend/target,sharing=locked \
    touch backend/src/main.rs \
    && cargo build --locked --release --manifest-path backend/Cargo.toml --bin web5 \
    && install -m 0755 backend/target/release/web5 /usr/local/bin/web5

FROM debian:bookworm-slim
WORKDIR /app
COPY --from=native /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/
COPY --from=native /usr/local/bin/zweb-proofs /usr/local/bin/
COPY --from=native /usr/local/bin/web5 /usr/local/bin/
COPY --from=console /app/apps/console/dist apps/console/dist
RUN ln -s /usr/local/bin/web5 /usr/local/bin/zweb-node && install -d -m 0700 -o 1000 -g 1000 /data
ENV HOST=0.0.0.0 PORT=4180 DATA_DIR=/data/realm WEB5_PRODUCTION=1
USER 1000:1000
EXPOSE 4180
CMD ["zweb-node","serve"]
