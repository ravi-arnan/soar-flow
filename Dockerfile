# ============================================================
# soar-flow (z8run fork) – Multi-stage single-binary Docker build
# Stage 1: Build React frontend
# Stage 2: Build Rust backend with embedded UI (--features embed-ui)
# Stage 3: Minimal runtime image (single binary + SQLite)
# ============================================================

# ── Stage 1: Frontend build ─────────────────────────────────
FROM node:24-bookworm-slim AS frontend-builder

WORKDIR /build/frontend

COPY frontend/package.json frontend/package-lock.json* ./
RUN npm ci

COPY frontend/ .
RUN npm run build

# ── Stage 2: Rust build ─────────────────────────────────────
FROM rust:1-bookworm AS backend-builder

ARG CARGO_BUILD_JOBS=2
ENV CARGO_BUILD_JOBS=${CARGO_BUILD_JOBS}

WORKDIR /build

# Cache dependencies first (without embed-ui so build.rs skips dist check)
COPY Cargo.toml Cargo.lock ./
COPY crates/z8run-core/Cargo.toml       crates/z8run-core/Cargo.toml
COPY crates/z8run-api/Cargo.toml        crates/z8run-api/Cargo.toml
COPY crates/z8run-storage/Cargo.toml    crates/z8run-storage/Cargo.toml
COPY crates/z8run-runtime/Cargo.toml    crates/z8run-runtime/Cargo.toml
COPY bins/z8run-cli/Cargo.toml          bins/z8run-cli/Cargo.toml

# Create dummy src files so cargo can resolve deps
RUN mkdir -p crates/z8run-core/src      && echo "" > crates/z8run-core/src/lib.rs && \
    mkdir -p crates/z8run-api/src       && echo "" > crates/z8run-api/src/lib.rs && \
    mkdir -p crates/z8run-storage/src   && echo "" > crates/z8run-storage/src/lib.rs && \
    mkdir -p crates/z8run-runtime/src   && echo "" > crates/z8run-runtime/src/lib.rs && \
    mkdir -p bins/z8run-cli/src         && echo "fn main(){}" > bins/z8run-cli/src/main.rs

RUN cargo build --release --bin z8run 2>/dev/null || true

# Copy built frontend so z8run-api/build.rs embeds it into the binary
COPY --from=frontend-builder /build/frontend/dist /build/frontend/dist

# Now copy real source and build single binary with embedded UI
COPY crates/ crates/
COPY bins/   bins/

# Invalidate cargo cache for ALL crates (dummy libs must be recompiled)
RUN find crates/ bins/ -name "*.rs" -exec touch {} + && \
    cargo build --release --bin z8run --features embed-ui

# ── Stage 3: Runtime ────────────────────────────────────────
FROM debian:bookworm-slim AS runtime

RUN apt-get update && \
    apt-get install -y --no-install-recommends \
        ca-certificates \
        libssl3 \
        curl \
    && rm -rf /var/lib/apt/lists/*

# Non-root user
RUN groupadd -r z8run && useradd -r -g z8run -m z8run

WORKDIR /app

# Copy single binary (frontend UI already embedded via embed-ui)
COPY --from=backend-builder /build/target/release/z8run /app/z8run

# Data directory
RUN mkdir -p /app/data /app/data/plugins && chown -R z8run:z8run /app

USER z8run

# Defaults
ENV Z8_PORT=7700 \
    Z8_BIND=0.0.0.0 \
    Z8_DATA_DIR=/app/data \
    Z8_DB_URL=sqlite:///app/data/soar-flow.db?mode=rwc \
    Z8_LOG_LEVEL=info

EXPOSE 7700

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD curl -f http://localhost:7700/healthz || exit 1

ENTRYPOINT ["/app/z8run"]
CMD ["serve"]
