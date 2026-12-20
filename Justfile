set dotenv-load

default:
    @just --list

# Build release binary and run mcp-bash-remote in foreground (stops stale instances first)
run:
    #!/usr/bin/env bash
    set -euo pipefail
    pkill -f "tsx src/index.ts" 2>/dev/null || true
    pkill -x mcp-bash-remote 2>/dev/null || true
    cargo build --release
    exec ./target/release/mcp-bash-remote

# Build optimized release binary
build:
    cargo build --release

# Run unit tests
test:
    cargo test

# Inspect local /healthz monitor & Tailscale Funnel status
health:
    @curl -fsS "http://127.0.0.1:${PORT:-8767}/healthz" | python3 -m json.tool
