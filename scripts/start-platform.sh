#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

if [[ -x "$ROOT_DIR/.toolchains/bin/cargo" ]]; then
  CARGO_BIN="$ROOT_DIR/.toolchains/bin/cargo"
else
  CARGO_BIN="cargo"
fi

if [[ -x "$ROOT_DIR/.toolchains/bin/npm" ]]; then
  NPM_BIN="$ROOT_DIR/.toolchains/bin/npm"
else
  NPM_BIN="npm"
fi

if [[ ! -f "$ROOT_DIR/frontend-react/dist/index.html" ]]; then
  echo "[CyberTrace] Building production React SOC dashboard..."
  "$NPM_BIN" run build --prefix "$ROOT_DIR/frontend-react"
fi

echo "[CyberTrace] Starting CyberTrace Intelligence Core Platform on http://127.0.0.1:${CYBERTRACE_PORT:-8080} ..."
export CYBERTRACE_BIND_ADDR="${CYBERTRACE_BIND_ADDR:-0.0.0.0:${CYBERTRACE_PORT:-8080}}"
if [[ "${1:-}" == "--release" ]]; then
  exec "$CARGO_BIN" run --release --manifest-path "$ROOT_DIR/backend-rust/Cargo.toml"
else
  exec "$CARGO_BIN" run --manifest-path "$ROOT_DIR/backend-rust/Cargo.toml"
fi
