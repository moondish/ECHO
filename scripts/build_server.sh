#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

FEATURES="store-sqlite,store-mariadb-redis"
SKIP_TESTS=0
OFFLINE_ARGS=()

usage() {
  cat <<'EOF'
Usage: ./scripts/build_server.sh [OPTIONS]

Build ECHO v2.2 echo-server (release) with static checks and tests.

Options:
  --all-stores      Build with both store-sqlite and store-mariadb-redis (default; supports SQLite + real MySQL/MariaDB + Redis)
  --sqlite          Build with SQLite WAL persistence tier only
  --mariadb-redis   Build with MySQL/MariaDB + Redis persistence tier only
  --skip-tests      Skip clippy and cargo test for faster incremental builds
  --offline         Pass --offline to cargo (no network access)
  -h, --help        Show this help message
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --sqlite)
      FEATURES="store-sqlite"
      shift
      ;;
    --mariadb-redis)
      FEATURES="store-mariadb-redis"
      shift
      ;;
    --all-stores)
      FEATURES="store-sqlite,store-mariadb-redis"
      shift
      ;;
    --skip-tests)
      SKIP_TESTS=1
      shift
      ;;
    --offline)
      OFFLINE_ARGS=(--offline)
      shift
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo "ERROR: unknown option '$1'" >&2
      usage >&2
      exit 1
      ;;
  esac
done

if ! command -v cargo >/dev/null 2>&1; then
  echo "ERROR: cargo not found in PATH." >&2
  exit 1
fi

cd "$ROOT_DIR"

FEATURE_ARGS=(--no-default-features --features "$FEATURES")

if [[ "$SKIP_TESTS" -eq 0 ]]; then
  echo "==> [1/4] Running cargo clippy for echo-server (features: $FEATURES)..."
  cargo clippy -p echo-server --all-targets "${FEATURE_ARGS[@]}" "${OFFLINE_ARGS[@]}" -- -D warnings

  echo "==> [2/4] Running echo-server unit & persistence tests..."
  cargo test -p echo-server "${FEATURE_ARGS[@]}" "${OFFLINE_ARGS[@]}"
else
  echo "==> [1/4] Skipping clippy (--skip-tests)"
  echo "==> [2/4] Skipping tests (--skip-tests)"
fi

echo "==> [3/4] Building echo-server release binary (features: $FEATURES)..."
cargo build --release -p echo-server "${FEATURE_ARGS[@]}" "${OFFLINE_ARGS[@]}"

BIN_PATH="$ROOT_DIR/target/release/echo-server"
if [[ ! -x "$BIN_PATH" ]]; then
  echo "ERROR: expected release binary not found at $BIN_PATH" >&2
  exit 1
fi

echo "==> [4/4] Verifying release artifact..."
ls -lh "$BIN_PATH"
if command -v sha256sum >/dev/null 2>&1; then
  sha256sum "$BIN_PATH"
fi

echo ""
echo "Server build succeeded!"
echo "Binary:   $BIN_PATH"
echo "Features: $FEATURES"
echo ""
echo "Run (SQLite single-node):"
echo "  $BIN_PATH --bind 127.0.0.1:7443 --db ./echo-server.db"
echo "Run (stateless public rendezvous):"
echo "  $BIN_PATH --bind 0.0.0.0:7443 --public-rendezvous"
