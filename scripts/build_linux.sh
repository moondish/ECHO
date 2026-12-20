#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
APP_DIR="$ROOT_DIR/apps/echo_flutter"

export PATH="/opt/flutter/bin:$HOME/sdk/flutter/bin:$PATH"

if ! command -v flutter >/dev/null 2>&1; then
  echo "ERROR: flutter not found in PATH." >&2
  exit 1
fi

echo "==> [1/6] Building 6 ECHO v2.1 Rust native dynamic libraries (release)..."
cd "$ROOT_DIR"
cargo build --release \
  -p echo-bridge \
  -p echo-crypto \
  -p echo-storage \
  -p echo-net \
  -p echo-av \
  -p echo-wasm-host \
  --lib

echo "==> [2/6] Verifying zero leaked sqlite3_* symbols in libecho_storage.so..."
if nm -D target/release/libecho_storage.so | grep -q sqlite3_; then
  echo "ERROR: sqlite3_* symbols leaked from libecho_storage.so!" >&2
  exit 1
fi
echo "OK: zero sqlite3_* symbols exported"

echo "==> [3/6] Ensuring Linux Flutter runner scaffold exists..."
cd "$APP_DIR"
if [ ! -f "linux/CMakeLists.txt" ]; then
  flutter create . --platforms=linux --org org.echo --project-name echo_flutter
  rm -f test/widget_test.dart
fi

if ! grep -q "echo_native_libs.cmake" linux/CMakeLists.txt; then
  printf '\ninclude(echo_native_libs.cmake)\n' >> linux/CMakeLists.txt
fi

echo "==> [4/6] Fetching Dart/Flutter packages..."
flutter pub get

echo "==> [5/6] Running flutter analyze & flutter test..."
flutter analyze
flutter test

echo "==> [6/6] Building Linux release bundle..."
flutter build linux --release

BUNDLE_LIB_DIR="$APP_DIR/build/linux/x64/release/bundle/lib"
mkdir -p "$BUNDLE_LIB_DIR"
install -m 755 "$ROOT_DIR/target/release/"libecho_{bridge,crypto,storage,net,av,wasm_runtime}.so "$BUNDLE_LIB_DIR/"

echo ""
echo "Build succeeded!"
echo "Binary: $APP_DIR/build/linux/x64/release/bundle/echo_flutter"
