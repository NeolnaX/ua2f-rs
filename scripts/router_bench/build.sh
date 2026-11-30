#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
BUILD_DIR="${BENCH_BUILD_DIR:-/tmp/ua2f-router-bench-build}"

while [ "$#" -gt 0 ]; do
    case "$1" in
        --build-dir)
            shift
            [ "$#" -gt 0 ] || { echo "error: --build-dir requires a path" >&2; exit 2; }
            BUILD_DIR="$1"
            ;;
        -h|--help)
            echo "Usage: $0 [--build-dir <DIR>]"
            echo "Env:   BENCH_BUILD_DIR (default: /tmp/ua2f-router-bench-build)"
            exit 0
            ;;
        *)
            echo "error: unknown option: $1" >&2
            exit 2
            ;;
    esac
    shift
done

mkdir -p "$BUILD_DIR"
BUILD_DIR="$(cd "$BUILD_DIR" && pwd)"

# Guard against polluting the repository with target/ or compiled binaries
case "$BUILD_DIR" in
    "$SCRIPT_DIR"|"$SCRIPT_DIR"/*)
        echo "error: BUILD_DIR ($BUILD_DIR) must be outside scripts/router_bench/" >&2
        exit 1
        ;;
esac

export CARGO_TARGET_DIR="$BUILD_DIR/target"

if ! rustup target list --installed | grep -qx "aarch64-unknown-linux-musl"; then
    echo "error: rust target 'aarch64-unknown-linux-musl' is not installed" >&2
    echo "hint:  rustup target add aarch64-unknown-linux-musl" >&2
    exit 1
fi

echo "==> Build dir:       $BUILD_DIR"
echo "==> CARGO_TARGET_DIR: $CARGO_TARGET_DIR"

echo "==> [1/3] Building bench_srv for aarch64-unknown-linux-musl (static, rust-lld)..."
RUSTFLAGS="-C linker=rust-lld -C target-feature=+crt-static" \
    cargo build --release \
    --manifest-path "$SCRIPT_DIR/bench_srv/Cargo.toml" \
    --target aarch64-unknown-linux-musl
cp "$CARGO_TARGET_DIR/aarch64-unknown-linux-musl/release/bench_srv" "$BUILD_DIR/bench_srv_aarch64"
chmod +x "$BUILD_DIR/bench_srv_aarch64"

echo "==> Verifying static AArch64 ELF (no INTERP)..."
if ! command -v readelf >/dev/null 2>&1; then
    echo "error: readelf not found; cannot verify static ELF" >&2
    exit 1
fi
if ! readelf -h "$BUILD_DIR/bench_srv_aarch64" | grep -q "AArch64"; then
    echo "error: bench_srv_aarch64 is not an AArch64 ELF binary" >&2
    exit 1
fi
if readelf -l "$BUILD_DIR/bench_srv_aarch64" | grep -q "INTERP"; then
    echo "error: bench_srv_aarch64 has an INTERP segment (not fully static!)" >&2
    readelf -l "$BUILD_DIR/bench_srv_aarch64" >&2
    exit 1
fi
echo "    OK: AArch64 static binary verified (INTERP count = 0)"

echo "==> [2/3] Building bench_srv for host..."
cargo build --release --manifest-path "$SCRIPT_DIR/bench_srv/Cargo.toml"
cp "$CARGO_TARGET_DIR/release/bench_srv" "$BUILD_DIR/bench_srv_host"
chmod +x "$BUILD_DIR/bench_srv_host"

echo "==> [3/3] Building bench_cli for host..."
cargo build --release --manifest-path "$SCRIPT_DIR/bench_cli/Cargo.toml"
cp "$CARGO_TARGET_DIR/release/bench_cli" "$BUILD_DIR/bench_cli"
chmod +x "$BUILD_DIR/bench_cli"

echo ""
echo "==> Build complete:"
ls -lh "$BUILD_DIR/bench_srv_aarch64" "$BUILD_DIR/bench_srv_host" "$BUILD_DIR/bench_cli"
