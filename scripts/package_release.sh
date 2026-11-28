#!/usr/bin/env bash
# Package ua2f-rs release tarballs (.tar.gz) and OpenWrt opkg packages (.ipk).
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

TARGET=""
VERSION=""
BIN_PATH=""
EBPF_PATH=""
NO_EBPF=0
OUT_DIR="$ROOT/dist"

usage() {
  cat <<'EOF' >&2
Usage: scripts/package_release.sh --target <rust-triple> [options]

Options:
  --target <TRIPLE>    Rust target triple (e.g. x86_64-unknown-linux-musl)
  --version <VER>      Package version (default: parsed from ua2f-core/Cargo.toml)
  --bin <PATH>         Path to compiled ua2f-core binary
  --ebpf <PATH>        Path to compiled ua2f-ebpf ELF object
  --no-ebpf            Omit ua2f-ebpf object from packages (e.g. mipsel Stage-1)
  --out-dir <DIR>      Output directory (default: ./dist)
EOF
  exit 1
}

while [ $# -gt 0 ]; do
  case "$1" in
    --target)
      TARGET="${2:-}"
      shift 2
      ;;
    --version)
      VERSION="${2:-}"
      shift 2
      ;;
    --bin)
      BIN_PATH="${2:-}"
      shift 2
      ;;
    --ebpf)
      EBPF_PATH="${2:-}"
      shift 2
      ;;
    --no-ebpf)
      NO_EBPF=1
      shift
      ;;
    --out-dir)
      OUT_DIR="${2:-}"
      shift 2
      ;;
    -h|--help)
      usage
      ;;
    *)
      echo "Unknown option: $1" >&2
      usage
      ;;
  esac
done

if [ -z "$TARGET" ]; then
  echo "Error: --target is required" >&2
  usage
fi

if [ -z "$VERSION" ]; then
  VERSION="$(awk -F'"' '/^version[[:space:]]*=/ { print $2; exit }' "$ROOT/ua2f-core/Cargo.toml")"
fi
# Strip optional leading 'v' so opkg Version always starts with a digit.
CLEAN_VER="${VERSION#v}"

if [ -z "$BIN_PATH" ]; then
  BIN_PATH="$ROOT/target/$TARGET/release/ua2f-core"
fi

if [ ! -f "$BIN_PATH" ]; then
  echo "Error: ua2f-core binary not found at $BIN_PATH" >&2
  exit 1
fi

case "$TARGET" in
  mips*)
    NO_EBPF=1
    ;;
esac

if [ "$NO_EBPF" -eq 0 ] && [ -z "$EBPF_PATH" ]; then
  DEFAULT_EBPF="$ROOT/ua2f-ebpf/target/bpfel-unknown-none/release/ua2f-ebpf"
  if [ -f "$DEFAULT_EBPF" ]; then
    EBPF_PATH="$DEFAULT_EBPF"
  fi
fi

if [ "$NO_EBPF" -eq 0 ] && [ -n "$EBPF_PATH" ] && [ ! -f "$EBPF_PATH" ]; then
  echo "Error: ua2f-ebpf object not found at $EBPF_PATH" >&2
  exit 1
fi

INIT_SCRIPT="$ROOT/openwrt/ua2f-rs/files/ua2f-rs.init"
UCI_CONFIG="$ROOT/openwrt/ua2f-rs/files/ua2f_rs.config"
HOTPLUG_SCRIPT="$ROOT/openwrt/ua2f-rs/files/95-ua2f-rs.hotplug"
NFT_SCRIPT="$ROOT/scripts/openwrt/99-ua2f-offload.nft"

for f in "$INIT_SCRIPT" "$UCI_CONFIG" "$HOTPLUG_SCRIPT" "$NFT_SCRIPT"; do
  if [ ! -f "$f" ]; then
    echo "Error: required OpenWrt asset missing: $f" >&2
    exit 1
  fi
done

# Map Rust target triple to OpenWrt opkg Architecture(s).
OPKG_ARCHS=()
case "$TARGET" in
  x86_64-unknown-linux-*)
    OPKG_ARCHS=("x86_64")
    ;;
  aarch64-unknown-linux-*)
    # Emit both generic ARMv8 and Cortex-A53 (Filogic MT798x / IPQ807x) packages
    # so opkg installs cleanly without --force-architecture.
    OPKG_ARCHS=("aarch64_generic" "aarch64_cortex-a53")
    ;;
  mipsel-unknown-linux-*)
    OPKG_ARCHS=("mipsel_24kc")
    ;;
  armv7-unknown-linux-*)
    OPKG_ARCHS=("arm_cortex-a7_neon-vfpv4")
    ;;
  *)
    echo "Error: unsupported target '$TARGET' for OpenWrt ipk mapping" >&2
    exit 1
    ;;
esac

mkdir -p "$OUT_DIR"
TMP_ROOT="$(mktemp -d)"
trap 'rm -rf "$TMP_ROOT"' EXIT

export GZIP="-n"
TAR_OPTS=(--format=gnu --numeric-owner --owner=0 --group=0)

# 1. Build standalone .tar.gz archive
BUNDLE_NAME="ua2f-rs-v${CLEAN_VER}-${TARGET}"
BUNDLE_DIR="$TMP_ROOT/$BUNDLE_NAME"
mkdir -p "$BUNDLE_DIR/openwrt"

install -m 0755 "$BIN_PATH" "$BUNDLE_DIR/ua2f-core"
if [ "$NO_EBPF" -eq 0 ] && [ -n "$EBPF_PATH" ]; then
  install -m 0644 "$EBPF_PATH" "$BUNDLE_DIR/ua2f-ebpf"
fi
install -m 0755 "$INIT_SCRIPT" "$BUNDLE_DIR/openwrt/ua2f-rs.init"
install -m 0644 "$UCI_CONFIG" "$BUNDLE_DIR/openwrt/ua2f_rs.config"
install -m 0644 "$NFT_SCRIPT" "$BUNDLE_DIR/openwrt/99-ua2f-offload.nft"

TARBALL_OUT="$OUT_DIR/${BUNDLE_NAME}.tar.gz"
tar "${TAR_OPTS[@]}" -C "$TMP_ROOT" -czf "$TARBALL_OUT" "$BUNDLE_NAME"
echo "[package] created $TARBALL_OUT"

# 2. Build OpenWrt .ipk package(s) (gzipped tar outer container per OpenWrt ipkg-build)
build_ipk() {
  local opkg_arch="$1"
  local work="$TMP_ROOT/ipk-${opkg_arch}"
  local data_dir="$work/data"
  local ctrl_dir="$work/control"

  mkdir -p "$data_dir/usr/bin" "$data_dir/etc/init.d" "$data_dir/etc/config" "$data_dir/etc/hotplug.d/iface" "$ctrl_dir"
  install -m 0755 "$BIN_PATH" "$data_dir/usr/bin/ua2f-core"
  if [ "$NO_EBPF" -eq 0 ] && [ -n "$EBPF_PATH" ]; then
    mkdir -p "$data_dir/usr/lib/ua2f-rs"
    install -m 0644 "$EBPF_PATH" "$data_dir/usr/lib/ua2f-rs/ua2f-ebpf"
  fi
  install -m 0755 "$INIT_SCRIPT" "$data_dir/etc/init.d/ua2f-rs"
  install -m 0644 "$UCI_CONFIG" "$data_dir/etc/config/ua2f_rs"
  install -m 0755 "$HOTPLUG_SCRIPT" "$data_dir/etc/hotplug.d/iface/95-ua2f-rs"

  local installed_size
  installed_size="$(du -sb "$data_dir" | awk '{print $1}')"

  cat > "$ctrl_dir/control" <<EOF
Package: ua2f-rs
Version: ${CLEAN_VER}
Depends: libc, kmod-nft-queue, kmod-nf-conntrack-netlink, kmod-nft-offload
Section: net
Category: Network
Architecture: ${opkg_arch}
Installed-Size: ${installed_size}
Maintainer: ua2f-rs contributors
Description: High-performance Rust User-Agent rewriter with NFQUEUE, eBPF TC fast-path, and Netfilter Flowtable offload.
EOF

  cat > "$ctrl_dir/conffiles" <<'EOF'
/etc/config/ua2f_rs
EOF

  cat > "$ctrl_dir/postinst" <<'EOF'
#!/bin/sh
[ -n "${IPKG_INSTROOT}" ] || {
  /etc/init.d/ua2f-rs enable >/dev/null 2>&1 || true
}
exit 0
EOF

  cat > "$ctrl_dir/prerm" <<'EOF'
#!/bin/sh
[ -n "${IPKG_INSTROOT}" ] || {
  /etc/init.d/ua2f-rs stop >/dev/null 2>&1 || true
  /etc/init.d/ua2f-rs disable >/dev/null 2>&1 || true
}
exit 0
EOF

  chmod 0644 "$ctrl_dir/control" "$ctrl_dir/conffiles"
  chmod 0755 "$ctrl_dir/postinst" "$ctrl_dir/prerm"

  tar "${TAR_OPTS[@]}" -C "$data_dir" -czf "$work/data.tar.gz" .
  tar "${TAR_OPTS[@]}" -C "$ctrl_dir" -czf "$work/control.tar.gz" .
  printf '2.0\n' > "$work/debian-binary"

  local ipk_out="$OUT_DIR/ua2f-rs_${CLEAN_VER}_${opkg_arch}.ipk"
  tar "${TAR_OPTS[@]}" -C "$work" -czf "$ipk_out" ./debian-binary ./control.tar.gz ./data.tar.gz
  echo "[package] created $ipk_out"
}

for arch in "${OPKG_ARCHS[@]}"; do
  build_ipk "$arch"
done
