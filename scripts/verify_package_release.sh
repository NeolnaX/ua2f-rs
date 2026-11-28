#!/usr/bin/env bash
# Validate .tar.gz and OpenWrt .ipk archives produced by scripts/package_release.sh.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

TARGET=""
VERSION=""
EXPECT_EBPF=1
DIST_DIR="$ROOT/dist"

usage() {
  cat <<'EOF' >&2
Usage: scripts/verify_package_release.sh --target <rust-triple> [options]

Options:
  --target <TRIPLE>    Rust target triple (e.g. x86_64-unknown-linux-musl)
  --version <VER>      Package version (default: parsed from ua2f-core/Cargo.toml)
  --ebpf <PATH>        Expect ua2f-ebpf object in archives (path ignored during archive check)
  --no-ebpf            Expect ua2f-ebpf object to be omitted from archives
  --dist-dir <DIR>     Directory containing built packages (default: ./dist)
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
    --ebpf)
      EXPECT_EBPF=1
      shift 2
      ;;
    --no-ebpf)
      EXPECT_EBPF=0
      shift
      ;;
    --dist-dir)
      DIST_DIR="${2:-}"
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
CLEAN_VER="${VERSION#v}"

case "$CLEAN_VER" in
  [0-9]*) ;;
  *)
    echo "Error: cleaned package version '$CLEAN_VER' does not start with a digit" >&2
    exit 1
    ;;
esac

case "$TARGET" in
  mips*)
    EXPECT_EBPF=0
    ;;
esac

OPKG_ARCHS=()
case "$TARGET" in
  x86_64-unknown-linux-*)
    OPKG_ARCHS=("x86_64")
    ;;
  aarch64-unknown-linux-*)
    OPKG_ARCHS=("aarch64_generic" "aarch64_cortex-a53")
    ;;
  mipsel-unknown-linux-*)
    OPKG_ARCHS=("mipsel_24kc")
    ;;
  armv7-unknown-linux-*)
    OPKG_ARCHS=("arm_cortex-a7_neon-vfpv4")
    ;;
  *)
    echo "Error: unsupported target '$TARGET'" >&2
    exit 1
    ;;
esac

assert_mode() {
  local path="$1"
  local expected="$2"
  if [ ! -f "$path" ]; then
    echo "Error: missing expected file $path" >&2
    exit 1
  fi
  local actual
  actual="$(stat -c '%a' "$path")"
  if [ "$actual" != "$expected" ]; then
    echo "Error: expected mode $expected on $path, got $actual" >&2
    exit 1
  fi
}

TMP_WORK="$(mktemp -d)"
trap 'rm -rf "$TMP_WORK"' EXIT

# 1. Verify standalone .tar.gz
BUNDLE_NAME="ua2f-rs-v${CLEAN_VER}-${TARGET}"
TARBALL="$DIST_DIR/${BUNDLE_NAME}.tar.gz"
if [ ! -f "$TARBALL" ]; then
  echo "Error: tarball missing: $TARBALL" >&2
  exit 1
fi

mkdir -p "$TMP_WORK/tarball"
tar -xzf "$TARBALL" -C "$TMP_WORK/tarball"

BUNDLE_ROOT="$TMP_WORK/tarball/$BUNDLE_NAME"
assert_mode "$BUNDLE_ROOT/ua2f-core" "755"
assert_mode "$BUNDLE_ROOT/openwrt/ua2f-rs.init" "755"
assert_mode "$BUNDLE_ROOT/openwrt/95-ua2f-rs.hotplug" "755"
assert_mode "$BUNDLE_ROOT/openwrt/ua2f_rs.config" "644"

if [ -e "$BUNDLE_ROOT/openwrt/99-ua2f-offload.nft" ]; then
  echo "Error: obsolete 99-ua2f-offload.nft must not be packaged in $TARBALL" >&2
  exit 1
fi

if [ "$EXPECT_EBPF" -eq 1 ]; then
  assert_mode "$BUNDLE_ROOT/ua2f-ebpf" "644"
else
  if [ -e "$BUNDLE_ROOT/ua2f-ebpf" ]; then
    echo "Error: ua2f-ebpf must be omitted from $TARBALL when eBPF is disabled" >&2
    exit 1
  fi
fi

# 2. Verify OpenWrt .ipk archive(s)
for arch in "${OPKG_ARCHS[@]}"; do
  IPK="$DIST_DIR/ua2f-rs_${CLEAN_VER}_${arch}.ipk"
  if [ ! -f "$IPK" ]; then
    echo "Error: ipk missing: $IPK" >&2
    exit 1
  fi

  OUTER_MEMBERS="$(tar -tzf "$IPK" | LC_ALL=C sort | tr '\n' ' ')"
  if [ "$OUTER_MEMBERS" != "./control.tar.gz ./data.tar.gz ./debian-binary " ]; then
    echo "Error: unexpected outer members in $IPK: $OUTER_MEMBERS" >&2
    exit 1
  fi

  IPK_WORK="$TMP_WORK/ipk-${arch}"
  mkdir -p "$IPK_WORK/outer" "$IPK_WORK/control" "$IPK_WORK/data"
  tar -xzf "$IPK" -C "$IPK_WORK/outer"

  if [ "$(cat "$IPK_WORK/outer/debian-binary")" != "2.0" ]; then
    echo "Error: invalid debian-binary in $IPK" >&2
    exit 1
  fi

  tar -xzf "$IPK_WORK/outer/control.tar.gz" -C "$IPK_WORK/control"
  assert_mode "$IPK_WORK/control/control" "644"
  assert_mode "$IPK_WORK/control/conffiles" "644"
  assert_mode "$IPK_WORK/control/postinst" "755"
  assert_mode "$IPK_WORK/control/prerm" "755"
  sh -n "$IPK_WORK/control/postinst"
  sh -n "$IPK_WORK/control/prerm"

  grep -qx "Package: ua2f-rs" "$IPK_WORK/control/control" || {
    echo "Error: missing Package header in $IPK" >&2
    exit 1
  }
  grep -qx "Version: ${CLEAN_VER}" "$IPK_WORK/control/control" || {
    echo "Error: Version mismatch in $IPK (expected ${CLEAN_VER})" >&2
    exit 1
  }
  grep -qx "Architecture: ${arch}" "$IPK_WORK/control/control" || {
    echo "Error: Architecture mismatch in $IPK (expected ${arch})" >&2
    exit 1
  }
  grep -qE '^Installed-Size: [1-9][0-9]*$' "$IPK_WORK/control/control" || {
    echo "Error: invalid Installed-Size in $IPK" >&2
    exit 1
  }
  grep -qx "/etc/config/ua2f_rs" "$IPK_WORK/control/conffiles" || {
    echo "Error: missing /etc/config/ua2f_rs in conffiles of $IPK" >&2
    exit 1
  }

  tar -xzf "$IPK_WORK/outer/data.tar.gz" -C "$IPK_WORK/data"
  assert_mode "$IPK_WORK/data/usr/bin/ua2f-core" "755"
  assert_mode "$IPK_WORK/data/etc/init.d/ua2f-rs" "755"
  assert_mode "$IPK_WORK/data/etc/hotplug.d/iface/95-ua2f-rs" "755"
  assert_mode "$IPK_WORK/data/etc/config/ua2f_rs" "644"

  if [ "$EXPECT_EBPF" -eq 1 ]; then
    assert_mode "$IPK_WORK/data/usr/lib/ua2f-rs/ua2f-ebpf" "644"
  else
    if [ -e "$IPK_WORK/data/usr/lib/ua2f-rs/ua2f-ebpf" ]; then
      echo "Error: ua2f-ebpf must be omitted from $IPK when eBPF is disabled" >&2
      exit 1
    fi
  fi
done

echo "[verify] verified packages for ${TARGET} (version=${CLEAN_VER}, ebpf=${EXPECT_EBPF})"
