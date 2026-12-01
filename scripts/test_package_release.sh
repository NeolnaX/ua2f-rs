#!/usr/bin/env bash
# Automated test suite for scripts/package_release.sh and scripts/verify_package_release.sh.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

bash -n "$ROOT/scripts/package_release.sh"
bash -n "$ROOT/scripts/verify_package_release.sh"

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

FAKE_BIN="$TMP_DIR/uarf-core"
FAKE_EBPF="$TMP_DIR/uarf-ebpf"
printf '\177ELFmock-uarf-core\n' > "$FAKE_BIN"
chmod 0755 "$FAKE_BIN"
printf '\177ELFmock-uarf-ebpf\n' > "$FAKE_EBPF"

# 1. x86_64 with eBPF + leading 'v' version normalization
bash "$ROOT/scripts/package_release.sh" \
  --target x86_64-unknown-linux-musl \
  --version v0.1.0-git.abc1234 \
  --bin "$FAKE_BIN" \
  --ebpf "$FAKE_EBPF" \
  --out-dir "$TMP_DIR/dist-x86"
bash "$ROOT/scripts/verify_package_release.sh" \
  --target x86_64-unknown-linux-musl \
  --version v0.1.0-git.abc1234 \
  --ebpf "$FAKE_EBPF" \
  --dist-dir "$TMP_DIR/dist-x86"

# Negative check: --no-ebpf verifier must reject an archive that contains uarf-ebpf
if bash "$ROOT/scripts/verify_package_release.sh" \
  --target x86_64-unknown-linux-musl \
  --version v0.1.0-git.abc1234 \
  --no-ebpf \
  --dist-dir "$TMP_DIR/dist-x86" >/dev/null 2>&1; then
  echo "FAIL: verifier did not catch unexpected uarf-ebpf when --no-ebpf was specified" >&2
  exit 1
fi

# 2. aarch64 dual-ipk (aarch64_generic + aarch64_cortex-a53) with eBPF
bash "$ROOT/scripts/package_release.sh" \
  --target aarch64-unknown-linux-musl \
  --version 0.1.0 \
  --bin "$FAKE_BIN" \
  --ebpf "$FAKE_EBPF" \
  --out-dir "$TMP_DIR/dist-aarch64"
bash "$ROOT/scripts/verify_package_release.sh" \
  --target aarch64-unknown-linux-musl \
  --version 0.1.0 \
  --ebpf "$FAKE_EBPF" \
  --dist-dir "$TMP_DIR/dist-aarch64"

# 3. mipsel auto-forces NO_EBPF=1 even if --ebpf is supplied
bash "$ROOT/scripts/package_release.sh" \
  --target mipsel-unknown-linux-musl \
  --version v0.1.0 \
  --bin "$FAKE_BIN" \
  --ebpf "$FAKE_EBPF" \
  --out-dir "$TMP_DIR/dist-mipsel"
bash "$ROOT/scripts/verify_package_release.sh" \
  --target mipsel-unknown-linux-musl \
  --version v0.1.0 \
  --no-ebpf \
  --dist-dir "$TMP_DIR/dist-mipsel"

echo "[test_package_release] all packaging assertions passed"
