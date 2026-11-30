#!/usr/bin/env bash
# Build native OpenWrt APK v3 packages without using a user's signing key.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BIN=""; EBPF=""; APK_TOOL="apk"; FAKEROOT="fakeroot"; PO2LMO="po2lmo"
VERSION="0.1.1-r3"; I18N_VERSION="26.335.2"; ARCH="aarch64_cortex-a53"; OUT="$ROOT/dist"
while [ "$#" -gt 0 ]; do
    case "$1" in
        --bin) BIN="${2:?}" ;;
        --ebpf) EBPF="${2:?}" ;;
        --apk-tool) APK_TOOL="${2:?}" ;;
        --fakeroot) FAKEROOT="${2:?}" ;;
        --po2lmo) PO2LMO="${2:?}" ;;
        --version) VERSION="${2:?}" ;;
        --i18n-version) I18N_VERSION="${2:?}" ;;
        --arch) ARCH="${2:?}" ;;
        --out-dir) OUT="${2:?}" ;;
        *) echo "Usage: $0 --bin CORE --ebpf BPF [--apk-tool APK3 --fakeroot FAKEROOT --po2lmo PO2LMO --out-dir DIR --version VER --arch ARCH]" >&2; exit 2 ;;
    esac
    shift 2
done
test -f "$BIN" && test -f "$EBPF"
for tool in "$APK_TOOL" "$FAKEROOT" "$PO2LMO"; do command -v "$tool" >/dev/null; done
mkdir -p "$OUT"
OUT="$(cd "$OUT" && pwd)"
STAGE="$(mktemp -d /tmp/ua2f-apk.XXXXXX)"
trap 'rm -rf "$STAGE"' EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

make_apk() {
    local name="$1" arch="$2" depends="$3" root="$STAGE/$1" version="${4:-$VERSION}"
    # fakeroot changes only virtual ownership inside this fresh staging tree.
    SOURCE_DATE_EPOCH="${SOURCE_DATE_EPOCH:-0}" "$FAKEROOT" -- sh -c \
        'chown -R 0:0 "$1"; shift; exec "$@"' sh "$root" "$APK_TOOL" mkpkg \
        --info "name:$name" --info "version:$version" --info "arch:$arch" \
        --info 'license:MIT' --info 'origin:ua2f-rs' --info 'maintainer:ua2f-rs contributors' \
        --info 'url:https://github.com/NeolnaX/ua2f-rs' \
        --info 'description:UA2F-RS sequence-aware HTTP UA rewriting and OpenWrt integration' \
        --info "depends:$depends" --files "$root" --output "$OUT/$name-$version.apk"
    echo "[package] created $OUT/$name-$version.apk (unsigned)"
}

core="$STAGE/ua2f-rs"
install -Dm755 "$BIN" "$core/usr/bin/ua2f-core"
install -Dm644 "$EBPF" "$core/usr/lib/ua2f-rs/ua2f-ebpf"
install -Dm755 "$ROOT/openwrt/ua2f-rs/files/ua2f-rs.init" "$core/etc/init.d/ua2f-rs"
install -Dm755 "$ROOT/openwrt/ua2f-rs/files/95-ua2f-rs.hotplug" "$core/etc/hotplug.d/iface/95-ua2f-rs"
install -Dm644 "$ROOT/openwrt/ua2f-rs/files/ua2f_rs.config" "$core/etc/config/ua2f_rs"
make_apk ua2f-rs "$ARCH" 'libc kmod-nft-queue kmod-nf-conntrack-netlink kmod-nft-offload kmod-sched-core kmod-sched-bpf'

app="$STAGE/luci-app-ua2f-rs"
mkdir -p "$app/www"
cp -a "$ROOT/openwrt/luci-app-ua2f-rs/root/." "$app/"
cp -a "$ROOT/openwrt/luci-app-ua2f-rs/htdocs/." "$app/www/"
make_apk luci-app-ua2f-rs noarch 'luci-base ua2f-rs'

i18n="$STAGE/luci-i18n-ua2f-rs-zh-cn"
mkdir -p "$i18n/usr/lib/lua/luci/i18n"
"$PO2LMO" "$ROOT/openwrt/luci-app-ua2f-rs/po/zh_Hans/ua2f-rs.po" "$i18n/usr/lib/lua/luci/i18n/ua2f-rs.zh-cn.lmo"
make_apk luci-i18n-ua2f-rs-zh-cn noarch 'luci-app-ua2f-rs' "$I18N_VERSION"
