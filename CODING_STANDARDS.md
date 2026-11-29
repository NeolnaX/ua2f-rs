# Coding Standards

Review criteria for changes in `ua2f-rs`. Rules enforced automatically by Cargo tests, static ELF `PT_INTERP` checks, and the OpenWrt init and release verification scripts in `.github/workflows/build.yml` are not repeated here.

## Cross-compilation and embedded targets

- Shared userspace code in `ua2f-core` and `ua2f-common` must not assume 64-bit hardware atomics or `aya` eBPF target bindings exist on every target. Gate 64-bit atomics on `#[cfg(target_has_atomic = "64")]` with a `usize`-width fallback, and when adding or changing an embedded OpenWrt target, verify `target_has_atomic`, Rust tier/`build-std` requirements, and `aya-obj` architecture bindings across `xtask`, Cargo features, and `openwrt/ua2f-rs/Makefile` rather than extrapolating from 64-bit `musl`. See [docs/solutions/build-errors/mipsel-openwrt-musl-cross-compilation.md](docs/solutions/build-errors/mipsel-openwrt-musl-cross-compilation.md).
- Scripts and CI steps that locate compiler or linker binaries inside extracted SDK tarballs must match symbolic links as well as regular files (for example by path or `\( -type f -o -type l \)`), never `find -type f` alone, because packaged OpenWrt SDKs ship unversioned compiler binaries as symlinks. See [docs/solutions/build-errors/mipsel-openwrt-musl-cross-compilation.md](docs/solutions/build-errors/mipsel-openwrt-musl-cross-compilation.md).

## OpenWrt service and firewall scripts

- OpenWrt init and hotplug scripts must validate UCI inputs (interface names, numeric queue ranges, and mode enums) against strict allowlists before interpolating them into generated `nftables` rulesets, sysfs paths, or daemon command lines, sharing the same validation path across service start and firewall reload entrypoints.
- Firewall setup that patches `fw4` or loads runtime `nftables` tables must insert replacement connmark-gated rules before removing `fw4`'s default offload handle, remove or disable stale `fw4` offload rules when switching to software or disabled offload modes, and degrade gracefully from hardware flowtable to software flowtable to an NFQUEUE-only ruleset so `ua2f-core` never runs without NFQUEUE dispatch rules.
- Keep OpenWrt service, hotplug, and firewall files in a single authoritative location under `openwrt/ua2f-rs/files/` rather than maintaining parallel copies under `scripts/`. When adding, renaming, or removing runtime service files, update `scripts/package_release.sh` and `scripts/verify_package_release.sh` in the same change.

## CI workflows

- Never use an empty string (`''`) as the true branch of a `condition && A || B` expression in `.github/workflows/*.yml`; GitHub Actions treats `''` as falsy and evaluates `B`. Use separate conditional steps or a non-empty no-op value instead. See [docs/solutions/build-errors/mipsel-openwrt-musl-cross-compilation.md](docs/solutions/build-errors/mipsel-openwrt-musl-cross-compilation.md).

## Maintaining this file

A defect class enters `CODING_STANDARDS.md` only when it appeared in a review finding the author fixed, a fix commit, a cleanup that removed it across the codebase, or a solution record, and no check covers it. State the class as a condition in a few sentences that stay true without naming volatile numbers or symbols, and group rules by area.
