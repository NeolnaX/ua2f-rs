---
title: "Cross-Compiling ua2f-rs to 32-bit OpenWrt mipsel-unknown-linux-musl"
date: "2026-11-28"
category: build-errors
module: "ua2f-core, xtask, openwrt, ci"
problem_type: build_error
component: tooling
symptoms:
  - "aya-obj fails to compile on mipsel-unknown-linux-musl due to missing mips architecture bindings"
  - "error[E0432] unresolved import std::sync::atomic::AtomicU64 when compiling ua2f-core for 32-bit MIPS"
  - "rustup target add mipsel-unknown-linux-musl fails in GitHub Actions even when gated by matrix.tier3 && '' || matrix.target"
  - "find -type f misses symlinked mipsel-openwrt-linux-musl-gcc in the OpenWrt SDK tarball, followed by ld cannot find -lunwind"
root_cause: incomplete_setup
resolution_type: environment_setup
severity: high
framework_version: "rustc nightly-2025-12-01 / OpenWrt SDK 23.05.5 (gcc 12.3.0, musl)"
related_components:
  - infrastructure
  - development_workflow
tags:
  - rust
  - cross-compilation
  - mipsel
  - musl
  - openwrt
  - build-std
  - aya-ebpf
  - github-actions
---

# Cross-Compiling ua2f-rs to 32-bit OpenWrt mipsel-unknown-linux-musl

## Problem

Cross-compiling `ua2f-core` as a static `musl` binary for 32-bit OpenWrt MIPS routers (`mipsel-unknown-linux-musl`, such as MediaTek MT7621 devices) failed across four interacting layers spanning Rust feature/atomic portability, Rust Tier-3 standard library compilation, GitHub Actions expression evaluation, and OpenWrt's GCC `musl` SDK layout.

## Symptoms

- Compiling `ua2f-core` with default features (`ebpf` enabled) for `mipsel-unknown-linux-musl` fails inside `aya-obj` because upstream `aya` lacks `mips` target architecture bindings.
- Compiling `ua2f-core` with `--no-default-features` for `mipsel-unknown-linux-musl` fails with `error[E0432]: unresolved import std::sync::atomic::AtomicU64` because 32-bit MIPS (`target_has_atomic = "64"` is false) has no 64-bit hardware atomic instructions.
- Running `dtolnay/rust-toolchain@stable` in GitHub Actions with `targets: ${{ matrix.tier3 && '' || matrix.target }}` still runs `rustup target add mipsel-unknown-linux-musl` and fails with `error: toolchain 'stable-x86_64-unknown-linux-gnu' does not support target 'mipsel-unknown-linux-musl'`.
- Extracting OpenWrt's `ramips/mt7621` toolchain tarball fails to locate `mipsel-openwrt-linux-musl-gcc` when searched with `find -type f`, and linking the static `musl` Rust binary subsequently fails with `mipsel-openwrt-linux-musl-ld: cannot find -lunwind`.

## What Didn't Work

- **Assuming `aya` cross-compiles to all OpenWrt `musl` targets because it is pure Rust:** An earlier static portability review scoped to 64-bit `aarch64-unknown-linux-musl` assumed `aya 0.13` would compile cleanly across OpenWrt `musl` targets because it has no C `libbpf` dependency (session history). While true on `x86_64` and `aarch64`, `aya-obj` lacks generated Linux syscall/relocation bindings for `mips` and `mipsel`.
- **Disabling `ebpf` alone without widening atomic portability:** Passing `--no-default-features` excluded `aya`, the `user` feature of `ua2f-common`, and `mod ebpf_loader`, but `RuntimeStats` in `ua2f-core/src/main.rs` still imported `std::sync::atomic::AtomicU64` unconditionally, which does not exist in `core::sync::atomic` on 32-bit MIPS targets.
- **Suppressing Tier-3 target installation with `matrix.tier3 && '' || matrix.target`:** In GitHub Actions expressions, an empty string `''` is falsy. When `matrix.tier3` was `true`, `matrix.tier3 && ''` evaluated to `''`, causing `|| matrix.target` to fall back to `'mipsel-unknown-linux-musl'` and pass a Tier-3 triple to `rustup target add`.
- **Locating OpenWrt's cross-compiler with `find -type f` and linking with default `musl` unwind flags:** Per this session's CI toolchain inspection of `openwrt-toolchain-23.05.5-ramips-mt7621_gcc-12.3.0_musl.Linux-x86_64.tar.xz`, `bin/mipsel-openwrt-linux-musl-gcc` is packaged as a symbolic link to the versioned GCC binary rather than a regular file, so `find -type f` returned an empty string. Once found, Rust's `std` crate unconditionally depends on the `unwind` crate even with `panic = "abort"`, which emits `-lunwind` on `musl` when `+crt-static` is enabled, while OpenWrt builds GCC with `libgcc_eh.a` instead of standalone `libunwind.a`.

## Solution

Four coordinated changes across `ua2f-core`, `xtask`, `openwrt/ua2f-rs/Makefile`, and `.github/workflows/build.yml` resolved the build:

1. **Gate 64-bit atomic counters and disable `ebpf` on `mips*` targets:**
   In `ua2f-core/src/main.rs`, `StatCounter` aliases `AtomicU64` when 64-bit atomics exist and falls back to `AtomicUsize` on 32-bit targets without 64-bit atomics:

   ```rust
   #[cfg(target_has_atomic = "64")]
   type StatCounter = std::sync::atomic::AtomicU64;
   #[cfg(not(target_has_atomic = "64"))]
   type StatCounter = std::sync::atomic::AtomicUsize;
   ```

   In `xtask/src/main.rs`, `target_supports_ebpf` returns `false` for `mips*` triples so `build_core` automatically passes `--no-default-features` (omitting `dep:aya` and the `user` feature of `ua2f-common` per `ua2f-core/Cargo.toml`). In `openwrt/ua2f-rs/Makefile`, `ifeq ($(filter aarch64 arm powerpc64 riscv64 s390x x86_64,$(ARCH)),)` sets `UA2F_CARGO_EXTRA_ARGS:=--no-default-features` and `UA2F_INSTALL_EBPF:=0` for OpenWrt Buildroot builds on unsupported architectures.

2. **Compile `std` from source for Tier-3 `mips*` targets via `xtask`:**
   In `xtask/src/main.rs`, `target_needs_build_std` matches `mips*` targets and invokes Cargo under `NIGHTLY_TOOLCHAIN` (defaulting to `nightly-2025-12-01`) with `-Z build-std=std,panic_abort`, matching `panic = "abort"` in the root `Cargo.toml` `[profile.release]` section.

3. **Use a non-empty host target fallback in GitHub Actions expressions:**
   In `.github/workflows/build.yml` (`build-cross` job, `Install stable Rust toolchain` step), pass a truthy host target string when `matrix.tier3` is `true` so `|| matrix.target` does not trigger:

   ```yaml
   - name: Install stable Rust toolchain
     uses: dtolnay/rust-toolchain@stable
     with:
       targets: ${{ matrix.tier3 && 'x86_64-unknown-linux-gnu' || matrix.target }}
   ```

4. **Match symlinks and alias `libgcc_eh.a` to `libunwind.a` in the OpenWrt SDK:**
   In `.github/workflows/build.yml` (`Set up OpenWrt mipsel soft-float musl toolchain`), locate the compiler by path without `-type f`, symlink `libgcc_eh.a` to `libunwind.a`, and disable Rust's self-contained CRT objects so OpenWrt's `musl` sysroot links cleanly:

   ```bash
   GCC_BIN="$(find /tmp/openwrt-mipsel-tc-raw -path '*/bin/mipsel-openwrt-linux-musl-gcc' | head -n 1)"
   test -n "$GCC_BIN"
   TC_ROOT="$(dirname "$(dirname "$GCC_BIN")")"
   cp -a "$TC_ROOT"/. /tmp/openwrt-mipsel-tc/
   LIBGCC_EH="$(/tmp/openwrt-mipsel-tc/bin/mipsel-openwrt-linux-musl-gcc -print-file-name=libgcc_eh.a)"
   ln -sf "$LIBGCC_EH" /tmp/openwrt-mipsel-tc/lib/libunwind.a
   echo "STAGING_DIR=/tmp/openwrt-mipsel-tc" >> "$GITHUB_ENV"
   echo "CARGO_TARGET_MIPSEL_UNKNOWN_LINUX_MUSL_LINKER=mipsel-openwrt-linux-musl-gcc" >> "$GITHUB_ENV"
   echo "CARGO_TARGET_MIPSEL_UNKNOWN_LINUX_MUSL_RUSTFLAGS=-C target-feature=+crt-static -C link-self-contained=no" >> "$GITHUB_ENV"
   ```

## Why This Works

- **Feature & atomic decoupling:** `ua2f-core` only needs `aya` to load the optional Stage-2 TC eBPF fast-path (`mod ebpf_loader`); its core NFQUEUE + Conntrack + Netfilter Flowtable pipeline uses `libc` sockets directly. Disabling default features removes `aya-obj` from the dependency graph on MIPS, while `#[cfg(target_has_atomic = "64")]` keeps lock-free `Ordering::Relaxed` statistics counters working with native 32-bit `AtomicUsize` on MIPS32r2.
- **Tier-3 `build-std` + GitHub Actions truthiness:** Rust Tier-3 targets ship compiler codegen in `rustc` (`llvm` MIPS backend) but publish no prebuilt `rust-std` tarballs on `rustup`. Building `std` and `panic_abort` from `rust-src` synthesizes the target sysroot on the fly, while `'x86_64-unknown-linux-gnu'` is a non-empty (truthy) string in GitHub Actions' `&& ... ||` idiom that is a no-op on `ubuntu-latest` runners.
- **OpenWrt `musl` toolchain ABI compatibility:** As a Tier-3 target built via `-Z build-std`, `mipsel-unknown-linux-musl` has no prebuilt `self-contained` CRT/unwind directory (and defaults to dynamic CRT unless `+crt-static` is set), while `std`'s `unwind` crate passes `-lunwind` (`_Unwind_*`) to the linker under `+crt-static`. OpenWrt's `musl` GCC packages those unwind symbols inside `libgcc_eh.a` rather than `libunwind.a`, and `-C target-feature=+crt-static -C link-self-contained=no` with `STAGING_DIR` instructs `rustc` and OpenWrt's GCC wrapper to link exclusively against OpenWrt's `crt1.o`/`libc.a` and the `libunwind.a -> libgcc_eh.a` symlink, producing a static MIPS32r2 soft-float ELF with no `PT_INTERP` header.

## Prevention

- **Unit test `xtask` target routing:** `tests::mips_targets_disable_ebpf_and_require_build_std` in `xtask/src/main.rs` runs under `cargo test --workspace` and verifies that `mipsel-unknown-linux-musl` and `mips-unknown-linux-musl` disable `ebpf` (`!target_supports_ebpf`) and enable `build-std` (`target_needs_build_std`).
- **Test `--no-default-features` alongside default features:** `.github/workflows/build.yml` (`test-and-ebpf` job) currently runs only `cargo test --workspace`; run `cargo test -p ua2f-core --no-default-features` locally (and add it as a recommended CI check in `test-and-ebpf`) so unused-import or `#[cfg(feature = "ebpf")]` regressions fail fast before cross-compilation jobs start.
- **Do not generalize 64-bit `musl` portability checks to 32-bit embedded targets:** When adding new embedded OpenWrt targets (such as big-endian `mips-unknown-linux-musl` for `ath79` or 32-bit `arm`), explicitly check `target_has_atomic = "64"`, `rustup` tier status, and `aya-obj` architecture support rather than extrapolating from `aarch64-unknown-linux-musl` (session history).
- **Avoid empty-string branches in GitHub Actions `cond && A || B` expressions:** Never use `''` as the `true` branch of `cond && '' || fallback` in `.github/workflows/*.yml`; GitHub Actions treats `''` as falsy and evaluates `fallback`.
- **Never pass `-type f` when locating toolchain binaries in SDK tarballs:** Cross-compilers (`*-gcc`, `*-ld`, `bpf-linker`) in packaged SDKs are frequently symlinks to versioned binaries; match by `-path` or `\( -type f -o -type l \)`.

## Related Issues

- No prior `docs/solutions/` entries or GitHub issues in `NeolnaX/ua2f-rs`.
