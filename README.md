# ua2f-rs (UARF)

`ua2f-rs` (**UARF**) is a Rust + Aya eBPF HTTP `User-Agent` rewriter and L3/L4 packet normalizer for OpenWrt / Linux routers. It pairs a multi-queue NFQUEUE streaming HTTP/1.x DFA (`uarf-core`) with an eBPF `clsact` (`SchedClassifier`) fast-path (`uarf-ebpf`) to rewrite plaintext HTTP `User-Agent` headers in place, zero RFC 6864 IPID, normalize TTL and TCP SYN options, and optionally perform first-packet DPI desync without running a userspace proxy.

## Scope & Limitations

- **HTTPS traffic is out of scope for `User-Agent` rewriting**: `ua2f-rs` operates strictly on cleartext HTTP/1.x payloads at the packet layer and does **not** perform TLS MITM/decryption. Encrypted HTTPS/TLS streams are classified as non-HTTP (`ct mark = 43`) and handed off to fast-path forwarding (only L3/L4 header normalization and optional DPI desync apply).

## Build & Test

```bash
# Run workspace unit & regression tests
cargo test --workspace

# Build the Aya eBPF ELF (requires nightly Rust + bpf-linker)
cargo run -p xtask -- build-ebpf --release

# Build the userspace NFQUEUE / eBPF loader daemon
cargo build -p uarf-core --release
```

## OpenWrt Packaging & CampusWRT-CI Integration

- The OpenWrt package definition, init script, default UCI config, hotplug hook, and prebuilt eBPF ELF live under [`openwrt/uarf`](openwrt/uarf).
- This repository is integrated as the core anti-detection engine inside [`NeolnaX/CampusWRT-CI`](https://github.com/NeolnaX/CampusWRT-CI), where `campusguard` orchestrates `nftables` queue dispatch, dual-WAN policy routing mark preservation, and LuCI telemetry around `uarf-core`.

## License

[MIT](LICENSE)
