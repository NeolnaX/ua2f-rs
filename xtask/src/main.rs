use std::env;
use std::path::PathBuf;
use std::process::{Command, ExitCode};

fn workspace_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("xtask must live in workspace root")
        .to_path_buf()
}

fn run(cmd: &mut Command) -> Result<(), String> {
    let status = cmd
        .status()
        .map_err(|e| format!("failed to spawn {:?}: {}", cmd, e))?;
    if !status.success() {
        return Err(format!("command {:?} exited with {}", cmd, status));
    }
    Ok(())
}

fn build_ebpf(release: bool) -> Result<(), String> {
    let root = workspace_root();
    let ebpf_dir = root.join("ua2f-ebpf");
    if !ebpf_dir.join("Cargo.toml").exists() {
        return Err("ua2f-ebpf/Cargo.toml not found".to_string());
    }
    let toolchain = env::var("EBPF_TOOLCHAIN").unwrap_or_else(|_| "nightly-2025-12-01".to_string());
    let mut cmd = Command::new("cargo");
    cmd.current_dir(&ebpf_dir).args([
        &format!("+{toolchain}"),
        "build",
        "--target=bpfel-unknown-none",
        "-Z",
        "build-std=core",
    ]);
    if release {
        cmd.arg("--release");
    }
    run(&mut cmd)?;
    if release {
        let built = ebpf_dir.join("target/bpfel-unknown-none/release/ua2f-ebpf");
        let openwrt_ebpf_dir = root.join("openwrt/ua2f-rs/files");
        if built.exists() && openwrt_ebpf_dir.exists() {
            std::fs::copy(&built, openwrt_ebpf_dir.join("ua2f-ebpf"))
                .map_err(|e| format!("failed to sync openwrt/ua2f-rs/files/ua2f-ebpf: {e}"))?;
        }
    }
    Ok(())
}

fn target_supports_ebpf(target: Option<&str>) -> bool {
    match target {
        Some(t) if t.starts_with("mips") => false,
        _ => true,
    }
}

fn target_needs_build_std(target: Option<&str>) -> bool {
    matches!(target, Some(t) if t.starts_with("mips"))
}

fn build_core(release: bool, target: Option<&str>, no_ebpf: bool) -> Result<(), String> {
    let root = workspace_root();
    let mut cmd = Command::new("cargo");
    cmd.current_dir(&root);

    if target_needs_build_std(target) {
        let toolchain =
            env::var("NIGHTLY_TOOLCHAIN").unwrap_or_else(|_| "nightly-2025-12-01".to_string());
        cmd.arg(format!("+{toolchain}"));
    }

    cmd.args(["build", "-p", "ua2f-core"]);
    if release {
        cmd.arg("--release");
    }
    if no_ebpf || !target_supports_ebpf(target) {
        cmd.arg("--no-default-features");
    }
    if let Some(t) = target {
        cmd.args(["--target", t]);
    }
    if target_needs_build_std(target) {
        cmd.args(["-Z", "build-std=std,panic_abort"]);
    }
    run(&mut cmd)
}

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    let sub = args.first().map(String::as_str).unwrap_or("build");
    let release = args.iter().any(|a| a == "--release");
    let no_ebpf = args.iter().any(|a| a == "--no-ebpf");
    let target = args
        .windows(2)
        .find(|w| w[0] == "--target")
        .map(|w| w[1].as_str());

    let res = match sub {
        "build-ebpf" => build_ebpf(release),
        "build-core" => build_core(release, target, no_ebpf),
        "build" => {
            if no_ebpf || !target_supports_ebpf(target) {
                build_core(release, target, true)
            } else {
                build_ebpf(release).and_then(|_| build_core(release, target, false))
            }
        }
        _ => {
            eprintln!("Usage: cargo run -p xtask -- [build|build-ebpf|build-core] [--release] [--no-ebpf] [--target <triple>]");
            return ExitCode::FAILURE;
        }
    };

    match res {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("xtask error: {}", e);
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{target_needs_build_std, target_supports_ebpf};

    #[test]
    fn mips_targets_disable_ebpf_and_require_build_std() {
        for target in ["mipsel-unknown-linux-musl", "mips-unknown-linux-musl"] {
            assert!(
                !target_supports_ebpf(Some(target)),
                "{target} lacks aya-obj bindings and must build ua2f-core with --no-default-features"
            );
            assert!(
                target_needs_build_std(Some(target)),
                "{target} is a Rust Tier-3 target and must build with nightly -Z build-std=std,panic_abort"
            );
        }

        for target in [
            None,
            Some("x86_64-unknown-linux-musl"),
            Some("aarch64-unknown-linux-musl"),
        ] {
            assert!(
                target_supports_ebpf(target),
                "{target:?} should keep the default ebpf feature enabled"
            );
            assert!(
                !target_needs_build_std(target),
                "{target:?} has prebuilt rust-std and must not force nightly build-std"
            );
        }
    }
}
