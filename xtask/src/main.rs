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
    run(&mut cmd)
}

fn build_core(release: bool, target: Option<&str>) -> Result<(), String> {
    let root = workspace_root();
    let mut cmd = Command::new("cargo");
    cmd.current_dir(&root)
        .args(["build", "-p", "ua2f-core"]);
    if release {
        cmd.arg("--release");
    }
    if let Some(t) = target {
        cmd.args(["--target", t]);
    }
    run(&mut cmd)
}

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    let sub = args.first().map(String::as_str).unwrap_or("build");
    let release = args.iter().any(|a| a == "--release");
    let target = args
        .windows(2)
        .find(|w| w[0] == "--target")
        .map(|w| w[1].as_str());

    let res = match sub {
        "build-ebpf" => build_ebpf(release),
        "build-core" => build_core(release, target),
        "build" => build_ebpf(release).and_then(|_| build_core(release, target)),
        _ => {
            eprintln!("Usage: cargo run -p xtask -- [build|build-ebpf|build-core] [--release] [--target <triple>]");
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
