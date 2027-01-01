#!/usr/bin/env python3
"""Cross-OS release benchmark comparing dappi against Rust updater crates."""

import os
import platform
import shutil
import subprocess
import tempfile
import time

PROFILE = """[profile.release]
opt-level = "z"
lto = "fat"
codegen-units = 1
panic = "abort"
strip = true
"""

BASELINE_RS = """fn main() {
    let args: Vec<String> = std::env::args().collect();
    if let Some(p) = args.get(1) {
        if p != "--noop" {
            let _ = std::fs::read_to_string(p);
            let _ = std::process::Command::new("echo").arg("ok").status();
            println!("ran {p}");
        }
    }
}
"""

SELF_REPLACE_RS = """fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.get(1).map(String::as_str) == Some("--run") {
        if let Some(p) = args.get(2) {
            let _ = self_replace::self_replace(p);
        }
    }
}
"""

DAPPI_RS = """use std::path::PathBuf;
use std::time::Duration;
use dappi::{
    ArchiveLayout, AssetTarget, CheckResult, PackageFormat, PublicKeys, Source,
    TarCompression, UpdateConfig, Updater, Version, cleanup_after_update,
    spawn_after_exit, wait_for_pid,
};

const PUBKEY: &str = "RWQf6LRCGA9i53mlYecO4IzT51TGPpvWucNSCh1CBM0QTaLn73Y7GFO3";

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.get(1).map(String::as_str) == Some("--wait-pid") {
        if let Some(pid) = args.get(2).and_then(|s| s.parse::<u32>().ok()) {
            wait_for_pid(pid, Duration::from_secs(5));
        }
    }
    let state_dir = PathBuf::from(".");
    cleanup_after_update(&state_dir, &["probe"]);
    let Some(version) = Version::parse("0.1.0") else {
        return;
    };
    let cfg = UpdateConfig::new(
        "probe",
        version,
        Source::github_releases("Microck", "probe"),
        PublicKeys::single(PUBKEY),
        state_dir,
        |ctx| {
            Some(AssetTarget {
                asset_name: format!("probe-{}.tar.xz", ctx.version),
                format: PackageFormat::TarArchive {
                    compression: TarCompression::Xz,
                    layout: ArchiveLayout::single_binary("probe"),
                },
            })
        },
    );
    let updater = Updater::new(cfg);
    if args.get(1).map(String::as_str) == Some("--run") {
        if let Ok(CheckResult::UpdateAvailable(rel)) = updater.check() {
            if let Ok(installed) = updater.install(&rel) {
                let _ = spawn_after_exit(&installed.outcome, std::process::id(), "--wait-pid", &[]);
            }
        }
    }
}
"""

UPDATE_INFORMER_RS = """use update_informer::{Check, registry};

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.get(1).map(String::as_str) == Some("--run") {
        let informer = update_informer::new(registry::GitHub, "Microck/probe", "0.1.0");
        if let Ok(Some(ver)) = informer.check_version() {
            println!("{ver}");
        }
    }
}
"""

SELF_UPDATE_RS = """fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.get(1).map(String::as_str) == Some("--run") {
        if let Ok(b) = self_update::backends::github::Update::configure()
            .repo_owner("Microck")
            .repo_name("probe")
            .bin_name("probe")
            .current_version("0.1.0")
            .no_confirm(true)
            .build()
        {
            let _ = b.update();
        }
    }
}
"""

AXOUPDATER_RS = """fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.get(1).map(String::as_str) == Some("--run") {
        let mut u = axoupdater::AxoUpdater::new_for("probe");
        if u.load_receipt().is_ok() {
            let _ = u.run_sync();
        }
    }
}
"""


def main() -> None:
    workspace = os.path.abspath(".")
    bench_root = tempfile.mkdtemp(prefix="dappi-ci-bench-")
    exe_suffix = ".exe" if os.name == "nt" else ""
    rustc_v = subprocess.check_output(["rustc", "--version"], text=True).strip()
    host_triple = next(
        line.split(": ", 1)[1].strip()
        for line in subprocess.check_output(["rustc", "-vV"], text=True).splitlines()
        if line.startswith("host: ")
    )
    print(f"Runner: {platform.system()} {platform.machine()} | {rustc_v} | host={host_triple}", flush=True)

    dappi_path = workspace.replace("\\", "/")
    projects = [
        ("baseline-cli", "Minimal CLI baseline", "", BASELINE_RS),
        ("bench-self-replace", "self-replace 1.5.1 (swap only)", 'self-replace = "1.5.1"', SELF_REPLACE_RS),
        ("bench-dappi", "dappi 0.1.0 (full + minisign)", f'dappi = {{ path = "{dappi_path}" }}', DAPPI_RS),
        (
            "bench-update-informer",
            "update-informer 1.4.0 (check only)",
            'update-informer = { version = "1.4.0", default-features = false, features = ["github", "ureq", "rustls"] }',
            UPDATE_INFORMER_RS,
        ),
        (
            "bench-self-update-lean",
            "self_update 1.4.0 (ureq+sig+sha256)",
            'self_update = { version = "1.4.0", default-features = false, features = ["ureq", "rustls", "github", "archive-tar", "compression-tar-gz", "checksums", "signatures"] }',
            SELF_UPDATE_RS,
        ),
        ("bench-self-update-default", "self_update 1.4.0 (default reqwest)", 'self_update = "1.4.0"', SELF_UPDATE_RS),
        (
            "bench-axoupdater",
            "axoupdater 0.10.3 (cargo-dist)",
            'axoupdater = { version = "0.10.3", features = ["blocking", "github_releases"] }',
            AXOUPDATER_RS,
        ),
    ]

    try:
        for name, _label, dep_line, main_rs in projects:
            pdir = os.path.join(bench_root, name)
            os.makedirs(os.path.join(pdir, "src"), exist_ok=True)
            manifest = os.path.join(pdir, "Cargo.toml")
            toml = (
                f'[package]\nname = "{name}"\nversion = "0.1.0"\nedition = "2024"\n\n'
                f"[dependencies]\n{dep_line}\n\n{PROFILE}\n"
            )
            with open(manifest, "w", encoding="utf-8") as f:
                f.write(toml)
            with open(os.path.join(pdir, "src", "main.rs"), "w", encoding="utf-8") as f:
                f.write(main_rs)
            subprocess.check_call(["cargo", "fetch", "--manifest-path", manifest])

        rows = []
        baseline_kib = None
        for name, label, _dep, _src in projects:
            manifest = os.path.join(bench_root, name, "Cargo.toml")
            tree_out = subprocess.check_output(
                ["cargo", "tree", "--manifest-path", manifest, "--target", host_triple, "--prefix", "none", "--format", "{p}"],
                text=True,
            )
            deps = max(0, len({line.split(" (")[0].strip() for line in tree_out.splitlines() if line.strip()}) - 1)
            t0 = time.monotonic()
            subprocess.check_call(["cargo", "build", "--release", "--offline", "--manifest-path", manifest])
            secs = time.monotonic() - t0
            bin_path = os.path.join(bench_root, name, "target", "release", name + exe_suffix)
            size_kib = os.path.getsize(bin_path) / 1024.0
            if name == "baseline-cli":
                baseline_kib = size_kib
            delta = None if name in ("baseline-cli", "bench-self-replace") else (size_kib - baseline_kib)
            rows.append((label, size_kib, delta, deps, secs))
            delta_str = "-" if delta is None else f"+{delta:.1f} KiB"
            print(
                f"BENCH | {host_triple} | {label:36s} | {size_kib:8.1f} KiB | {delta_str:12s} | {deps:3d} deps | {secs:6.2f}s",
                flush=True,
            )

        summary_path = os.environ.get("GITHUB_STEP_SUMMARY")
        if summary_path:
            with open(summary_path, "a", encoding="utf-8") as f:
                f.write(f"### {host_triple} ({rustc_v})\n\n")
                f.write("| Crate | Stripped binary | Overhead vs CLI | Compiled deps | Clean release build |\n")
                f.write("| --- | ---: | ---: | ---: | ---: |\n")
                for label, size_kib, delta, deps, secs in rows:
                    d_str = "-" if delta is None else f"+{delta:.1f} KiB"
                    f.write(f"| {label} | {size_kib:.1f} KiB | {d_str} | {deps} | {secs:.2f} s |\n")
                f.write("\n")
    finally:
        shutil.rmtree(bench_root, ignore_errors=True)


if __name__ == "__main__":
    main()
