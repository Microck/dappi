//! Minimal release binary referencing the full check + verify + install + relaunch pipeline
//! so stripped binary overhead can be measured accurately against an empty Rust binary.

use std::path::PathBuf;
use std::time::Duration;

use dappi::{
    ArchiveLayout, AssetTarget, CheckResult, PackageFormat, PublicKeys, Source, TarCompression,
    UpdateConfig, Updater, Version, cleanup_after_update, spawn_after_exit, wait_for_pid,
};

const PUBKEY: &str = "RWQf6LRCGA9i53mlYecO4IzT51TGPpvWucNSCh1CBM0QTaLn73Y7GFO3";

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.get(1).map(String::as_str) == Some("--wait-pid")
        && let Some(pid) = args.get(2).and_then(|s| s.parse::<u32>().ok())
    {
        wait_for_pid(pid, Duration::from_secs(5));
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

    if args.get(1).map(String::as_str) == Some("--run")
        && let Ok(CheckResult::UpdateAvailable(rel)) = updater.check()
        && let Ok(installed) = updater.install(&rel)
    {
        let _ = spawn_after_exit(&installed.outcome, std::process::id(), "--wait-pid", &[]);
    }
}
