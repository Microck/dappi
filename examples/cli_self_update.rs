//! Single-binary CLI self-update example (GitHub Releases redirect discovery + minisign).

use std::time::Duration;

use dappi::{
    Arch, ArchiveLayout, AssetTarget, CheckResult, InstallMethod, PackageFormat, Platform,
    PublicKeys, Source, TarCompression, TargetContext, UpdateConfig, Updater, Version,
    cleanup_after_update, spawn_after_exit, wait_for_pid,
};

// Replace with your app's minisign public key from `minisign -G`.
const MINISIGN_PUBKEY: &str = "RWQf6LRCGA9i53mlYecO4IzT51TGPpvWucNSCh1CBM0QTaLn73Y7GFO3";

fn resolve_cli_asset(ctx: &TargetContext<'_>) -> Option<AssetTarget> {
    let ver = ctx.version;
    match (ctx.platform, ctx.arch) {
        (Platform::Windows, Arch::X64) => Some(AssetTarget {
            asset_name: format!("mycli-{ver}-windows-x64.zip"),
            format: PackageFormat::ZipArchive {
                layout: ArchiveLayout::single_binary("mycli.exe"),
            },
        }),
        (Platform::MacOs, Arch::Arm64 | Arch::X64) => Some(AssetTarget {
            asset_name: format!("mycli-{ver}-darwin-{}.tar.gz", ctx.arch.short_name()),
            format: PackageFormat::TarArchive {
                compression: TarCompression::Gz,
                layout: ArchiveLayout::single_binary("mycli"),
            },
        }),
        (Platform::Linux, Arch::X64 | Arch::Arm64) => Some(AssetTarget {
            asset_name: format!("mycli-{ver}-linux-{}.tar.xz", ctx.arch.linux_name()),
            format: PackageFormat::TarArchive {
                compression: TarCompression::Xz,
                layout: ArchiveLayout::single_binary("mycli"),
            },
        }),
        _ => None,
    }
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut owner = String::from("Microck");
    let mut repo = String::from("mycli");

    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        if arg == "--wait-pid"
            && let Some(pid) = args.next().and_then(|s| s.parse::<u32>().ok())
        {
            wait_for_pid(pid, Duration::from_secs(15));
        } else if arg == "--check-repo"
            && let Some(slug) = args.next()
            && let Some((o, r)) = slug.split_once('/')
        {
            owner = o.to_owned();
            repo = r.to_owned();
        }
    }

    let state_dir = std::env::temp_dir().join("dappi-example-state");
    cleanup_after_update(&state_dir, &["mycli", "mycli.exe"]);

    let cfg = UpdateConfig::new(
        "mycli",
        Version::parse("0.0.1").expect("valid semver"),
        Source::github_releases(owner, repo),
        PublicKeys::single(MINISIGN_PUBKEY),
        state_dir,
        resolve_cli_asset,
    );
    let updater = Updater::new(cfg);

    let method = updater.install_method();
    if let Some(cmd) = method.upgrade_command("mycli", None) {
        println!("Installed via {method:?}. Upgrade with: {cmd}");
        return Ok(());
    }
    if method != InstallMethod::Direct {
        return Ok(());
    }

    match updater.check()? {
        CheckResult::UpToDate => println!("Already up to date."),
        CheckResult::UpdateAvailable(release) => {
            println!("Update available: {} ({})", release.version, release.notes_url);
            if std::env::var_os("APPLY_UPDATE").is_some() {
                let installed = updater.install(&release)?;
                spawn_after_exit(
                    &installed.outcome,
                    std::process::id(),
                    "--wait-pid",
                    &["--version"],
                )?;
                let _keep_lock_until_exit = installed;
                std::process::exit(0);
            } else {
                println!("Set APPLY_UPDATE=1 to download, verify, and swap in place.");
            }
        }
    }
    Ok(())
}
