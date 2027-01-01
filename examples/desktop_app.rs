//! Desktop app updater example covering:
//! - Windows NSIS Setup.exe or portable multi-binary ZIP (e.g. tray + window helper)
//! - macOS .dmg or fast .tar.zst .app bundle swap preserving Team ID / TCC grants
//! - Linux AppImage or multi-binary .tar.xz bundle
//! - Background cooldown checks (once per 24h)

use std::sync::Arc;

use dappi::{
    Arch, ArchiveLayout, AssetTarget, InstallMethod, MacOsArchiveKind, PackageFormat, Platform,
    PublicKeys, Source, TarCompression, TargetContext, UpdateConfig, Updater, Version,
    WindowsInstallKind,
};

const PRIMARY_PUBKEY: &str = "RWQf6LRCGA9i53mlYecO4IzT51TGPpvWucNSCh1CBM0QTaLn73Y7GFO3";

fn resolve_desktop_asset(ctx: &TargetContext<'_>) -> Option<AssetTarget> {
    let ver = ctx.version;
    match (ctx.platform, ctx.arch, ctx.install_method) {
        // Windows: NSIS Setup for installed builds, multi-binary ZIP for portable folders.
        (Platform::Windows, Arch::X64, _) => match ctx.windows_kind {
            Some(WindowsInstallKind::NsisInstaller) => Some(AssetTarget {
                asset_name: format!("MyApp-{ver}-Setup.exe"),
                format: PackageFormat::WindowsNsis {
                    silent_args: vec!["/S".into(), "/RELAUNCH".into()],
                },
            }),
            _ => Some(AssetTarget {
                asset_name: format!("myapp-{ver}-windows-x64.zip"),
                format: PackageFormat::ZipArchive {
                    layout: ArchiveLayout::multi_binary(["myapp.exe", "myapp-window.exe"])
                        .with_companions(["LICENSE", "THIRD-PARTY-NOTICES.md"]),
                },
            }),
        },
        // macOS: choose either .dmg (familiar download) or .tar.zst/.zip (faster in-app extract).
        (Platform::MacOs, Arch::Arm64, _) => Some(AssetTarget {
            asset_name: format!("MyApp-{ver}-arm64.tar.zst"),
            format: PackageFormat::MacOsAppArchive {
                app_bundle_name: "MyApp.app".into(),
                bundle_id: "com.microck.myapp".into(),
                kind: MacOsArchiveKind::Tar(TarCompression::Zstd),
            },
        }),
        (Platform::MacOs, Arch::X64, _) => Some(AssetTarget {
            asset_name: format!("MyApp-{ver}-x64.dmg"),
            format: PackageFormat::MacOsDmg {
                app_bundle_name: "MyApp.app".into(),
                bundle_id: "com.microck.myapp".into(),
            },
        }),
        // Linux: AppImage in-place swap when launched from $APPIMAGE, otherwise tarball bundle.
        (Platform::Linux, Arch::X64, InstallMethod::AppImage) => Some(AssetTarget {
            asset_name: format!("MyApp-{ver}-x86_64.AppImage"),
            format: PackageFormat::LinuxAppImage,
        }),
        (Platform::Linux, Arch::X64 | Arch::Arm64, _) => Some(AssetTarget {
            asset_name: format!("myapp-{ver}-linux-{}.tar.xz", ctx.arch.linux_name()),
            format: PackageFormat::TarArchive {
                compression: TarCompression::Xz,
                layout: ArchiveLayout::multi_binary(["myapp", "myapp-window"]),
            },
        }),
        _ => None,
    }
}

fn main() {
    let state_dir = std::env::temp_dir().join("myapp-state");
    let mut cfg = UpdateConfig::new(
        "myapp",
        Version::parse("0.1.0").expect("valid semver"),
        Source::github_releases("Microck", "myapp"),
        PublicKeys::single(PRIMARY_PUBKEY),
        state_dir,
        resolve_desktop_asset,
    );
    cfg.macos_bundle_name = Some("MyApp.app".into());
    // Optional freeze-attack protection: reject signed manifests older than 180 days.
    cfg.signature_policy.max_age_secs = Some(180 * 24 * 60 * 60);

    let updater = Arc::new(Updater::new(cfg));
    updater.cleanup_after_update(&["myapp", "myapp-window", "myapp.exe", "myapp-window.exe"]);

    println!(
        "Desktop updater ready (install_method={:?}, app_id={})",
        updater.install_method(),
        updater.config().app_id
    );

    // In a real GUI/tray app, start the 24h background checker:
    // updater.clone().spawn_background_check(|| true, |release| { /* notify tray UI */ });
}
