<div align="center">
  <h1>dappi</h1>
  <p>a tiny, zero-tls auto-updater for rust clis and desktop apps on windows, macos and linux.</p>
  <p>
    <a href="https://github.com/Microck/dappi/actions/workflows/ci.yml"><picture><source media="(prefers-color-scheme: dark)" srcset="https://shieldcn.dev/github/ci/Microck/dappi.svg?workflow=ci.yml&amp;branch=main&amp;variant=secondary&amp;size=xs&amp;logo=false&amp;mode=dark"><img src="https://shieldcn.dev/github/ci/Microck/dappi.svg?workflow=ci.yml&amp;branch=main&amp;variant=secondary&amp;size=xs&amp;logo=false&amp;mode=light" alt="ci status"></picture></a>
    <a href="LICENSE"><picture><source media="(prefers-color-scheme: dark)" srcset="https://shieldcn.dev/github/license/Microck/dappi.svg?variant=secondary&amp;size=xs&amp;logo=false&amp;mode=dark"><img src="https://shieldcn.dev/github/license/Microck/dappi.svg?variant=secondary&amp;size=xs&amp;logo=false&amp;mode=light" alt="license"></picture></a>
  </p>
</div>

---

most rust self-updaters pull in `reqwest`, `rustls`, `tokio`, and `serde_json`, adding 1.4 to 4.1 MiB to a stripped binary. dappi uses each OS's built-in HTTPS stack (`WinHTTP`, `NSURLSession`, runtime `dlopen("libcurl.so.4")` with `curl` fallback) and brings only two cross-platform crates: `minisign-verify` and `sha2`.

named after 脱皮 (molting): a running binary cleanly shedding its old executable in place.

## benchmarks

added stripped binary size over a minimal rust cli baseline (`std::fs` + `Command`: 206.0 KiB windows, 313.3 KiB macos, 321.3 KiB linux). measured on GitHub Actions (`windows-latest`, `macos-latest` arm64, `ubuntu-latest`, `rustc 1.101.0`) with `opt-level = "z"`, `lto = "fat"`, `codegen-units = 1`, `panic = "abort"`, `strip = true`, warm offline cache. run it yourself with [scripts/bench.py](scripts/bench.py).

| crate | scope | added size (win x64) | added size (mac arm64) | added size (lin x64) | deps (win / mac / lin) | clean build (win / mac / lin) |
| --- | --- | ---: | ---: | ---: | ---: | ---: |
| **`dappi 0.1.0`** | **full (HTTPS + minisign + SHA-256 + swap + pm)** | **+140.5 KiB** | **+149.5 KiB** | **+178.4 KiB** | **14 / 20 / 13** | **6.0 s / 11.4 s / 4.9 s** |
| `update-informer 1.4.0` | check only (`ureq` + `rustls`) | +1,471.5 KiB (10.5x) | +1,371.8 KiB (9.2x) | +2,082.1 KiB (11.7x) | 55 / 54 / 54 | 47.9 s / 56.4 s / 44.9 s |
| `axoupdater 0.10.3` | full (`cargo-dist`, no sigs) | +1,912.5 KiB (13.6x) | +1,733.9 KiB (11.6x) | +2,602.5 KiB (14.6x) | 176 / 167 / 164 | 73.6 s / 87.4 s / 45.6 s |
| `self_update 1.4.0` (lean) | full (`ureq` + `rustls` + sig + sha2) | +2,927.0 KiB (20.8x) | +2,491.2 KiB (16.7x) | +3,743.0 KiB (21.0x) | 99 / 100 / 103 | 61.5 s / 71.6 s / 47.2 s |
| `self_update 1.4.0` (default) | full (`reqwest` + `rustls` + tar.gz) | +3,202.0 KiB (22.8x) | +2,771.1 KiB (18.5x) | +4,111.6 KiB (23.0x) | 161 / 167 / 164 | 82.0 s / 101.2 s / 50.2 s |

for reference, `self-replace 1.5.1` (file swap only, no HTTP, discovery, or verification) compiles to 218.0 / 296.5 / 303.7 KiB total across win / mac / lin, compared to 346.5 / 462.8 / 499.7 KiB total for `dappi`.

linux x64 release runtime numbers (loopback TCP):
- `HEAD /releases/latest` via `dlopen("libcurl.so.4")`: **323 us** median (vs 326 us `ureq`, 313 us warm `reqwest`, and 7,848 us shelling out to `curl` - 24.3x faster than subprocess `curl`).
- full verified check (`HEAD` + `SHA256SUMS` + `.minisig` + Ed25519 verify): **1.31 ms** median.
- Ed25519 minisign + rollback check: **146 us**; streaming SHA-256: **1,158 MiB/s**; transactional 2-binary swap: **139 us**; cold startup RSS: **2,196 KiB** (+92 KiB over baseline, linking only `libc.so.6` and `libgcc_s.so.1`).

## what it does

- **zero-infrastructure discovery.** checks `HEAD github.com/<owner>/<repo>/releases/latest` with no GitHub API quota, or reads a static `latest.json` manifest.
- **signed and verified before unpack.** verifies Ed25519 minisign signatures with dual-key rotation, binds `<app>-release:v<version>` to block downgrade and cross-app replay attacks (optional `ts=` age cap for freeze protection), validates HTTPS-only redirect allowlists on every hop, and checks streaming SHA-256 + byte caps.
- **os-native swaps.** windows NSIS silent installers or portable `.zip` multi-binary swaps; macOS `.dmg` or `.zip`/`.tar.*` `.app` swaps via `renamex_np(RENAME_SWAP)` with `codesign` Team ID checks (keeping TCC/Keychain grants); linux AppImages, tarballs, and raw binaries with transactional multi-binary rollback.
- **stays out of package managers' way.** detects Homebrew (cask and formula), Scoop, Chocolatey, Winget/MSIX, Flatpak, Snap, and distro packages and defers updates to them.

## usage

```toml
[dependencies]
dappi = { git = "https://github.com/Microck/dappi" }
```

```rust
use dappi::{
    Arch, ArchiveLayout, AssetTarget, CheckResult, PackageFormat, Platform, PublicKeys, Source,
    TarCompression, UpdateConfig, Updater, Version, spawn_after_exit,
};

const PUBKEY: &str = "RWQf6LRCGA9i53mlYecO4IzT51TGPpvWucNSCh1CBM0QTaLn73Y7GFO3";

let cfg = UpdateConfig::new(
    "myapp",
    Version::parse(env!("CARGO_PKG_VERSION")).unwrap(),
    Source::github_releases("Microck", "myapp"),
    PublicKeys::single(PUBKEY),
    state_dir,
    |ctx| match (ctx.platform, ctx.arch) {
        (Platform::Windows, Arch::X64) => Some(AssetTarget {
            asset_name: format!("myapp-{}-windows-x64.zip", ctx.version),
            format: PackageFormat::ZipArchive {
                layout: ArchiveLayout::single_binary("myapp.exe"),
            },
        }),
        (Platform::MacOs, Arch::Arm64 | Arch::X64) => Some(AssetTarget {
            asset_name: format!("myapp-{}-darwin-{}.tar.gz", ctx.version, ctx.arch.short_name()),
            format: PackageFormat::TarArchive {
                compression: TarCompression::Gz,
                layout: ArchiveLayout::single_binary("myapp"),
            },
        }),
        (Platform::Linux, Arch::X64 | Arch::Arm64) => Some(AssetTarget {
            asset_name: format!("myapp-{}-linux-{}.tar.xz", ctx.version, ctx.arch.linux_name()),
            format: PackageFormat::TarArchive {
                compression: TarCompression::Xz,
                layout: ArchiveLayout::single_binary("myapp"),
            },
        }),
        _ => None,
    },
);

let updater = Updater::new(cfg);
if let CheckResult::UpdateAvailable(release) = updater.check()? {
    let installed = updater.install(&release)?;
    spawn_after_exit(&installed.outcome, std::process::id(), "--wait-pid", &[])?;
    std::process::exit(0);
}
```

see [examples/cli_self_update.rs](examples/cli_self_update.rs) and [examples/desktop_app.rs](examples/desktop_app.rs) for full CLI, NSIS/DMG, and multi-binary setups, and [.github/workflows/release-sign.yml](.github/workflows/release-sign.yml) for signing `SHA256SUMS` in CI.

## features

- `native-transport` (default) - built-in `WinHTTP`, `NSURLSession`, and `dlopen(libcurl)` / `curl` backends.
- `detect-pm` (default) - package-manager and macOS App Translocation detection.
- `tray-ipc` (optional) - local IPC (`0600` Unix socket / Windows `WM_COPYDATA`) for split tray + settings desktop apps.

## license

copyright (c) 2027 Microck. licensed under the [MIT License](LICENSE).
