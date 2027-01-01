<div align="center">
<h1>dappi</h1>
<p>Ultra-lightweight, zero-TLS cross-OS auto-updater for Rust CLIs, desktop apps, and multi-binary bundles. Named after 脱皮 (molting): a running binary cleanly shedding its old executable in place.</p>
</div>

## Why dappi

Most Rust self-updaters pull in `reqwest`, `rustls`, `tokio`, and `serde_json`, adding 2.0 to 4.1 MiB to stripped release binaries. `dappi` uses each OS's built-in HTTPS stack and ships its own strict RFC 8259 JSON parser, SemVer parser, and staging primitives.

Only two cross-platform Rust crates enter the dependency tree: `minisign-verify` (Ed25519 signature verification) and `sha2` (streaming SHA-256).

### Benchmarks vs Rust updater crates (Linux x86_64)

Each crate was built in an isolated project with identical release flags (`opt-level = "z"`, `lto = "fat"`, `codegen-units = 1`, `panic = "abort"`, `strip = true`, `rustc 1.99.0`, offline cache warm):

| Crate | Capabilities | Stripped binary | Overhead vs CLI | Compiled deps | Clean release build | Cold RSS |
| --- | --- | ---: | ---: | ---: | ---: | ---: |
| Minimal CLI baseline | `std::fs` + `Command` | 321.9 KiB | - | 0 | 3.38 s | 2,104 KiB |
| `self-replace 1.5.1` | Swap primitive only (no HTTP/crypto) | 306.1 KiB | swap only | 10 | 5.02 s | 2,088 KiB |
| **`dappi 0.1.0`** | **Full (HTTPS + minisign + SHA-256 + tar + atomic swap + PM detect)** | **501.7 KiB** | **+179.8 KiB** | **12** | **7.18 s** | **2,196 KiB** |
| `update-informer 1.4.0` | Check only (`ureq` + `rustls`) | 2,407.2 KiB | +2,085.3 KiB (11.6x) | 47 | 36.04 s | 2,884 KiB |
| `axoupdater 0.10.3` | Full (`cargo-dist`, `reqwest` + `tokio`, no sigs) | 2,927.1 KiB | +2,605.2 KiB (14.5x) | 129 | 53.94 s | 3,384 KiB |
| `self_update 1.4.0` (lean) | Full (`ureq` + `rustls` + `sha2` + `zipsign` + `tar.gz`) | 4,066.5 KiB | +3,744.6 KiB (20.8x) | 86 | 50.70 s | 3,396 KiB |
| `self_update 1.4.0` (default) | Full (`reqwest` + `rustls` + `tar.gz` + progress bar) | 4,435.5 KiB | +4,113.6 KiB (22.9x) | 128 | 61.72 s | 3,816 KiB |

Runtime microbenchmarks (release mode, Linux x86_64, loopback TCP):
- **`HEAD /releases/latest` (`dlopen("libcurl.so.4")`):** 323 us median (vs 326 us for `ureq`, 313 us for warm `reqwest`, and 7,848 us for shelling out to the `curl` CLI - 24.3x faster than subprocess `curl`).
- **Full verified check (`HEAD 302` + `GET SHA256SUMS` + `GET .minisig` + Ed25519 verify):** 1.31 ms median.
- **Ed25519 minisign + anti-rollback policy check:** 146 us median.
- **Streaming SHA-256 throughput:** 1,158 MiB/s (8.63 ms for 10 MiB).
- **Transactional 2-binary swap on disk:** 139 us median.

Symbol profiling inside `dappi` shows 76 KiB of updater + crypto code (`dappi` 40.0 KiB, `minisign_verify` 31.0 KiB, `sha2` 4.9 KiB) and zero OpenSSL, BoringSSL, rustls, or link-time `libcurl` dependencies (`ldd` lists only `libc.so.6` and `libgcc_s.so.1`).

## Platform support

| OS | HTTPS transport | Package formats | Atomic replacement & handoff |
| --- | --- | --- | --- |
| Windows (x64, ARM64) | `WinHTTP` (Schannel TLS 1.3 + system proxy) | NSIS `Setup.exe` (`/S ... /D=<dir>`), portable `.zip` (`System32\tar.exe`), raw `.exe` | Transactional multi-binary swap with rollback; `.old` cleanup on relaunch |
| macOS (ARM64, x64) | `NSURLSession` (Apple TLS + Keychain/proxy) | `.dmg` (read-only `hdiutil`), `.zip` / `.tar.*` `.app` archive, raw CLI / tarball | `codesign --verify --deep --strict` + Team ID check (keeps TCC/Keychain grants), quarantine strip, `renamex_np(RENAME_SWAP)` |
| Linux (x64, ARM64) | Runtime `dlopen("libcurl.so.4")` with `curl -q` CLI fallback | AppImage (`$APPIMAGE`), `.tar.xz` / `.tar.gz` / `.tar.zst`, raw binary | Transactional multi-binary swap with rollback; executable mode preserved; AppImage env vars stripped on relaunch |

## Security model

| Threat | Defense |
| --- | --- |
| Tampered or forged release | Ed25519 minisign verification of `SHA256SUMS` before any package socket opens; streaming SHA-256 verification before extraction |
| Version downgrade / rollback (CVE-2026-95625) | Minisign trusted comment must match `<app_id>-release:v<version>` with exact boundary check |
| Cross-app signature replay | `app_id` prefix is cryptographically bound inside the signed trusted comment |
| Freeze / stale release replay | Optional `ts=<unix_secs>` enforcement via `SignaturePolicy.max_age_secs` and `min_timestamp` |
| Key rotation without stranding older installs | `PublicKeys::new([active_key, next_key])` accepts signatures from either trusted key |
| Redirect hijack or HTTPS downgrade | OS backends disable automatic redirects; shared engine enforces `https://`, port 443, path-traversal checks, and strict host allowlists on every hop (max 5) |
| Disk or memory exhaustion | Hard byte caps on manifests (default 512 KiB) and packages (default 128 MiB) enforced both from `Content-Length` and during streaming writes |
| Symlink / archive escape | Archive extraction rejects symlinks, non-regular files, directory swap targets, and invalid filenames |
| Managed install clobbering | Detects Homebrew (Cask & Formula), Scoop, Chocolatey, Winget/MSIX, Flatpak, Snap, and distro packages (`/usr/bin`, `/bin`) and defers updates to the package manager |

## Discovery sources

1. **`Source::github_releases(owner, repo)`** (default, zero infrastructure): sends `HEAD https://github.com/<owner>/<repo>/releases/latest`, reads the `302 Location` tag URL with zero GitHub API quota usage, and fetches `SHA256SUMS.txt` + `SHA256SUMS.txt.minisig` only when a newer SemVer release exists.
2. **`Source::manifest_url(url, releases_page_url, allowed_download_prefixes)`**: fetches a static `latest.json` manifest containing `tag_name`, `html_url`, `assets`, `sha256sums`, and `sha256sums_sig`.

## Cargo features

| Feature | Default | Purpose |
| --- | :---: | --- |
| `native-transport` | Yes | Built-in OS HTTPS backends (`WinHTTP`, `NSURLSession`, `dlopen(libcurl)` / `curl`) |
| `detect-pm` | Yes | Package-manager detection and App Translocation checks |
| `tray-ipc` | No | Local IPC coordinator for split tray + settings desktop apps (Unix domain socket on macOS/Linux, `WM_COPYDATA` + named event on Windows) |

## Quick start

`@rust
use std::time::Duration;
use dappi::{
    Arch, ArchiveLayout, AssetTarget, CheckResult, PackageFormat, Platform, PublicKeys, Source,
    TarCompression, TargetContext, UpdateConfig, Updater, Version, cleanup_after_update,
    spawn_after_exit, wait_for_pid,
};

const PUBKEY: &str = "RWQf6LRCGA9i53mlYecO4IzT51TGPpvWucNSCh1CBM0QTaLn73Y7GFO3";

fn resolve_asset(ctx: &TargetContext<'_>) -> Option<AssetTarget> {
    let v = ctx.version;
    match (ctx.platform, ctx.arch) {
        (Platform::Windows, Arch::X64) => Some(AssetTarget {
            asset_name: format!("myapp-{v}-windows-x64.zip"),
            format: PackageFormat::ZipArchive {
                layout: ArchiveLayout::single_binary("myapp.exe"),
            },
        }),
        (Platform::MacOs, Arch::Arm64 | Arch::X64) => Some(AssetTarget {
            asset_name: format!("myapp-{v}-darwin-{}.tar.gz", ctx.arch.short_name()),
            format: PackageFormat::TarArchive {
                compression: TarCompression::Gz,
                layout: ArchiveLayout::single_binary("myapp"),
            },
        }),
        (Platform::Linux, Arch::X64 | Arch::Arm64) => Some(AssetTarget {
            asset_name: format!("myapp-{v}-linux-{}.tar.xz", ctx.arch.linux_name()),
            format: PackageFormat::TarArchive {
                compression: TarCompression::Xz,
                layout: ArchiveLayout::single_binary("myapp"),
            },
        }),
        _ => None,
    }
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let state_dir = std::env::temp_dir().join("myapp-state");
    cleanup_after_update(&state_dir, &["myapp", "myapp.exe"]);

    let cfg = UpdateConfig::new(
        "myapp",
        Version::parse(env!("CARGO_PKG_VERSION")).expect("valid semver"),
        Source::github_releases("Microck", "myapp"),
        PublicKeys::single(PUBKEY),
        state_dir,
        resolve_asset,
    );
    let updater = Updater::new(cfg);

    if let CheckResult::UpdateAvailable(release) = updater.check()? {
        let installed = updater.install(&release)?;
        spawn_after_exit(&installed.outcome, std::process::id(), "--wait-pid", &[])?;
        let _keep_lock_until_exit = installed;
        std::process::exit(0);
    }
    Ok(())
}
`@

See [examples/cli_self_update.rs](examples/cli_self_update.rs) and [examples/desktop_app.rs](examples/desktop_app.rs) for complete CLI, desktop NSIS/DMG, and multi-binary bundle setups.

## Release signing in CI

Generate a minisign keypair once:

`@sh
minisign -G -p minisign.pub -s minisign.key
`@

Embed the base64 public key from `minisign.pub` in your binary, store `minisign.key` as the `MINISIGN_SECRET_KEY` repository secret, and call the reusable workflow in [.github/workflows/release-sign.yml](.github/workflows/release-sign.yml). It hashes your built release artifacts into `SHA256SUMS`, signs them with trusted comment `<app_id>-release:v<version> ts=<unix_epoch>`, and optionally emits `latest.json`.

## License

Dual-licensed under [MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE), at your option.
