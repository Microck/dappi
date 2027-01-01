<div align="center">
<h1>dappi</h1>
<p>Ultra-lightweight, zero-TLS cross-OS auto-updater for Rust CLIs, desktop apps, and multi-binary bundles. Named after 脱皮 (molting): a running binary cleanly shedding its old executable in place.</p>
<a href="https://github.com/Microck/dappi/actions/workflows/ci.yml"><picture><source media="(prefers-color-scheme: dark)" srcset="https://shieldcn.dev/github/ci/Microck/dappi.svg?workflow=ci.yml&amp;branch=main&amp;variant=secondary&amp;size=xs&amp;logo=false&amp;mode=dark"><img src="https://shieldcn.dev/github/ci/Microck/dappi.svg?workflow=ci.yml&amp;branch=main&amp;variant=secondary&amp;size=xs&amp;logo=false&amp;mode=light" alt="CI status"></picture></a>
</div>

## Why dappi

Most Rust self-updaters pull in `reqwest`, `rustls`, `tokio`, and `serde_json`, adding 1.4 to 4.1 MiB to stripped release binaries. `dappi` uses each OS's built-in HTTPS stack and ships its own strict RFC 8259 JSON parser, SemVer parser, and staging primitives.

Only two cross-platform Rust crates enter the dependency tree: `minisign-verify` (Ed25519 signature verification) and `sha2` (streaming SHA-256).

### Cross-OS benchmarks (GitHub Actions runners, `rustc 1.101.0`)

Measured via [scripts/bench.py](scripts/bench.py) across `windows-latest` (`x86_64-pc-windows-msvc`), `macos-latest` (`aarch64-apple-darwin`), and `ubuntu-latest` (`x86_64-unknown-linux-gnu`) using identical release settings (`opt-level = "z"`, `lto = "fat"`, `codegen-units = 1`, `panic = "abort"`, `strip = true`, offline warm cache):

| Crate | Scope | Windows x64 overhead | macOS ARM64 overhead | Linux x64 overhead | Deps (Win / Mac / Lin) | Clean build (Win / Mac / Lin) |
| --- | --- | ---: | ---: | ---: | ---: | ---: |
| Minimal CLI baseline | `std::fs` + `Command` | 206.0 KiB total | 313.3 KiB total | 321.3 KiB total | 0 / 0 / 0 | 4.1 s / 8.0 s / 2.1 s |
| `self-replace 1.5.1` | Swap primitive only | 218.0 KiB total | 296.5 KiB total | 303.7 KiB total | 9 / 10 / 10 | 3.2 s / 6.4 s / 3.3 s |
| **`dappi 0.1.0`** | **Full (HTTPS + minisign + SHA-256 + swap + PM detect)** | **+140.5 KiB** | **+149.5 KiB** | **+178.4 KiB** | **14 / 20 / 13** | **6.0 s / 11.4 s / 4.9 s** |
| `update-informer 1.4.0` | Check only (`ureq` + `rustls`) | +1,471.5 KiB (10.5x) | +1,371.8 KiB (9.2x) | +2,082.1 KiB (11.7x) | 55 / 54 / 54 | 47.9 s / 56.4 s / 44.9 s |
| `axoupdater 0.10.3` | Full (`cargo-dist`, `reqwest` + `tokio`, no sigs) | +1,912.5 KiB (13.6x) | +1,733.9 KiB (11.6x) | +2,602.5 KiB (14.6x) | 176 / 167 / 164 | 73.6 s / 87.4 s / 45.6 s |
| `self_update 1.4.0` (lean) | Full (`ureq` + `rustls` + `sha2` + `zipsign` + `tar.gz`) | +2,927.0 KiB (20.8x) | +2,491.2 KiB (16.7x) | +3,743.0 KiB (21.0x) | 99 / 100 / 103 | 61.5 s / 71.6 s / 47.2 s |
| `self_update 1.4.0` (default) | Full (`reqwest` + `rustls` + `tar.gz` + progress bar) | +3,202.0 KiB (22.8x) | +2,771.1 KiB (18.5x) | +4,111.6 KiB (23.0x) | 161 / 167 / 164 | 82.0 s / 101.2 s / 50.2 s |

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
