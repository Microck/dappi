# Changelog

All notable changes to `dappi` are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.1.0] - 2027-01-02

Initial release.

### Added

- Native OS HTTPS transports with zero bundled TLS crates: `WinHTTP` (Windows), `NSURLSession` (macOS), and runtime `dlopen("libcurl.so.4")` with `curl -q` fallback (Linux).
- Shared redirect and download engine enforcing HTTPS-only port 443, path-traversal checks, strict host allowlists on every hop, and hard byte caps.
- Dual-key Ed25519 minisign verification (`minisign-verify`) with `<app_id>-release:v<version>` anti-rollback/cross-app binding, optional `ts=` freshness caps, and streaming SHA-256 verification.
- Release discovery via zero-infrastructure GitHub `HEAD /releases/latest` redirects or static `latest.json` manifests, backed by a zero-dependency RFC 8259 JSON parser and SemVer 2.0.0 parser.
- Atomic OS-native update installation: Windows NSIS silent installers and portable ZIP swaps, macOS `.dmg` and `.zip`/`.tar.*` `.app` bundle swaps via `renamex_np(RENAME_SWAP)` with `codesign` Team ID preservation, Linux AppImage/tarball/raw swaps, PID handoff, and startup cleanup.
- Single-rename atomic Unix binary replacement and private hard-link rollback journals for multi-binary Unix swaps so existing user `.old` backups are left intact.
- Package-manager and App Translocation detection (Homebrew Cask/Formula, Scoop, Chocolatey, Winget/MSIX, Flatpak, Snap, distro packages).
- Optional `tray-ipc` feature for split tray + settings desktop apps (`0600` Unix domain sockets and Windows `WM_COPYDATA` + named events).
- Cross-OS CI matrix (`windows-latest`, `macos-latest`, `ubuntu-latest`), reusable minisign signing workflow, and cross-OS benchmark script ([scripts/bench.py](scripts/bench.py)).

[Unreleased]: https://github.com/Microck/dappi/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/Microck/dappi/releases/tag/v0.1.0
