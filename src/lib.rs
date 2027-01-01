//! # dappi
//!
//! Ultra-lightweight, zero-TLS cross-OS auto-updater for Rust CLIs, single-binary desktop apps,
//! and multi-binary desktop bundles.
//!
//! - **Zero HTTP/TLS/JSON crate bloat:** uses native OS HTTPS stacks (`WinHTTP` on Windows,
//!   `NSURLSession` on macOS, runtime `dlopen("libcurl.so.4")` with `curl` CLI fallback on Linux)
//!   and a built-in RFC 8259 JSON parser.
//! - **Cryptographically verified:** Ed25519 minisign verification with dual-key rotation,
//!   app-ID + SemVer trusted-comment binding (preventing downgrade/replay attacks), optional
//!   freshness enforcement, and streaming SHA-256 verification.
//! - **OS-optimized atomic replacement:** Windows NSIS silent installers or transactional portable
//!   swaps, macOS `.dmg` or archive (`.zip`/`.tar.*`) verification + `renamex_np(RENAME_SWAP)`
//!   with Team ID preservation (keeping TCC/Keychain grants intact), and Linux AppImage or tarball
//!   transactional swaps.

pub mod apply;
pub mod detect;
pub mod error;
pub mod fs_util;
#[cfg(feature = "tray-ipc")]
pub mod ipc;
mod json;
pub mod source;
pub mod transport;
pub mod verify;
pub mod version;

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

pub use apply::{
    ArchiveLayout, AssetTarget, BinaryEntry, InstallOutcome, InstalledUpdate, MacOsArchiveKind,
    PackageFormat, TarCompression, cleanup_after_update, spawn_after_exit,
    swap_binaries_transactional, wait_for_pid, waited_for_relaunch,
};
pub use detect::{
    Arch, InstallContext, InstallMethod, Platform, WindowsInstallKind, detect_current_install,
    detect_install_method, detect_windows_install_kind, is_app_translocated, macos_app_bundle,
};
pub use error::Error;
pub use fs_util::{CooldownStore, UpdateLock, due_for_check, unix_now};
pub use source::{
    CheckResult, DEFAULT_MAX_ASSET_BYTES, DEFAULT_MAX_MANIFEST_BYTES, Release, ReleaseAsset,
    SignedManifest, Source, parse_manifest_json, safe_download_url, safe_release_url,
};
#[cfg(feature = "native-transport")]
pub use transport::NativeTransport;
pub use transport::{HostAllowlist, HttpRequest, Method, RawResponse, Transport};
pub use verify::{PublicKeys, SignaturePolicy, lookup_sha256, sha256_hex, verify_signed_sums};
pub use version::{Version, is_eligible_update};

/// Context passed to an app's asset-resolver closure when mapping a release to an OS artifact.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TargetContext<'a> {
    pub platform: Platform,
    pub arch: Arch,
    pub install_method: InstallMethod,
    pub windows_kind: Option<WindowsInstallKind>,
    pub version: &'a Version,
}

/// Callback that selects the release asset filename and package format for the current machine.
pub type AssetResolver = Arc<dyn Fn(&TargetContext<'_>) -> Option<AssetTarget> + Send + Sync>;

/// Complete, strongly-typed configuration for an `Updater` instance.
#[derive(Clone)]
pub struct UpdateConfig {
    /// Short lowercase app identifier (e.g. `"enquadre"`, `"clept"`). Used for User-Agent,
    /// package-manager slug detection, and default minisign trusted-comment prefix.
    pub app_id: String,
    /// Currently running SemVer version (typically `Version::parse(env!("CARGO_PKG_VERSION"))`).
    pub current_version: Version,
    /// Release discovery source (`Source::github_releases` or `Source::manifest_url`).
    pub source: Source,
    /// One or more trusted minisign public keys (pass two keys during key rotation).
    pub public_keys: PublicKeys,
    /// Minisign trusted-comment and optional freshness rules.
    pub signature_policy: SignaturePolicy,
    /// Directory storing `update.lock`, `update-check` cooldown state, and temporary installer files.
    pub state_dir: PathBuf,
    /// Maps the current OS/arch/install method + release version to an asset name and package format.
    pub asset_resolver: AssetResolver,
    /// Optional macOS `.app` bundle name (e.g. `"Enquadre.app"`) used for Homebrew Cask detection.
    pub macos_bundle_name: Option<String>,
    /// Whether prerelease versions (`-alpha`, `-rc.1`) are offered as updates.
    pub allow_prerelease: bool,
    /// Network timeout for manifest and checksum checks (default: 15s).
    pub check_timeout: Duration,
    /// Network timeout for release package downloads (default: 300s).
    pub download_timeout: Duration,
    /// Upper bound on manifest / checksum response bytes (default: 512 KiB).
    pub max_manifest_bytes: u64,
    /// Upper bound on downloaded package bytes (default: 128 MiB).
    pub max_asset_bytes: u64,
    /// Minimum interval between automatic background checks (default: 24h).
    pub check_interval: Duration,
    /// Initial startup delay before the first automatic background check (default: 5s).
    pub startup_delay: Duration,
    /// Wakeup cadence for long-lived tray/daemon sessions (default: 6h).
    pub poll_interval: Duration,
}

impl UpdateConfig {
    /// Creates an `UpdateConfig` with safe defaults (24h cooldown, 15s check timeout, 300s
    /// download timeout, 512 KiB manifest cap, 128 MiB asset cap, stable channel).
    pub fn new(
        app_id: impl Into<String>,
        current_version: Version,
        source: Source,
        public_keys: PublicKeys,
        state_dir: PathBuf,
        asset_resolver: impl Fn(&TargetContext<'_>) -> Option<AssetTarget> + Send + Sync + 'static,
    ) -> Self {
        let app_id = app_id.into();
        let signature_policy = SignaturePolicy::for_app(&app_id);
        Self {
            app_id,
            current_version,
            source,
            public_keys,
            signature_policy,
            state_dir,
            asset_resolver: Arc::new(asset_resolver),
            macos_bundle_name: None,
            allow_prerelease: false,
            check_timeout: Duration::from_secs(15),
            download_timeout: Duration::from_secs(300),
            max_manifest_bytes: DEFAULT_MAX_MANIFEST_BYTES,
            max_asset_bytes: DEFAULT_MAX_ASSET_BYTES,
            check_interval: Duration::from_secs(24 * 60 * 60),
            startup_delay: Duration::from_secs(5),
            poll_interval: Duration::from_secs(6 * 60 * 60),
        }
    }

    pub fn user_agent(&self) -> String {
        format!("{}/{}", self.app_id, self.current_version)
    }

    pub fn lock_path(&self) -> PathBuf {
        self.state_dir.join("update.lock")
    }

    pub fn cooldown_store(&self) -> CooldownStore {
        CooldownStore::new(self.state_dir.join("update-check"))
    }
}

/// Primary entry point for checking, verifying, and installing updates.
pub struct Updater<T: Transport> {
    config: UpdateConfig,
    transport: T,
}

#[cfg(feature = "native-transport")]
impl Updater<NativeTransport> {
    pub fn new(config: UpdateConfig) -> Self {
        Self {
            config,
            transport: NativeTransport,
        }
    }
}

impl<T: Transport> Updater<T> {
    pub fn with_transport(config: UpdateConfig, transport: T) -> Self {
        Self { config, transport }
    }

    pub fn config(&self) -> &UpdateConfig {
        &self.config
    }

    pub fn transport(&self) -> &T {
        &self.transport
    }

    /// Detects how this running binary was installed (or `Direct` when `detect-pm` is disabled).
    pub fn install_method(&self) -> InstallMethod {
        #[cfg(feature = "detect-pm")]
        {
            detect_current_install(
                &self.config.app_id,
                self.config.macos_bundle_name.as_deref(),
                &self.config.current_version.to_string(),
            )
        }
        #[cfg(not(feature = "detect-pm"))]
        {
            InstallMethod::Direct
        }
    }

    /// Resolves the target release asset for the current machine and `version`.
    pub fn resolve_target(&self, version: &Version) -> Option<AssetTarget> {
        let method = self.install_method();
        if method.is_managed() {
            return None;
        }
        let arch = Arch::current()?;
        let platform = Platform::current();
        let windows_kind = if platform == Platform::Windows {
            std::env::current_exe()
                .ok()
                .map(|exe| detect_windows_install_kind(&exe))
        } else {
            None
        };
        let ctx = TargetContext {
            platform,
            arch,
            install_method: method,
            windows_kind,
            version,
        };
        (self.config.asset_resolver)(&ctx)
    }

    /// Returns `true` when this build can verify and install `release` in place.
    pub fn can_install(&self, release: &Release) -> bool {
        if self.config.public_keys.is_empty() || !self.transport.is_available() {
            return false;
        }
        if !is_eligible_update(
            &self.config.current_version,
            &release.version,
            self.config.allow_prerelease,
        ) {
            return false;
        }
        let Some(target) = self.resolve_target(&release.version) else {
            return false;
        };
        let Some(manifest) = &release.manifest else {
            return false;
        };
        let Some(asset) = release.resolve_asset(&self.config.source, &target.asset_name) else {
            return false;
        };
        let prefixes = self.config.source.download_prefixes();
        safe_download_url(&asset.url, &prefixes).is_some()
            && asset
                .size
                .is_none_or(|sz| sz > 0 && sz <= self.config.max_asset_bytes)
            && lookup_sha256(&manifest.sha256sums, &target.asset_name).is_ok()
    }

    /// Queries the configured `Source` for a newer release and refreshes the cooldown file on success.
    ///
    /// Blocks on network I/O; invoke off the UI thread.
    pub fn check(&self) -> Result<CheckResult, Error> {
        #[cfg(feature = "detect-pm")]
        {
            let method = self.install_method();
            if method.is_managed() {
                return Err(Error::ManagedInstall(method));
            }
        }
        if !self.transport.is_available() {
            return Err(Error::TransportUnavailable(
                "no HTTPS transport available on this machine",
            ));
        }
        let ua = self.config.user_agent();
        let outcome = source::check_source(
            &self.transport,
            &source::CheckParams {
                source: &self.config.source,
                current: &self.config.current_version,
                allow_prerelease: self.config.allow_prerelease,
                user_agent: &ua,
                timeout: self.config.check_timeout,
                max_manifest_bytes: self.config.max_manifest_bytes,
                max_asset_bytes: self.config.max_asset_bytes,
            },
        )?;
        let _ = self.config.cooldown_store().record_attempt(unix_now());
        Ok(outcome)
    }

    /// Acquires `update.lock`, verifies `release`'s Ed25519 minisign signature and trusted comment,
    /// downloads the matching OS package with streaming SHA-256 verification, and swaps it in place.
    pub fn install(&self, release: &Release) -> Result<InstalledUpdate, Error> {
        #[cfg(feature = "detect-pm")]
        {
            let method = self.install_method();
            if method.is_managed() {
                return Err(Error::ManagedInstall(method));
            }
        }
        if !is_eligible_update(
            &self.config.current_version,
            &release.version,
            self.config.allow_prerelease,
        ) {
            return Err(Error::InvalidManifest(
                "release is not newer than the installed version".to_owned(),
            ));
        }
        let target = self
            .resolve_target(&release.version)
            .ok_or_else(|| Error::UnsupportedPlatform("no matching release package for this machine".to_owned()))?;
        let manifest = release
            .manifest
            .as_ref()
            .ok_or_else(|| Error::Signature("release has no signed checksum manifest".to_owned()))?;
        let asset = release
            .resolve_asset(&self.config.source, &target.asset_name)
            .ok_or_else(|| Error::AssetMissing(target.asset_name.clone()))?;

        let prefixes = self.config.source.download_prefixes();
        let valid_url = safe_download_url(&asset.url, &prefixes).ok_or_else(|| {
            Error::RedirectBlocked(format!("asset URL outside allowed prefixes: {}", asset.url))
        })?;

        // Verify Ed25519 signature and version/timestamp binding BEFORE opening any download socket.
        let expected_sha256 = verify_signed_sums(
            &self.config.public_keys,
            &self.config.signature_policy,
            &release.version,
            &manifest.sha256sums,
            &manifest.sha256sums_sig,
            &target.asset_name,
            unix_now(),
        )?;

        let allowed_hosts = self.config.source.allowed_hosts()?;
        let lock = UpdateLock::acquire(&self.config.lock_path())?;
        let ua = self.config.user_agent();
        let dl = transport::VerifiedDownload {
            transport: &self.transport,
            url: valid_url,
            user_agent: &ua,
            timeout: self.config.download_timeout,
            expected_size: asset.size,
            max_bytes: self.config.max_asset_bytes,
            expected_sha256: &expected_sha256,
            allowed_hosts: &allowed_hosts,
        };
        let outcome = apply::apply_package(
            &target.format,
            &self.config.app_id,
            &self.config.state_dir,
            &release.version,
            &dl,
        )?;
        Ok(InstalledUpdate::new(outcome, lock))
    }

    /// Spawns one low-overhead background thread that checks at most once per `check_interval`
    /// while `is_enabled()` returns `true`. Managed installs return immediately without spawning.
    pub fn spawn_background_check(
        self: Arc<Self>,
        is_enabled: impl Fn() -> bool + Send + 'static,
        on_update: impl Fn(Release) + Send + 'static,
    ) where
        T: 'static,
    {
        if self.install_method().is_managed() {
            return;
        }
        let thread_name = format!("{}-update", self.config.app_id);
        let _ = std::thread::Builder::new().name(thread_name).spawn(move || {
            std::thread::sleep(self.config.startup_delay);
            let store = self.config.cooldown_store();
            let interval_secs = self.config.check_interval.as_secs();
            let mut last_attempt = store.last_attempt();
            let mut notified: Option<Version> = None;
            loop {
                if self.transport.is_available() && is_enabled() {
                    last_attempt = last_attempt.max(store.last_attempt());
                    let now = unix_now();
                    if due_for_check(now, last_attempt, interval_secs) {
                        last_attempt = now;
                        let _ = store.record_attempt(now);
                        if let Ok(CheckResult::UpdateAvailable(release)) = self.check()
                            && notified.as_ref() != Some(&release.version)
                        {
                            notified = Some(release.version.clone());
                            on_update(release);
                        }
                    }
                }
                std::thread::sleep(self.config.poll_interval);
            }
        });
    }

    /// Opens a validated release page URL in the user's default browser.
    pub fn open_release_page(&self, url: &str) {
        let base = self.config.source.releases_page_url();
        let target = safe_release_url(url, &base);
        open_url_in_browser(target);
    }

    /// Best-effort startup cleanup of staged update artifacts and Windows `.old` backup files.
    pub fn cleanup_after_update(&self, binary_names: &[&str]) {
        cleanup_after_update(&self.config.state_dir, binary_names);
    }
}

fn open_url_in_browser(target: &str) {
    #[cfg(windows)]
    {
        use windows_sys::Win32::UI::{Shell::ShellExecuteW, WindowsAndMessaging::SW_SHOWNORMAL};
        let verb: Vec<u16> = "open\0".encode_utf16().collect();
        let wide: Vec<u16> = target.encode_utf16().chain([0]).collect();
        unsafe {
            ShellExecuteW(
                std::ptr::null_mut(),
                verb.as_ptr(),
                wide.as_ptr(),
                std::ptr::null(),
                std::ptr::null(),
                SW_SHOWNORMAL,
            );
        }
    }
    #[cfg(target_os = "macos")]
    {
        let _ = std::process::Command::new("/usr/bin/open")
            .arg(target)
            .spawn();
    }
    #[cfg(target_os = "linux")]
    {
        let _ = std::process::Command::new("xdg-open").arg(target).spawn();
    }
}
