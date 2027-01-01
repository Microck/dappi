//! Install-method and target platform detection across Windows, macOS, and Linux.
//!
//! Managed installations (Homebrew, Scoop, Chocolatey, Winget/MSIX, Flatpak, Snap, distro
//! packages) defer updates to their package manager and skip background self-update checks.

use std::path::{Path, PathBuf};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Platform {
    Windows,
    MacOs,
    Linux,
}

impl Platform {
    pub const fn current() -> Self {
        if cfg!(windows) {
            Self::Windows
        } else if cfg!(target_os = "macos") {
            Self::MacOs
        } else {
            Self::Linux
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Arch {
    X64,
    Arm64,
}

impl Arch {
    pub fn current() -> Option<Self> {
        Self::from_rust_arch(std::env::consts::ARCH)
    }

    pub fn from_rust_arch(arch: &str) -> Option<Self> {
        match arch {
            "x86_64" => Some(Self::X64),
            "aarch64" => Some(Self::Arm64),
            _ => None,
        }
    }

    /// Common Linux naming convention (`amd64` / `arm64`).
    pub const fn linux_name(self) -> &'static str {
        match self {
            Self::X64 => "amd64",
            Self::Arm64 => "arm64",
        }
    }

    /// Common Windows / macOS naming convention (`x64` / `arm64`).
    pub const fn short_name(self) -> &'static str {
        match self {
            Self::X64 => "x64",
            Self::Arm64 => "arm64",
        }
    }
}

/// How the running executable was installed on this machine.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InstallMethod {
    Direct,
    AppImage,
    HomebrewCask,
    HomebrewFormula,
    Scoop,
    Chocolatey,
    Winget,
    Flatpak,
    Snap,
    DistroPackage,
}

impl InstallMethod {
    /// Returns `true` when a package manager owns updates for this installation.
    pub const fn is_managed(self) -> bool {
        !matches!(self, Self::Direct | Self::AppImage)
    }

    pub const fn manager_name(self) -> Option<&'static str> {
        match self {
            Self::HomebrewCask | Self::HomebrewFormula => Some("Homebrew"),
            Self::Scoop => Some("Scoop"),
            Self::Chocolatey => Some("Chocolatey"),
            Self::Winget => Some("Winget"),
            Self::Flatpak => Some("Flatpak"),
            Self::Snap => Some("Snap"),
            Self::DistroPackage => Some("your system package manager"),
            Self::Direct | Self::AppImage => None,
        }
    }

    /// Suggested manual upgrade command for managed installations.
    pub fn upgrade_command(self, package_slug: &str, flatpak_id: Option<&str>) -> Option<String> {
        match self {
            Self::HomebrewCask => Some(format!("brew upgrade --cask {package_slug}")),
            Self::HomebrewFormula => Some(format!("brew upgrade {package_slug}")),
            Self::Scoop => Some(format!("scoop update {package_slug}")),
            Self::Chocolatey => Some(format!("choco upgrade {package_slug}")),
            Self::Winget => Some(format!("winget upgrade {package_slug}")),
            Self::Flatpak => flatpak_id.map(|id| format!("flatpak update {id}")),
            Self::Snap => Some(format!("snap refresh {package_slug}")),
            Self::DistroPackage | Self::Direct | Self::AppImage => None,
        }
    }
}

/// Pure inputs read from environment and filesystem so detection is deterministically testable.
#[derive(Default, Clone, Debug)]
pub struct InstallContext {
    pub flatpak_id: Option<String>,
    pub flatpak_info_exists: bool,
    pub snap: Option<String>,
    pub appimage: Option<String>,
    pub scoop: Option<String>,
    pub scoop_global: Option<String>,
    pub chocolatey: Option<String>,
    pub home: Option<PathBuf>,
    pub homebrew_cask_present: bool,
}

/// Detects the install method of the currently running executable.
pub fn detect_current_install(app_slug: &str, app_bundle_name: Option<&str>, version: &str) -> InstallMethod {
    let exe = std::env::current_exe()
        .map(|p| std::fs::canonicalize(&p).unwrap_or(p))
        .unwrap_or_default();
    let home = std::env::var_os("HOME").map(PathBuf::from);
    let homebrew_cask_present = if cfg!(target_os = "macos") {
        let mut roots = Vec::with_capacity(3);
        if let Some(prefix) = std::env::var_os("HOMEBREW_PREFIX") {
            roots.push(PathBuf::from(prefix));
        }
        roots.push(PathBuf::from("/opt/homebrew"));
        roots.push(PathBuf::from("/usr/local"));
        has_homebrew_cask_version(&roots, app_slug, app_bundle_name, version)
    } else {
        false
    };
    let ctx = InstallContext {
        flatpak_id: env_non_empty("FLATPAK_ID"),
        flatpak_info_exists: cfg!(target_os = "linux") && Path::new("/.flatpak-info").exists(),
        snap: env_non_empty("SNAP"),
        appimage: env_non_empty("APPIMAGE"),
        scoop: env_non_empty("SCOOP"),
        scoop_global: env_non_empty("SCOOP_GLOBAL"),
        chocolatey: env_non_empty("ChocolateyInstall"),
        home,
        homebrew_cask_present,
    };
    detect_install_method(Platform::current(), &exe, app_slug, app_bundle_name, &ctx)
}

fn env_non_empty(name: &str) -> Option<String> {
    std::env::var(name).ok().filter(|v| !v.is_empty())
}

/// Checks whether a Homebrew Caskroom directory exists for `app_slug` / `version` whose bundle
/// was moved into `Applications`.
pub fn has_homebrew_cask_version(
    roots: &[PathBuf],
    app_slug: &str,
    app_bundle_name: Option<&str>,
    version: &str,
) -> bool {
    roots.iter().any(|root| {
        let version_dir = root.join("Caskroom").join(app_slug).join(version);
        if !version_dir.is_dir() {
            return false;
        }
        match app_bundle_name {
            Some(bundle) => !version_dir.join(bundle).exists(),
            None => true,
        }
    })
}

pub(crate) fn normalize_path(path: &Path) -> String {
    let norm = path.to_string_lossy().replace('\\', "/");
    if let Some(stripped) = norm
        .strip_prefix("//?/UNC/")
        .or_else(|| norm.strip_prefix("//?/unc/"))
    {
        format!("//{stripped}")
    } else if let Some(stripped) = norm.strip_prefix("//?/") {
        stripped.to_owned()
    } else {
        norm
    }
}

fn is_macos_app_bundle_install(norm_exe: &str, bundle_name: Option<&str>, home: Option<&Path>) -> bool {
    let Some(bundle) = bundle_name else {
        return norm_exe.starts_with("/Applications/");
    };
    let sys_prefix = format!("/Applications/{bundle}/");
    if norm_exe.starts_with(&sys_prefix) {
        return true;
    }
    if let Some(home) = home {
        let home_norm = normalize_path(home);
        let user_prefix = format!(
            "{}/Applications/{bundle}/",
            home_norm.trim_end_matches('/')
        );
        if norm_exe.starts_with(&user_prefix) {
            return true;
        }
    }
    false
}

/// Pure install-method classification from platform, canonical executable path, and context.
pub fn detect_install_method(
    platform: Platform,
    exe: &Path,
    app_slug: &str,
    app_bundle_name: Option<&str>,
    ctx: &InstallContext,
) -> InstallMethod {
    let norm = normalize_path(exe);
    match platform {
        Platform::Linux => {
            if ctx.flatpak_id.as_deref().is_some_and(|s| !s.is_empty())
                || ctx.flatpak_info_exists
                || norm.starts_with("/app/")
            {
                return InstallMethod::Flatpak;
            }
            if ctx.snap.as_deref().is_some_and(|s| !s.is_empty()) || norm.starts_with("/snap/") {
                return InstallMethod::Snap;
            }
            if ctx.appimage.as_deref().is_some_and(|s| !s.is_empty()) {
                return InstallMethod::AppImage;
            }
            if norm.contains("/linuxbrew/") || norm.contains("/Cellar/") {
                return InstallMethod::HomebrewFormula;
            }
            if (norm.starts_with("/usr/") && !norm.starts_with("/usr/local/"))
                || norm.starts_with("/bin/")
                || norm.starts_with("/sbin/")
                || norm.starts_with("/nix/store/")
                || norm.starts_with("/gnu/store/")
                || norm.starts_with("/run/current-system/")
            {
                return InstallMethod::DistroPackage;
            }
            InstallMethod::Direct
        }
        Platform::MacOs => {
            if norm.contains("/Cellar/") {
                return InstallMethod::HomebrewFormula;
            }
            if norm.contains("/Caskroom/") {
                return InstallMethod::HomebrewCask;
            }
            if ctx.homebrew_cask_present
                && is_macos_app_bundle_install(&norm, app_bundle_name, ctx.home.as_deref())
            {
                return InstallMethod::HomebrewCask;
            }
            if norm.starts_with("/nix/store/") || norm.starts_with("/opt/local/") {
                return InstallMethod::DistroPackage;
            }
            InstallMethod::Direct
        }
        Platform::Windows => {
            let lower = norm.to_ascii_lowercase();
            let slug_lower = app_slug.to_ascii_lowercase();
            for root in [ctx.scoop.as_deref(), ctx.scoop_global.as_deref()]
                .into_iter()
                .flatten()
            {
                let base = root.replace('\\', "/").to_ascii_lowercase();
                let base = base.trim_end_matches('/');
                if !base.is_empty()
                    && (lower.starts_with(&format!("{base}/apps/"))
                        || lower.starts_with(&format!("{base}/shims/")))
                {
                    return InstallMethod::Scoop;
                }
            }
            if lower.contains(&format!("/scoop/apps/{slug_lower}/"))
                || lower.contains("/scoop/shims/")
            {
                return InstallMethod::Scoop;
            }
            if let Some(choco) = ctx.chocolatey.as_deref() {
                let base = choco.replace('\\', "/").to_ascii_lowercase();
                let base = base.trim_end_matches('/');
                if !base.is_empty() && lower.starts_with(&format!("{base}/")) {
                    return InstallMethod::Chocolatey;
                }
            }
            if lower.contains("/programdata/chocolatey/") {
                return InstallMethod::Chocolatey;
            }
            if lower.contains("/windowsapps/")
                || lower.contains("/microsoft/winget/packages/")
            {
                return InstallMethod::Winget;
            }
            InstallMethod::Direct
        }
    }
}

/// Returns the enclosing `*.app` bundle for `.../Foo.app/Contents/MacOS/Foo`.
pub fn macos_app_bundle(exe: &Path) -> Option<PathBuf> {
    let macos_dir = exe.parent()?;
    if macos_dir.file_name().and_then(|n| n.to_str()) != Some("MacOS") {
        return None;
    }
    let contents_dir = macos_dir.parent()?;
    if contents_dir.file_name().and_then(|n| n.to_str()) != Some("Contents") {
        return None;
    }
    let bundle = contents_dir.parent()?;
    if bundle.extension().and_then(|ext| ext.to_str()) != Some("app") {
        return None;
    }
    Some(bundle.to_path_buf())
}

/// Returns `true` when macOS launched the bundle from a read-only App Translocation mount.
pub fn is_app_translocated(path: &Path) -> bool {
    let by_path = normalize_path(path).contains("/AppTranslocation/");
    #[cfg(target_os = "macos")]
    {
        by_path || macos_sec_translocate_check(path)
    }
    #[cfg(not(target_os = "macos"))]
    {
        by_path
    }
}

/// Queries macOS `SecTranslocateIsTranslocatedURL` dynamically from `Security.framework` so
/// translocated bundles are caught even if Apple changes the mount path convention.
#[cfg(target_os = "macos")]
fn macos_sec_translocate_check(path: &Path) -> bool {
    use std::ffi::c_void;
    use objc2_foundation::{NSString, NSURL};

    type SecTranslocateFn = unsafe extern "C" fn(*const c_void, *mut bool, *mut *mut c_void) -> bool;

    let Some(path_str) = path.to_str() else {
        return false;
    };
    let lib = unsafe {
        libc::dlopen(
            c"/System/Library/Frameworks/Security.framework/Security".as_ptr(),
            libc::RTLD_LAZY | libc::RTLD_LOCAL,
        )
    };
    if lib.is_null() {
        return false;
    }
    let sym = unsafe { libc::dlsym(lib, c"SecTranslocateIsTranslocatedURL".as_ptr()) };
    if sym.is_null() {
        unsafe { libc::dlclose(lib) };
        return false;
    }
    let func = unsafe { std::mem::transmute::<*mut c_void, SecTranslocateFn>(sym) };
    let ns_path = NSString::from_str(path_str);
    let url = NSURL::fileURLWithPath(&ns_path);
    let url_ptr: *const c_void = (&*url as *const NSURL).cast();
    let mut is_translocated = false;
    let mut err_out: *mut c_void = std::ptr::null_mut();
    let ok = unsafe { func(url_ptr, &mut is_translocated, &mut err_out) };

    unsafe { libc::dlclose(lib) };
    ok && is_translocated
}

/// Whether a Windows direct install came from an NSIS installer (`Uninstall.exe` present) or
/// a portable archive/binary.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WindowsInstallKind {
    NsisInstaller,
    Portable,
}

pub fn detect_windows_install_kind(exe: &Path) -> WindowsInstallKind {
    if exe
        .parent()
        .is_some_and(|dir| dir.join("Uninstall.exe").is_file())
    {
        WindowsInstallKind::NsisInstaller
    } else {
        WindowsInstallKind::Portable
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classifies_all_package_managers() {
        let plain = InstallContext::default();
        assert_eq!(
            detect_install_method(Platform::Linux, Path::new("/home/me/.local/bin/app"), "app", None, &plain),
            InstallMethod::Direct
        );
        assert_eq!(
            detect_install_method(Platform::Linux, Path::new("/usr/bin/app"), "app", None, &plain),
            InstallMethod::DistroPackage
        );
        assert_eq!(
            detect_install_method(Platform::Linux, Path::new("/app/bin/app"), "app", None, &plain),
            InstallMethod::Flatpak
        );
        assert_eq!(
            detect_install_method(
                Platform::Linux,
                Path::new("/tmp/.mount_app/app"),
                "app",
                None,
                &InstallContext {
                    appimage: Some("/home/me/app.AppImage".into()),
                    ..Default::default()
                }
            ),
            InstallMethod::AppImage
        );
        assert_eq!(
            detect_install_method(
                Platform::Windows,
                Path::new(r"C:\Users\me\scoop\apps\clept\current\clept.exe"),
                "clept",
                None,
                &plain
            ),
            InstallMethod::Scoop
        );
        assert_eq!(
            detect_install_method(
                Platform::Windows,
                Path::new(r"C:\ProgramData\chocolatey\bin\clept.exe"),
                "clept",
                None,
                &plain
            ),
            InstallMethod::Chocolatey
        );
        assert_eq!(
            detect_install_method(
                Platform::Windows,
                Path::new(r"C:\Users\me\AppData\Local\Microsoft\WinGet\Packages\Microck.Clept\clept.exe"),
                "clept",
                None,
                &plain
            ),
            InstallMethod::Winget
        );
        assert_eq!(
            detect_install_method(
                Platform::MacOs,
                Path::new("/Applications/Clept.app/Contents/MacOS/clept"),
                "clept",
                Some("Clept.app"),
                &InstallContext {
                    homebrew_cask_present: true,
                    ..Default::default()
                }
            ),
            InstallMethod::HomebrewCask
        );
    }

    #[test]
    fn parses_macos_bundle_and_translocation() {
        assert_eq!(
            macos_app_bundle(Path::new("/Applications/Enquadre.app/Contents/MacOS/Enquadre")),
            Some(PathBuf::from("/Applications/Enquadre.app"))
        );
        assert_eq!(
            macos_app_bundle(Path::new("/usr/local/bin/enquadre")),
            None
        );
        assert!(is_app_translocated(Path::new(
            "/private/var/folders/aa/bb/T/AppTranslocation/1234/d/Enquadre.app"
        )));
    }
}
