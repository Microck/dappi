//! Verified in-place installation, transactional single/multi-binary swapping, PID handoff,
//! relaunch, and post-update cleanup.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use crate::error::Error;
use crate::fs_util::UpdateLock;
use crate::transport::VerifiedDownload;
use crate::version::Version;

#[cfg(target_os = "linux")]
pub(crate) mod linux;
#[cfg(target_os = "macos")]
pub(crate) mod macos;
#[cfg(windows)]
pub(crate) mod windows;

/// Compression algorithm for `.tar.*` release archives.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TarCompression {
    Xz,
    Gz,
    Zstd,
}

impl TarCompression {
    #[cfg(unix)]
    pub(crate) const fn tar_flag(self) -> &'static str {
        match self {
            Self::Xz => "-xJf",
            Self::Gz => "-xzf",
            Self::Zstd => "--zstd",
        }
    }
}

/// One executable binary replaced as part of an archive or portable install.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BinaryEntry {
    /// Filename inside the archive (at archive root or inside a single top-level directory).
    pub archive_name: String,
    /// Target filename in the installation directory.
    pub target_name: String,
}

impl BinaryEntry {
    pub fn same_name(name: impl Into<String>) -> Self {
        let name = name.into();
        Self {
            archive_name: name.clone(),
            target_name: name,
        }
    }
}

/// Describes the binaries and optional companion files inside an archive package.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ArchiveLayout {
    /// Executables to swap transactionally (1 entry for single-binary apps, 2+ for bundles like Clept).
    pub binaries: Vec<BinaryEntry>,
    /// Optional non-executable companion files (e.g. `LICENSE`, `THIRD-PARTY-NOTICES.md`) updated
    /// best-effort only if an existing copy is already present in the install directory.
    pub companion_files: Vec<String>,
    /// Optional expected top-level directory prefix inside the archive (e.g. `app-0.2.0-linux-amd64`).
    pub top_dir: Option<String>,
}

impl ArchiveLayout {
    pub fn single_binary(binary_name: impl Into<String>) -> Self {
        Self {
            binaries: vec![BinaryEntry::same_name(binary_name)],
            companion_files: Vec::new(),
            top_dir: None,
        }
    }

    pub fn multi_binary<I, S>(names: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        Self {
            binaries: names.into_iter().map(BinaryEntry::same_name).collect(),
            companion_files: Vec::new(),
            top_dir: None,
        }
    }

    pub fn with_companions<I, S>(mut self, files: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.companion_files = files.into_iter().map(Into::into).collect();
        self
    }

    pub fn with_top_dir(mut self, dir: impl Into<String>) -> Self {
        self.top_dir = Some(dir.into());
        self
    }
}

/// Archive format used when updating a macOS `.app` bundle without a `.dmg`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MacOsArchiveKind {
    Zip,
    Tar(TarCompression),
}

/// Concrete package format selected for the current machine and installation method.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PackageFormat {
    /// Standalone executable replaced directly (CLI binary or loose portable executable).
    RawBinary,
    /// Linux AppImage pointed to by `$APPIMAGE`.
    LinuxAppImage,
    /// Compressed tar archive unpacked and swapped transactionally.
    TarArchive {
        compression: TarCompression,
        layout: ArchiveLayout,
    },
    /// ZIP archive unpacked (Windows `System32\tar.exe`) and swapped transactionally.
    ZipArchive { layout: ArchiveLayout },
    /// Windows NSIS installer launched silently with `/S ... /D=<install_dir>`.
    WindowsNsis {
        /// Extra silent flags passed before `/D=<dir>` (e.g. `["/S", "/RELAUNCH"]`).
        silent_args: Vec<String>,
    },
    /// macOS disk image (`.dmg`) mounted read-only, signature-verified, and swapped via `renamex_np`.
    MacOsDmg {
        app_bundle_name: String,
        bundle_id: String,
    },
    /// macOS `.app` inside a `.zip` or `.tar.*` archive (faster than `hdiutil` mount).
    MacOsAppArchive {
        app_bundle_name: String,
        bundle_id: String,
        kind: MacOsArchiveKind,
    },
}

/// Resolved release asset filename and package format for a specific target version.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AssetTarget {
    pub asset_name: String,
    pub format: PackageFormat,
}

/// Action the host process must execute right before exiting so the updated version launches cleanly.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum InstallOutcome {
    /// Replacement binary or `.app` bundle is already swapped in place on disk.
    Relaunch { program: PathBuf },
    /// Verified silent installer (e.g. Windows NSIS `Setup.exe`) is staged and ready to execute.
    RunInstaller {
        installer: PathBuf,
        install_dir: PathBuf,
        silent_args: Vec<String>,
    },
}

/// Completed, verified update paired with its exclusive `UpdateLock`.
///
/// Keep this value alive until immediately after calling `spawn_after_exit`, then exit.
pub struct InstalledUpdate {
    pub outcome: InstallOutcome,
    _lock: UpdateLock,
}

impl InstalledUpdate {
    pub(crate) fn new(outcome: InstallOutcome, lock: UpdateLock) -> Self {
        Self {
            outcome,
            _lock: lock,
        }
    }
}

/// Canonical dispatcher mapping one `PackageFormat` to its OS-native installer implementation.
pub(crate) fn apply_package(
    format: &PackageFormat,
    app_id: &str,
    state_dir: &Path,
    version: &Version,
    dl: &VerifiedDownload<'_>,
) -> Result<InstallOutcome, Error> {
    let _ = (app_id, state_dir, version);
    match format {
        #[cfg(windows)]
        PackageFormat::WindowsNsis { silent_args } => {
            windows::install_nsis(state_dir, app_id, version, dl, silent_args.clone())
        }
        #[cfg(windows)]
        PackageFormat::ZipArchive { layout } => windows::install_portable_zip(dl, layout),
        #[cfg(windows)]
        PackageFormat::RawBinary => windows::install_raw_binary(dl),

        #[cfg(target_os = "macos")]
        PackageFormat::MacOsDmg {
            app_bundle_name,
            bundle_id,
        } => macos::install_dmg(app_id, app_bundle_name, bundle_id, dl),
        #[cfg(target_os = "macos")]
        PackageFormat::MacOsAppArchive {
            app_bundle_name,
            bundle_id,
            kind,
        } => macos::install_app_archive(app_id, app_bundle_name, bundle_id, *kind, dl),

        #[cfg(target_os = "linux")]
        PackageFormat::LinuxAppImage => linux::install_appimage(dl),

        #[cfg(unix)]
        PackageFormat::TarArchive {
            compression,
            layout,
        } => {
            let exe =
                std::env::current_exe().map_err(|e| Error::io("locating current binary", e))?;
            install_unix_tar_or_raw(&exe, dl, Some((*compression, layout)))
        }
        #[cfg(unix)]
        PackageFormat::RawBinary => {
            let exe =
                std::env::current_exe().map_err(|e| Error::io("locating current binary", e))?;
            install_unix_tar_or_raw(&exe, dl, None)
        }

        _ => Err(Error::UnsupportedPlatform(format!(
            "package format {format:?} is not supported on this OS"
        ))),
    }
}

/// Validates a plain filename (no path separators, traversal segments, or NUL bytes).
pub(crate) fn validate_plain_filename(name: &str) -> Result<(), Error> {
    if name.is_empty() || name == "." || name == ".." || name.contains(['/', '\\', '\0']) {
        return Err(Error::InvalidConfig(format!(
            "invalid binary or companion filename: {name}"
        )));
    }
    Ok(())
}

/// Finds a regular non-empty extracted file inside `extract_dir`, rejecting symlinks.
pub(crate) fn find_extracted_file(
    extract_dir: &Path,
    top_dir: Option<&str>,
    name: &str,
) -> Result<PathBuf, Error> {
    validate_plain_filename(name)?;
    let mut candidates = Vec::with_capacity(3);
    if let Some(dir) = top_dir {
        validate_plain_filename(dir)?;
        candidates.push(extract_dir.join(dir).join(name));
    }
    candidates.push(extract_dir.join(name));

    if let Ok(entries) = fs::read_dir(extract_dir) {
        let dirs: Vec<PathBuf> = entries
            .flatten()
            .filter_map(|e| {
                let p = e.path();
                fs::symlink_metadata(&p)
                    .ok()
                    .filter(|m| m.is_dir())
                    .map(|_| p)
            })
            .collect();
        if dirs.len() == 1 {
            candidates.push(dirs[0].join(name));
        }
    }

    for path in candidates {
        if let Ok(meta) = fs::symlink_metadata(&path)
            && meta.is_file()
            && meta.len() > 0
        {
            return Ok(path);
        }
    }
    Err(Error::InvalidManifest(format!(
        "update archive did not contain a valid {name}"
    )))
}

/// Resolves all configured binaries from `extract_dir`, swaps them transactionally, and syncs
/// any existing companion files. Shared across Windows portable ZIPs and Unix tarballs.
pub(crate) fn apply_extracted_layout(
    extract_dir: &Path,
    install_dir: &Path,
    layout: &ArchiveLayout,
) -> Result<(), Error> {
    let mut pairs = Vec::with_capacity(layout.binaries.len());
    for entry in &layout.binaries {
        validate_plain_filename(&entry.target_name)?;
        let src = find_extracted_file(extract_dir, layout.top_dir.as_deref(), &entry.archive_name)?;
        pairs.push((install_dir.join(&entry.target_name), src));
    }
    swap_binaries_transactional(&pairs)?;
    for name in &layout.companion_files {
        if validate_plain_filename(name).is_err() {
            continue;
        }
        let dest = install_dir.join(name);
        if dest.is_file()
            && let Ok(src) = find_extracted_file(extract_dir, layout.top_dir.as_deref(), name)
        {
            let _ = fs::copy(src, dest);
        }
    }
    Ok(())
}

/// Extracts a tar archive using the system `tar` binary with a locked `PATH=/usr/bin:/bin`.
#[cfg(unix)]
pub(crate) fn extract_unix_tar(
    archive: &Path,
    extract_dir: &Path,
    compression: TarCompression,
    strip_permissions: bool,
) -> Result<(), Error> {
    let tar = ["/usr/bin/tar", "/bin/tar"]
        .into_iter()
        .map(Path::new)
        .find(|p| p.is_file())
        .ok_or_else(|| Error::ProcessFailed {
            program: "tar",
            detail: "neither /usr/bin/tar nor /bin/tar was found".to_owned(),
        })?;

    let mut cmd = Command::new(tar);
    cmd.env("PATH", "/usr/bin:/bin");
    match compression {
        TarCompression::Zstd => {
            cmd.args(["--zstd", "-xf"]).arg(archive);
        }
        _ => {
            cmd.arg(compression.tar_flag()).arg(archive);
        }
    }
    cmd.arg("--no-same-owner");
    if strip_permissions {
        cmd.arg("--no-same-permissions");
    }
    let status = cmd
        .arg("-C")
        .arg(extract_dir)
        .status()
        .map_err(|e| Error::io("extracting tar archive", e))?;
    if !status.success() {
        return Err(Error::ProcessFailed {
            program: "tar",
            detail: format!("exited with {status}"),
        });
    }
    Ok(())
}

/// Shared Unix tar-or-raw-binary installer used for both Linux tarballs/CLIs and macOS CLIs.
#[cfg(unix)]
pub(crate) fn install_unix_tar_or_raw(
    target_exe: &Path,
    dl: &VerifiedDownload<'_>,
    tar_spec: Option<(TarCompression, &ArchiveLayout)>,
) -> Result<InstallOutcome, Error> {
    let install_dir = target_exe
        .parent()
        .ok_or_else(|| Error::UnsupportedPlatform("binary path has no parent directory".to_owned()))?;
    let stage = crate::fs_util::TempDir::create_in(install_dir, ".dappi-")?;
    let downloaded = stage.path().join("payload");
    dl.download_to(&downloaded)?;

    if let Some((compression, layout)) = tar_spec {
        let extract = stage.path().join("extract");
        fs::create_dir(&extract).map_err(|e| Error::io("creating extraction directory", e))?;
        extract_unix_tar(&downloaded, &extract, compression, true)?;
        apply_extracted_layout(&extract, install_dir, layout)?;
    } else {
        swap_binaries_transactional(&[(target_exe.to_path_buf(), downloaded)])?;
    }

    Ok(InstallOutcome::Relaunch {
        program: target_exe.to_path_buf(),
    })
}

#[cfg(windows)]
/// Backup path used during Windows swaps (`<filename>.old`).
pub(crate) fn backup_path(target: &Path) -> PathBuf {
    let mut name = target
        .file_name()
        .map(std::ffi::OsStr::to_os_string)
        .unwrap_or_else(|| "binary".into());
    name.push(".old");
    target.with_file_name(name)
}

/// Transactionally replaces one or more binaries on the same filesystem with automatic rollback.
///
/// Every replacement is verified as a regular non-empty file and every existing target is verified
/// not to be a directory before any live binary is moved. Unix replaces each target with one
/// atomic rename. Multi-binary Unix swaps keep private rollback links and remove them
/// upon commit; on Windows, `.old` backups remain until the previous PID exits and
/// `cleanup_after_update` deletes them.
pub fn swap_binaries_transactional(pairs: &[(PathBuf, PathBuf)]) -> Result<(), Error> {
    if pairs.is_empty() {
        return Err(Error::InvalidConfig(
            "swap plan must contain at least one binary".to_owned(),
        ));
    }
    for (target, replacement) in pairs {
        if let Ok(target_meta) = fs::symlink_metadata(target)
            && target_meta.is_dir()
        {
            return Err(Error::InvalidConfig(format!(
                "swap target is a directory, not a binary: {}",
                target.display()
            )));
        }
        let meta = fs::symlink_metadata(replacement)
            .map_err(|e| Error::io("inspecting replacement binary before swap", e))?;
        if !meta.is_file() || meta.len() == 0 {
            return Err(Error::InvalidManifest(format!(
                "replacement binary is empty or not a regular file: {}",
                replacement.display()
            )));
        }
        #[cfg(unix)]
        crate::fs_util::copy_executable_mode(target, replacement)?;
    }

    #[cfg(unix)]
    if let [(target, replacement)] = pairs {
        return fs::rename(replacement, target)
            .map_err(|e| Error::io("moving updated binary into place", e));
    }

    struct Moved {
        target: PathBuf,
        backup: Option<PathBuf>,
        replacement_orig: PathBuf,
        installed: bool,
    }

    let mut journal: Vec<Moved> = Vec::with_capacity(pairs.len());

    let commit_res: Result<(), Error> = (|| {
        for (target, replacement) in pairs {
            let backup = if fs::symlink_metadata(target).is_ok() {
                #[cfg(unix)]
                let bak = {
                    let name = format!(".dappi-backup-{}", crate::fs_util::unique_suffix());
                    let path = target.with_file_name(name);
                    fs::hard_link(target, &path)
                        .map_err(|e| Error::io("linking current binary for rollback", e))?;
                    path
                };
                #[cfg(windows)]
                let bak = {
                    let path = backup_path(target);
                    if path.exists() {
                        let _ = fs::remove_file(&path);
                    }
                    fs::rename(target, &path)
                        .map_err(|e| Error::io("moving current binary to backup", e))?;
                    path
                };
                Some(bak)
            } else {
                None
            };
            journal.push(Moved {
                target: target.clone(),
                backup,
                replacement_orig: replacement.clone(),
                installed: false,
            });
            fs::rename(replacement, target)
                .map_err(|e| Error::io("moving updated binary into place", e))?;
            if let Some(last) = journal.last_mut() {
                last.installed = true;
            }
        }
        Ok(())
    })();

    if let Err(err) = commit_res {
        for step in journal.into_iter().rev() {
            if step.installed {
                let _ = fs::rename(&step.target, &step.replacement_orig);
            }
            if let Some(bak) = step.backup {
                #[cfg(unix)]
                if !step.installed {
                    // The original still occupies its path, so rename would be a no-op.
                    let _ = fs::remove_file(bak);
                    continue;
                }
                let _ = fs::rename(&bak, &step.target);
            }
        }
        return Err(err);
    }

    #[cfg(unix)]
    for step in journal {
        if let Some(bak) = step.backup {
            let _ = fs::remove_file(bak);
        }
    }

    Ok(())
}

static WAITED_FOR_RELAUNCH: AtomicBool = AtomicBool::new(false);

pub fn waited_for_relaunch() -> bool {
    WAITED_FOR_RELAUNCH.load(Ordering::Relaxed)
}

/// Waits up to `timeout` for the previous process `pid` to exit and release its locks.
pub fn wait_for_pid(pid: u32, timeout: Duration) {
    WAITED_FOR_RELAUNCH.store(true, Ordering::Relaxed);
    if pid == 0 || pid == std::process::id() {
        return;
    }
    #[cfg(windows)]
    {
        use windows_sys::Win32::Foundation::CloseHandle;
        use windows_sys::Win32::System::Threading::{
            OpenProcess, PROCESS_SYNCHRONIZE, WaitForSingleObject,
        };
        let handle = unsafe { OpenProcess(PROCESS_SYNCHRONIZE, 0, pid) };
        if !handle.is_null() {
            let ms = timeout.as_millis().min(u32::MAX as u128) as u32;
            unsafe {
                WaitForSingleObject(handle, ms);
                CloseHandle(handle);
            }
        }
    }
    #[cfg(unix)]
    {
        let Ok(raw_pid) = libc::pid_t::try_from(pid) else {
            return;
        };
        if raw_pid <= 0 {
            return;
        }
        let deadline = std::time::Instant::now() + timeout;
        while std::time::Instant::now() < deadline {
            let res = unsafe { libc::kill(raw_pid, 0) };
            if res != 0
                && matches!(
                    std::io::Error::last_os_error().raw_os_error(),
                    Some(libc::ESRCH | libc::EPERM)
                )
            {
                break;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
    }
}

/// Spawns the updated application (passing `wait_pid_flag` + `wait_pid`) or staged installer
/// immediately before the current process exits.
pub fn spawn_after_exit(
    outcome: &InstallOutcome,
    wait_pid: u32,
    wait_pid_flag: &str,
    extra_args: &[&str],
) -> Result<(), Error> {
    match outcome {
        InstallOutcome::Relaunch { program } => {
            #[cfg(target_os = "macos")]
            {
                let mut cmd = if program.extension().and_then(|e| e.to_str()) == Some("app") {
                    let mut open = Command::new("/usr/bin/open");
                    open.arg("-n").arg(program).arg("--args");
                    open
                } else {
                    Command::new(program)
                };
                cmd.args([wait_pid_flag, &wait_pid.to_string()])
                    .args(extra_args);
                cmd.spawn()
                    .map_err(|e| Error::io("relaunching updated macOS process", e))?;
                Ok(())
            }
            #[cfg(target_os = "linux")]
            {
                let mut cmd = Command::new(program);
                cmd.args([wait_pid_flag, &wait_pid.to_string()])
                    .args(extra_args)
                    .env_remove("APPIMAGE")
                    .env_remove("APPDIR")
                    .env_remove("ARGV0")
                    .env_remove("OWD");
                cmd.spawn()
                    .map_err(|e| Error::io("relaunching updated Linux binary", e))?;
                Ok(())
            }
            #[cfg(windows)]
            {
                let mut cmd = Command::new(program);
                cmd.args([wait_pid_flag, &wait_pid.to_string()])
                    .args(extra_args);
                cmd.spawn()
                    .map_err(|e| Error::io("relaunching updated Windows binary", e))?;
                Ok(())
            }
        }
        InstallOutcome::RunInstaller {
            installer,
            install_dir,
            silent_args,
        } => {
            #[cfg(windows)]
            {
                windows::spawn_nsis_installer(installer, install_dir, silent_args)
            }
            #[cfg(not(windows))]
            {
                let _ = (installer, install_dir, silent_args);
                Err(Error::UnsupportedPlatform(
                    "Windows installer handoff is only supported on Windows".to_owned(),
                ))
            }
        }
    }
}

/// Best-effort cleanup of staged update artifacts and Windows `.old` backup binaries on startup.
pub fn cleanup_after_update(state_dir: &Path, binary_names: &[&str]) {
    let lock_path = state_dir.join("update.lock");
    let Ok(_lock) = UpdateLock::acquire(&lock_path) else {
        return;
    };

    let updates_dir = state_dir.join("updates");
    if let Ok(entries) = fs::read_dir(&updates_dir) {
        let now = std::time::SystemTime::now();
        let mut keep_dir = false;
        for entry in entries.flatten() {
            let path = entry.path();
            let fresh_reply = path
                .file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.starts_with("reply-"))
                && entry
                    .metadata()
                    .and_then(|m| m.modified())
                    .ok()
                    .and_then(|t| now.duration_since(t).ok())
                    .is_some_and(|age| age < Duration::from_secs(60));
            if fresh_reply {
                keep_dir = true;
                continue;
            }
            if path.is_dir() {
                let _ = fs::remove_dir_all(&path);
            } else {
                let _ = fs::remove_file(&path);
            }
        }
        if !keep_dir {
            let _ = fs::remove_dir(&updates_dir);
        }
    }

    #[cfg(not(windows))]
    let _ = binary_names;
    #[cfg(windows)]
    if let Ok(exe) = std::env::current_exe()
        && let Some(dir) = exe.parent()
    {
        let _ = fs::remove_file(backup_path(&exe));
        for name in binary_names {
            if validate_plain_filename(name).is_ok() {
                let _ = fs::remove_file(backup_path(&dir.join(name)));
            }
        }
    }
}

#[cfg(all(test, unix))]
mod tests {
    use std::collections::HashMap;
    use std::io::Write;
    use std::os::unix::fs::{PermissionsExt, symlink};
    use std::process::Command;
    use std::sync::Arc;
    use std::time::{Duration, SystemTime, UNIX_EPOCH};

    use super::*;
    use crate::transport::{HostAllowlist, HttpRequest, Method, RawResponse, Transport};
    use crate::verify::sha256_hex;

    struct StaticBytesTransport {
        routes: Arc<HashMap<String, Vec<u8>>>,
    }

    impl Transport for StaticBytesTransport {
        fn execute_once(
            &self,
            req: &HttpRequest<'_>,
            sink: &mut dyn Write,
        ) -> Result<RawResponse, Error> {
            let Some(body) = self.routes.get(req.url) else {
                return Ok(RawResponse {
                    status: 404,
                    location: None,
                    content_length: Some(0),
                    bytes_written: 0,
                });
            };
            if req.method == Method::Get {
                sink.write_all(body)
                    .map_err(|e| Error::io("writing test payload", e))?;
            }
            Ok(RawResponse {
                status: 200,
                location: None,
                content_length: Some(body.len() as u64),
                bytes_written: body.len() as u64,
            })
        }
    }

    fn temp_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "dappi-tar-{tag}-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn make_tarball(src_dir: &Path, entry: &str, out_path: &Path, compression: TarCompression) {
        let flag = match compression {
            TarCompression::Gz => "-czf",
            TarCompression::Xz => "-cJf",
            TarCompression::Zstd => "--zstd",
        };
        let mut cmd = Command::new("/usr/bin/tar");
        if compression == TarCompression::Zstd {
            cmd.args(["--zstd", "-cf"]).arg(out_path);
        } else {
            cmd.arg(flag).arg(out_path);
        }
        let status = cmd.arg("-C").arg(src_dir).arg(entry).status().unwrap();
        assert!(status.success(), "tar archive creation failed");
    }

    #[test]
    fn unix_tar_gz_and_xz_install_multi_binary_bundle_sync_companions_and_reject_symlinks() {
        let root = temp_dir("bundle");
        let install_dir = root.join("install");
        let build_dir = root.join("build");
        fs::create_dir_all(&install_dir).unwrap();
        fs::create_dir_all(build_dir.join("clept-0.2.0")).unwrap();

        let main_bin = install_dir.join("clept");
        let helper_bin = install_dir.join("clept-window");
        let license = install_dir.join("LICENSE");
        fs::write(&main_bin, b"#!/bin/sh\necho old-main\n").unwrap();
        fs::write(&helper_bin, b"#!/bin/sh\necho old-helper\n").unwrap();
        fs::write(&license, b"OLD LICENSE").unwrap();
        fs::set_permissions(&main_bin, fs::Permissions::from_mode(0o755)).unwrap();
        fs::set_permissions(&helper_bin, fs::Permissions::from_mode(0o755)).unwrap();

        // Build real .tar.gz with nested top directory + two binaries + companion files.
        let pkg_dir = build_dir.join("clept-0.2.0");
        fs::write(pkg_dir.join("clept"), b"#!/bin/sh\necho new-main-v2\n").unwrap();
        fs::write(
            pkg_dir.join("clept-window"),
            b"#!/bin/sh\necho new-helper-v2\n",
        )
        .unwrap();
        fs::write(pkg_dir.join("LICENSE"), b"NEW LICENSE V2").unwrap();
        fs::write(pkg_dir.join("README.md"), b"SHOULD NOT BE CREATED").unwrap();

        let tgz_path = root.join("clept-0.2.0.tar.gz");
        make_tarball(&build_dir, "clept-0.2.0", &tgz_path, TarCompression::Gz);
        let tgz_bytes = fs::read(&tgz_path).unwrap();
        let tgz_sha = sha256_hex(&tgz_bytes);

        // Also build a real .tar.xz v3 archive.
        fs::write(pkg_dir.join("clept"), b"#!/bin/sh\necho new-main-v3\n").unwrap();
        fs::write(
            pkg_dir.join("clept-window"),
            b"#!/bin/sh\necho new-helper-v3\n",
        )
        .unwrap();
        let txz_path = root.join("clept-0.3.0.tar.xz");
        make_tarball(&build_dir, "clept-0.2.0", &txz_path, TarCompression::Xz);
        let txz_bytes = fs::read(&txz_path).unwrap();
        let txz_sha = sha256_hex(&txz_bytes);

        // And build a malicious tarball where the binary is a symlink to /etc/passwd.
        let evil_dir = root.join("evil");
        fs::create_dir_all(&evil_dir).unwrap();
        symlink("/etc/passwd", evil_dir.join("clept")).unwrap();
        fs::write(evil_dir.join("clept-window"), b"helper").unwrap();
        let evil_tgz = root.join("evil.tar.gz");
        make_tarball(&root, "evil", &evil_tgz, TarCompression::Gz);
        let evil_bytes = fs::read(&evil_tgz).unwrap();
        let evil_sha = sha256_hex(&evil_bytes);

        let mut routes = HashMap::new();
        let url_gz = "https://github.com/Microck/clept/releases/download/v0.2.0/clept.tar.gz";
        let url_xz = "https://github.com/Microck/clept/releases/download/v0.3.0/clept.tar.xz";
        let url_evil = "https://github.com/Microck/clept/releases/download/v0.4.0/evil.tar.gz";
        routes.insert(url_gz.to_owned(), tgz_bytes.clone());
        routes.insert(url_xz.to_owned(), txz_bytes.clone());
        routes.insert(url_evil.to_owned(), evil_bytes.clone());
        let transport = StaticBytesTransport {
            routes: Arc::new(routes),
        };
        let hosts = HostAllowlist::github_defaults();
        let layout = ArchiveLayout::multi_binary(["clept", "clept-window"])
            .with_companions(["LICENSE", "README.md"]);

        // 1. Bad SHA-256 fails before extraction and leaves v1 intact.
        let bad_dl = VerifiedDownload {
            transport: &transport,
            url: url_gz,
            user_agent: "clept/0.1.0",
            timeout: Duration::from_secs(5),
            expected_size: Some(tgz_bytes.len() as u64),
            max_bytes: 1024 * 1024,
            expected_sha256: "0000000000000000000000000000000000000000000000000000000000000000",
            allowed_hosts: &hosts,
        };
        assert!(matches!(
            install_unix_tar_or_raw(&main_bin, &bad_dl, Some((TarCompression::Gz, &layout))),
            Err(Error::ChecksumMismatch { .. })
        ));
        assert_eq!(fs::read(&main_bin).unwrap(), b"#!/bin/sh\necho old-main\n");

        // 2. Valid .tar.gz installs both binaries, preserves +x, updates LICENSE, skips absent README.md.
        let gz_dl = VerifiedDownload {
            transport: &transport,
            url: url_gz,
            user_agent: "clept/0.1.0",
            timeout: Duration::from_secs(5),
            expected_size: Some(tgz_bytes.len() as u64),
            max_bytes: 1024 * 1024,
            expected_sha256: &tgz_sha,
            allowed_hosts: &hosts,
        };
        let outcome =
            install_unix_tar_or_raw(&main_bin, &gz_dl, Some((TarCompression::Gz, &layout)))
                .unwrap();
        assert_eq!(outcome, InstallOutcome::Relaunch { program: main_bin.clone() });
        assert_eq!(fs::read(&main_bin).unwrap(), b"#!/bin/sh\necho new-main-v2\n");
        assert_eq!(
            fs::read(&helper_bin).unwrap(),
            b"#!/bin/sh\necho new-helper-v2\n"
        );
        assert_ne!(fs::metadata(&main_bin).unwrap().permissions().mode() & 0o100, 0);
        assert_ne!(fs::metadata(&helper_bin).unwrap().permissions().mode() & 0o100, 0);
        assert_eq!(fs::read(&license).unwrap(), b"NEW LICENSE V2");
        assert!(!install_dir.join("README.md").exists());

        // 3. Valid .tar.xz updates cleanly to v3.
        let xz_dl = VerifiedDownload {
            transport: &transport,
            url: url_xz,
            user_agent: "clept/0.2.0",
            timeout: Duration::from_secs(5),
            expected_size: Some(txz_bytes.len() as u64),
            max_bytes: 1024 * 1024,
            expected_sha256: &txz_sha,
            allowed_hosts: &hosts,
        };
        install_unix_tar_or_raw(&main_bin, &xz_dl, Some((TarCompression::Xz, &layout))).unwrap();
        assert_eq!(fs::read(&main_bin).unwrap(), b"#!/bin/sh\necho new-main-v3\n");
        assert_eq!(
            fs::read(&helper_bin).unwrap(),
            b"#!/bin/sh\necho new-helper-v3\n"
        );

        // 4. Symlink disguised as binary inside archive is rejected; v3 remains untouched.
        let evil_dl = VerifiedDownload {
            transport: &transport,
            url: url_evil,
            user_agent: "clept/0.3.0",
            timeout: Duration::from_secs(5),
            expected_size: Some(evil_bytes.len() as u64),
            max_bytes: 1024 * 1024,
            expected_sha256: &evil_sha,
            allowed_hosts: &hosts,
        };
        assert!(matches!(
            install_unix_tar_or_raw(&main_bin, &evil_dl, Some((TarCompression::Gz, &layout))),
            Err(Error::InvalidManifest(_))
        ));
        assert_eq!(fs::read(&main_bin).unwrap(), b"#!/bin/sh\necho new-main-v3\n");

        let _ = fs::remove_dir_all(&root);
    }
}
