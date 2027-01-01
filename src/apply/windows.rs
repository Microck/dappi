//! Windows in-place update application: NSIS silent installers and transactional portable swaps.

use std::fs;
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::Command;

use windows_sys::Win32::System::Threading::CREATE_NO_WINDOW;

use crate::apply::{
    ArchiveLayout, InstallOutcome, apply_extracted_layout, swap_binaries_transactional,
};
use crate::error::Error;
use crate::fs_util::{TempDir, TempFile};
use crate::transport::VerifiedDownload;
use crate::version::Version;

pub(crate) fn validate_nsis_install_dir(dir: &Path) -> Result<String, Error> {
    let text = dir
        .to_str()
        .ok_or_else(|| Error::InvalidConfig("install directory path is not valid UTF-8".to_owned()))?;
    if text.is_empty() || text.chars().any(|c| matches!(c, '\0' | '\r' | '\n' | '"')) {
        return Err(Error::InvalidConfig(
            "install directory contains characters unsupported by NSIS /D=".to_owned(),
        ));
    }
    Ok(text.to_owned())
}

pub(crate) fn spawn_nsis_installer(
    installer: &Path,
    install_dir: &Path,
    silent_args: &[String],
) -> Result<(), Error> {
    let dir_str = validate_nsis_install_dir(install_dir)?;
    let mut cmd = Command::new(installer);
    for arg in silent_args {
        cmd.arg(arg);
    }
    // NSIS requires /D=<dir> as the final argument and unquoted even when paths contain spaces.
    cmd.raw_arg(format!("/D={dir_str}"));
    cmd.spawn()
        .map_err(|e| Error::io("starting Windows update installer", e))?;
    Ok(())
}

pub(crate) fn install_nsis(
    state_dir: &Path,
    app_id: &str,
    version: &Version,
    dl: &VerifiedDownload<'_>,
    silent_args: Vec<String>,
) -> Result<InstallOutcome, Error> {
    let exe = std::env::current_exe().map_err(|e| Error::io("locating current executable", e))?;
    let install_dir = exe
        .parent()
        .ok_or_else(|| Error::UnsupportedPlatform("executable has no parent folder".to_owned()))?
        .to_path_buf();
    validate_nsis_install_dir(&install_dir)?;

    let updates_dir = state_dir.join("updates");
    let (tmp, file) = TempFile::create_in(&updates_dir, "setup-")?;
    drop(file);
    dl.download_to(tmp.path())?;

    let installer = updates_dir.join(format!("{app_id}-{version}-Setup.exe"));
    tmp.persist(&installer)?;
    Ok(InstallOutcome::RunInstaller {
        installer,
        install_dir,
        silent_args,
    })
}

pub(crate) fn install_portable_zip(
    dl: &VerifiedDownload<'_>,
    layout: &ArchiveLayout,
) -> Result<InstallOutcome, Error> {
    let target_exe =
        std::env::current_exe().map_err(|e| Error::io("locating current executable", e))?;
    let install_dir = target_exe
        .parent()
        .ok_or_else(|| Error::UnsupportedPlatform("executable has no parent folder".to_owned()))?;

    // Staging inside install_dir verifies write access and guarantees same-volume atomic renames.
    let stage = TempDir::create_in(install_dir, ".dappi-")?;
    let archive = stage.path().join("portable.zip");
    dl.download_to(&archive)?;

    let extract = stage.path().join("extract");
    fs::create_dir(&extract).map_err(|e| Error::io("creating extraction directory", e))?;

    let tar = PathBuf::from(
        std::env::var_os("SystemRoot").unwrap_or_else(|| "C:\\Windows".into()),
    )
    .join("System32")
    .join("tar.exe");
    let status = Command::new(&tar)
        .arg("-xf")
        .arg(&archive)
        .arg("-C")
        .arg(&extract)
        .creation_flags(CREATE_NO_WINDOW)
        .status()
        .map_err(|e| Error::io("running System32 tar.exe", e))?;
    if !status.success() {
        return Err(Error::ProcessFailed {
            program: "tar.exe",
            detail: format!("exited with {status}"),
        });
    }

    apply_extracted_layout(&extract, install_dir, layout)?;
    Ok(InstallOutcome::Relaunch {
        program: target_exe,
    })
}

pub(crate) fn install_raw_binary(dl: &VerifiedDownload<'_>) -> Result<InstallOutcome, Error> {
    let target_exe =
        std::env::current_exe().map_err(|e| Error::io("locating current executable", e))?;
    let install_dir = target_exe
        .parent()
        .ok_or_else(|| Error::UnsupportedPlatform("executable has no parent folder".to_owned()))?;
    let stage = TempDir::create_in(install_dir, ".dappi-")?;
    let staged_exe = stage.path().join("replacement.exe");
    dl.download_to(&staged_exe)?;
    swap_binaries_transactional(&[(target_exe.clone(), staged_exe)])?;
    Ok(InstallOutcome::Relaunch {
        program: target_exe,
    })
}
