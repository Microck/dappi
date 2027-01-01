//! Linux AppImage in-place replacement (tarballs and raw binaries use the shared Unix path).

use std::path::PathBuf;

use crate::apply::{InstallOutcome, swap_binaries_transactional};
use crate::error::Error;
use crate::fs_util::TempDir;
use crate::transport::VerifiedDownload;

pub(crate) fn install_appimage(dl: &VerifiedDownload<'_>) -> Result<InstallOutcome, Error> {
    let appimage = std::env::var_os("APPIMAGE")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .ok_or_else(|| {
            Error::UnsupportedPlatform("APPIMAGE environment variable is not set".to_owned())
        })?;
    let parent = appimage.parent().ok_or_else(|| {
        Error::UnsupportedPlatform("AppImage path has no parent directory".to_owned())
    })?;

    let stage = TempDir::create_in(parent, ".dappi-appimage-")?;
    let staged = stage.path().join("appimage");
    dl.download_to(&staged)?;
    swap_binaries_transactional(&[(appimage.clone(), staged)])?;

    Ok(InstallOutcome::Relaunch { program: appimage })
}
