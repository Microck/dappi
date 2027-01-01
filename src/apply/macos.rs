//! macOS `.app` bundle replacement: `.dmg` or archive (`.zip`/`.tar.*`) unpacking,
//! Apple code-signature + Team ID verification (preserving TCC/Keychain grants), quarantine
//! stripping, and atomic `renamex_np(RENAME_SWAP)` swap.

use std::ffi::CString;
use std::fs;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::process::Command;

use crate::apply::{InstallOutcome, MacOsArchiveKind, extract_unix_tar, validate_plain_filename};
use crate::detect::{is_app_translocated, macos_app_bundle};
use crate::error::Error;
use crate::fs_util::TempDir;
use crate::transport::VerifiedDownload;

struct DmgMount {
    mount_point: PathBuf,
}

impl Drop for DmgMount {
    fn drop(&mut self) {
        let ok = Command::new("/usr/bin/hdiutil")
            .args(["detach", "-quiet"])
            .arg(&self.mount_point)
            .status()
            .is_ok_and(|s| s.success());
        if !ok {
            let _ = Command::new("/usr/bin/hdiutil")
                .args(["detach", "-force", "-quiet"])
                .arg(&self.mount_point)
                .status();
        }
    }
}

struct BundleContext {
    current_app: PathBuf,
    current_team: Option<String>,
    stage: TempDir,
}

fn prepare_bundle_update(app_id: &str, app_bundle_name: &str) -> Result<BundleContext, Error> {
    validate_plain_filename(app_bundle_name)?;
    let exe = std::env::current_exe().map_err(|e| Error::io("locating macOS executable", e))?;
    let current_app = macos_app_bundle(&exe).ok_or_else(|| {
        Error::UnsupportedPlatform(
            "macOS bundle update requires running inside a .app bundle".to_owned(),
        )
    })?;
    if is_app_translocated(&current_app) {
        return Err(Error::UnsupportedPlatform(
            "move the app into Applications before updating (App Translocation active)".to_owned(),
        ));
    }
    let (_, current_team) = codesign_identity(&current_app).unwrap_or((None, None));
    let stage = same_volume_staging_dir(&current_app, app_id)?;
    Ok(BundleContext {
        current_app,
        current_team,
        stage,
    })
}

fn parse_codesign_identity(output: &str) -> (Option<String>, Option<String>) {
    let mut identifier = None;
    let mut team = None;
    for line in output.lines() {
        let trimmed = line.trim();
        if let Some(val) = trimmed.strip_prefix("Identifier=") {
            let val = val.trim();
            if !val.is_empty() {
                identifier = Some(val.to_owned());
            }
        } else if let Some(val) = trimmed.strip_prefix("TeamIdentifier=") {
            let val = val.trim();
            if !val.is_empty() && val != "not set" {
                team = Some(val.to_owned());
            }
        }
    }
    (identifier, team)
}

fn codesign_identity(bundle: &Path) -> Result<(Option<String>, Option<String>), Error> {
    let output = Command::new("/usr/bin/codesign")
        .args(["-dv", "--verbose=2"])
        .arg(bundle)
        .output()
        .map_err(|e| Error::io("running codesign -dv", e))?;
    if !output.status.success() {
        return Err(Error::CodeSign("could not inspect macOS code signature".to_owned()));
    }
    let mut combined = String::from_utf8_lossy(&output.stderr).into_owned();
    if !output.stdout.is_empty() {
        combined.push('\n');
        combined.push_str(&String::from_utf8_lossy(&output.stdout));
    }
    Ok(parse_codesign_identity(&combined))
}

fn verify_app_bundle_signature(
    new_bundle: &Path,
    expected_bundle_id: &str,
    current_team: Option<&str>,
) -> Result<(), Error> {
    let status = Command::new("/usr/bin/codesign")
        .args(["--verify", "--deep", "--strict"])
        .arg(new_bundle)
        .status()
        .map_err(|e| Error::io("running codesign --verify", e))?;
    if !status.success() {
        return Err(Error::CodeSign(
            "downloaded app bundle failed codesign --verify --deep --strict".to_owned(),
        ));
    }
    let (new_id, new_team) = codesign_identity(new_bundle)?;
    if new_id.as_deref() != Some(expected_bundle_id) {
        return Err(Error::CodeSign(format!(
            "bundle identifier mismatch (expected {expected_bundle_id}, got {:?})",
            new_id
        )));
    }
    // Enforce Team ID continuity so TCC (Accessibility / Screen Recording) & Keychain grants survive.
    if let Some(expected_team) = current_team
        && new_team.as_deref() != Some(expected_team)
    {
        return Err(Error::CodeSign(format!(
            "TeamIdentifier mismatch (expected {expected_team}, got {:?})",
            new_team
        )));
    }
    Ok(())
}

fn same_volume_staging_dir(target_bundle: &Path, app_id: &str) -> Result<TempDir, Error> {
    let target_dev = fs::metadata(target_bundle)
        .map_err(|e| Error::io("inspecting target app bundle", e))?
        .dev();

    let mut candidates = Vec::with_capacity(3);
    if let Some(parent) = target_bundle.parent() {
        candidates.push(parent.to_path_buf());
    }
    if let Some(home) = std::env::var_os("HOME") {
        let caches = PathBuf::from(home).join("Library/Caches").join(app_id);
        let _ = fs::create_dir_all(&caches);
        candidates.push(caches);
    }
    candidates.push(std::env::temp_dir());

    for dir in candidates {
        if fs::metadata(&dir).is_ok_and(|m| m.dev() == target_dev)
            && let Ok(stage) = TempDir::create_in(&dir, ".dappi-")
        {
            return Ok(stage);
        }
    }
    Err(Error::UnsupportedPlatform(
        "could not create staging directory on the same volume as the app bundle".to_owned(),
    ))
}

fn atomic_swap_bundles(staged: &Path, target: &Path) -> std::io::Result<()> {
    unsafe extern "C" {
        fn renamex_np(
            from: *const libc::c_char,
            to: *const libc::c_char,
            flags: libc::c_uint,
        ) -> libc::c_int;
    }
    const RENAME_SWAP: libc::c_uint = 0x0000_0002;

    let from = CString::new(staged.as_os_str().as_bytes())
        .map_err(|_| std::io::Error::new(std::io::ErrorKind::InvalidInput, "NUL byte in path"))?;
    let to = CString::new(target.as_os_str().as_bytes())
        .map_err(|_| std::io::Error::new(std::io::ErrorKind::InvalidInput, "NUL byte in path"))?;
    if unsafe { renamex_np(from.as_ptr(), to.as_ptr(), RENAME_SWAP) } == 0 {
        Ok(())
    } else {
        Err(std::io::Error::last_os_error())
    }
}

fn sh_quote(path: &Path) -> Result<String, Error> {
    let text = path
        .to_str()
        .ok_or_else(|| Error::InvalidConfig("bundle path is not valid UTF-8".to_owned()))?;
    if text.contains('\0') {
        return Err(Error::InvalidConfig("bundle path contains NUL byte".to_owned()));
    }
    Ok(format!("'{}'", text.replace('\'', r"'\''")))
}

fn applescript_escape(script: &str) -> String {
    script.replace('\\', r"\\").replace('"', r#"\""#)
}

fn privileged_swap_shell(staged: &Path, target: &Path, backup: &Path) -> Result<String, Error> {
    let staged = sh_quote(staged)?;
    let target = sh_quote(target)?;
    let backup = sh_quote(backup)?;
    Ok(format!(
        "mv -f {target} {backup} && {{ mv -f {staged} {target} || {{ mv -f {backup} {target}; exit 1; }}; }} && rm -rf {backup}"
    ))
}

fn swap_staged_app_bundle(staged_app: &Path, ctx: &BundleContext) -> Result<(), Error> {
    let _ = Command::new("/usr/bin/xattr")
        .args(["-dr", "com.apple.quarantine"])
        .arg(staged_app)
        .status();

    match atomic_swap_bundles(staged_app, &ctx.current_app) {
        Ok(()) => {
            let _ = fs::remove_dir_all(staged_app);
        }
        Err(err) if err.kind() == std::io::ErrorKind::PermissionDenied => {
            let backup = ctx.stage.path().join("previous.old.app");
            let shell = privileged_swap_shell(staged_app, &ctx.current_app, &backup)?;
            let script = format!(
                "do shell script \"{}\" with administrator privileges",
                applescript_escape(&shell)
            );
            let status = Command::new("/usr/bin/osascript")
                .args(["-e", &script])
                .status()
                .map_err(|e| Error::io("requesting administrator permission via osascript", e))?;
            if !status.success() {
                return Err(Error::ProcessFailed {
                    program: "osascript",
                    detail: "administrator permission was denied or swap failed".to_owned(),
                });
            }
        }
        Err(err) => return Err(Error::io("swapping macOS app bundle", err)),
    }

    let _ = Command::new("/usr/bin/touch").arg(&ctx.current_app).status();
    Ok(())
}

pub(crate) fn install_dmg(
    app_id: &str,
    app_bundle_name: &str,
    bundle_id: &str,
    dl: &VerifiedDownload<'_>,
) -> Result<InstallOutcome, Error> {
    let ctx = prepare_bundle_update(app_id, app_bundle_name)?;
    let dmg_path = ctx.stage.path().join("update.dmg");
    dl.download_to(&dmg_path)?;

    let mount_point = ctx.stage.path().join("mount");
    fs::create_dir(&mount_point).map_err(|e| Error::io("creating DMG mount point", e))?;
    let attach = Command::new("/usr/bin/hdiutil")
        .args(["attach", "-nobrowse", "-readonly", "-noautoopen", "-mountpoint"])
        .arg(&mount_point)
        .arg(&dmg_path)
        .output()
        .map_err(|e| Error::io("mounting DMG with hdiutil", e))?;
    if !attach.status.success() {
        return Err(Error::ProcessFailed {
            program: "hdiutil",
            detail: String::from_utf8_lossy(&attach.stderr).trim().to_owned(),
        });
    }
    let mount = DmgMount {
        mount_point: mount_point.clone(),
    };

    let mounted_app = mount_point.join(app_bundle_name);
    let meta = fs::symlink_metadata(&mounted_app)
        .map_err(|_| Error::InvalidManifest(format!("DMG did not contain {app_bundle_name}")))?;
    if !meta.is_dir() {
        return Err(Error::InvalidManifest(format!(
            "DMG entry {app_bundle_name} is not a directory bundle"
        )));
    }
    verify_app_bundle_signature(&mounted_app, bundle_id, ctx.current_team.as_deref())?;

    let staged_app = ctx.stage.path().join(app_bundle_name);
    let ditto = Command::new("/usr/bin/ditto")
        .arg(&mounted_app)
        .arg(&staged_app)
        .status()
        .map_err(|e| Error::io("copying .app bundle with ditto", e))?;
    if !ditto.success() {
        return Err(Error::ProcessFailed {
            program: "ditto",
            detail: format!("exited with {ditto}"),
        });
    }
    drop(mount);

    swap_staged_app_bundle(&staged_app, &ctx)?;
    Ok(InstallOutcome::Relaunch {
        program: ctx.current_app,
    })
}

pub(crate) fn install_app_archive(
    app_id: &str,
    app_bundle_name: &str,
    bundle_id: &str,
    kind: MacOsArchiveKind,
    dl: &VerifiedDownload<'_>,
) -> Result<InstallOutcome, Error> {
    let ctx = prepare_bundle_update(app_id, app_bundle_name)?;
    let archive_path = ctx.stage.path().join("update-archive");
    dl.download_to(&archive_path)?;

    let extract = ctx.stage.path().join("extract");
    fs::create_dir(&extract).map_err(|e| Error::io("creating extraction directory", e))?;
    match kind {
        MacOsArchiveKind::Zip => {
            let status = Command::new("/usr/bin/ditto")
                .args(["-x", "-k"])
                .arg(&archive_path)
                .arg(&extract)
                .status()
                .map_err(|e| Error::io("extracting macOS zip via ditto", e))?;
            if !status.success() {
                return Err(Error::ProcessFailed {
                    program: "ditto",
                    detail: format!("exited with {status}"),
                });
            }
        }
        MacOsArchiveKind::Tar(compression) => {
            extract_unix_tar(&archive_path, &extract, compression, false)?;
        }
    }

    let staged_app = extract.join(app_bundle_name);
    let meta = fs::symlink_metadata(&staged_app)
        .map_err(|_| Error::InvalidManifest(format!("archive did not contain {app_bundle_name}")))?;
    if !meta.is_dir() {
        return Err(Error::InvalidManifest(format!(
            "archive entry {app_bundle_name} is not a directory bundle"
        )));
    }
    verify_app_bundle_signature(&staged_app, bundle_id, ctx.current_team.as_deref())?;

    swap_staged_app_bundle(&staged_app, &ctx)?;
    Ok(InstallOutcome::Relaunch {
        program: ctx.current_app,
    })
}
