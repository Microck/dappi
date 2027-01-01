//! Zero-dependency filesystem primitives: unique staging files/dirs with RAII cleanup,
//! cross-process `update.lock`, and atomic cooldown persistence.

use std::fs::{self, File, OpenOptions};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use crate::error::Error;

static TEMP_SEQ: AtomicU64 = AtomicU64::new(0);

pub fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

pub(crate) fn unique_suffix() -> String {
    let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.subsec_nanos())
        .unwrap_or(0);
    format!("{}-{seq}-{nanos:09x}", std::process::id())
}

/// Unique temporary file created with `O_CREAT | O_EXCL` and removed on `Drop` unless persisted.
pub(crate) struct TempFile {
    path: PathBuf,
    armed: bool,
}

impl TempFile {
    pub(crate) fn create_in(dir: &Path, prefix: &str) -> Result<(Self, File), Error> {
        fs::create_dir_all(dir).map_err(|e| Error::io("creating staging directory", e))?;
        for _ in 0..32 {
            let candidate = dir.join(format!("{prefix}{}", unique_suffix()));
            let mut opts = OpenOptions::new();
            opts.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                opts.mode(0o600);
            }
            match opts.open(&candidate) {
                Ok(file) => {
                    return Ok((
                        Self {
                            path: candidate,
                            armed: true,
                        },
                        file,
                    ));
                }
                Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(err) => return Err(Error::io("creating temporary update file", err)),
            }
        }
        Err(Error::io(
            "creating temporary update file",
            std::io::Error::new(std::io::ErrorKind::AlreadyExists, "exhausted temp names"),
        ))
    }

    #[cfg(windows)]
    pub(crate) fn path(&self) -> &Path {
        &self.path
    }

    /// Atomically moves this temporary file to `dest` on the same filesystem.
    pub(crate) fn persist(mut self, dest: &Path) -> Result<(), Error> {
        #[cfg(windows)]
        if dest.exists() {
            let _ = fs::remove_file(dest);
        }
        fs::rename(&self.path, dest).map_err(|e| Error::io("persisting update file", e))?;
        self.armed = false;
        Ok(())
    }
}

impl Drop for TempFile {
    fn drop(&mut self) {
        if self.armed {
            let _ = fs::remove_file(&self.path);
        }
    }
}

/// Unique temporary directory created with private permissions and removed recursively on `Drop`.
pub(crate) struct TempDir {
    path: PathBuf,
    armed: bool,
}

impl TempDir {
    pub(crate) fn create_in(parent: &Path, prefix: &str) -> Result<Self, Error> {
        for _ in 0..32 {
            let candidate = parent.join(format!("{prefix}{}", unique_suffix()));
            #[allow(unused_mut)]
            let mut builder = fs::DirBuilder::new();
            #[cfg(unix)]
            {
                use std::os::unix::fs::DirBuilderExt;
                builder.mode(0o700);
            }
            match builder.create(&candidate) {
                Ok(()) => {
                    return Ok(Self {
                        path: candidate,
                        armed: true,
                    });
                }
                Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(err) => return Err(Error::io("creating update staging directory", err)),
            }
        }
        Err(Error::io(
            "creating update staging directory",
            std::io::Error::new(std::io::ErrorKind::AlreadyExists, "exhausted temp dir names"),
        ))
    }

    pub(crate) fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        if self.armed {
            let _ = fs::remove_dir_all(&self.path);
        }
    }
}

/// Exclusive cross-process lock held across an in-place update until the new process spawns.
pub struct UpdateLock {
    _file: File,
}

impl UpdateLock {
    pub fn acquire(path: &Path) -> Result<Self, Error> {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).map_err(|e| Error::io("preparing update lock dir", e))?;
        }
        let file = OpenOptions::new()
            .create(true)
            .truncate(false)
            .read(true)
            .write(true)
            .open(path)
            .map_err(|e| Error::io("opening update lock", e))?;
        match file.try_lock() {
            Ok(()) => Ok(Self { _file: file }),
            Err(fs::TryLockError::WouldBlock) => Err(Error::AlreadyInProgress),
            Err(fs::TryLockError::Error(err)) => Err(Error::io("acquiring update lock", err)),
        }
    }
}

/// Dedicated timestamp state file tracking the last automatic check attempt.
#[derive(Clone, Debug)]
pub struct CooldownStore {
    path: PathBuf,
}

impl CooldownStore {
    pub fn new(path: PathBuf) -> Self {
        Self { path }
    }

    pub fn last_attempt(&self) -> u64 {
        fs::read_to_string(&self.path)
            .ok()
            .and_then(|s| s.trim().parse::<u64>().ok())
            .unwrap_or(0)
    }

    pub fn record_attempt(&self, now_secs: u64) -> Result<(), Error> {
        let Some(parent) = self.path.parent() else {
            return Err(Error::InvalidConfig(
                "cooldown path must have a parent directory".to_owned(),
            ));
        };
        let (tmp, mut file) = TempFile::create_in(parent, ".update-check-")?;
        use std::io::Write;
        writeln!(file, "{now_secs}").map_err(|e| Error::io("writing cooldown state", e))?;
        drop(file);
        tmp.persist(&self.path)
    }

    /// Returns `true` when no check has been recorded or `interval_secs` have elapsed.
    /// Backward clock jumps conservatively return `false` instead of hammering update endpoints.
    pub fn is_due(&self, now_secs: u64, interval_secs: u64) -> bool {
        due_for_check(now_secs, self.last_attempt(), interval_secs)
    }
}

pub fn due_for_check(now_secs: u64, last_check_secs: u64, interval_secs: u64) -> bool {
    last_check_secs == 0 || now_secs.saturating_sub(last_check_secs) >= interval_secs
}

#[cfg(unix)]
pub(crate) fn copy_executable_mode(existing: &Path, dest: &Path) -> Result<(), Error> {
    use std::os::unix::fs::PermissionsExt;
    let mode = fs::metadata(existing)
        .map(|meta| meta.permissions().mode() | 0o700)
        .unwrap_or(0o755);
    fs::set_permissions(dest, fs::Permissions::from_mode(mode))
        .map_err(|e| Error::io("setting executable permissions", e))
}
