//! Unix domain socket tray IPC (macOS & Linux) guarded by `tray.lock` and 0600/0700 ownership.

use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::Shutdown;
use std::os::unix::fs::{DirBuilderExt, FileTypeExt, MetadataExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use crate::ipc::{MAX_IPC_BYTES, TrayDispatch, TrayIpcConfig, decode_tray_reply, encode_tray_reply};
use crate::json;
use crate::source::{Release, parse_release_value};

fn current_euid() -> u32 {
    unsafe { libc::geteuid() }
}

fn is_private_owned_dir(dir: &Path, uid: u32) -> bool {
    fs::symlink_metadata(dir)
        .is_ok_and(|meta| meta.file_type().is_dir() && meta.uid() == uid && (meta.mode() & 0o077) == 0)
}

fn ensure_private_socket_dir(dir: &Path) -> Option<PathBuf> {
    let uid = current_euid();
    if fs::symlink_metadata(dir).is_err() {
        let mut builder = fs::DirBuilder::new();
        builder.mode(0o700);
        if builder.create(dir).is_err() {
            return None;
        }
    }
    is_private_owned_dir(dir, uid).then(|| dir.to_path_buf())
}

pub(crate) fn tray_socket_file(cfg: &TrayIpcConfig) -> Option<PathBuf> {
    let preferred = cfg.state_dir.join("tray.sock");
    // macOS caps AF_UNIX sun_path at 104 bytes.
    if preferred.as_os_str().len() <= 95 {
        return Some(preferred);
    }
    let uid = current_euid();
    if let Some(runtime_dir) = std::env::var_os("XDG_RUNTIME_DIR")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        && is_private_owned_dir(&runtime_dir, uid)
    {
        let sock = runtime_dir.join(format!("{}-tray.sock", cfg.app_id));
        if sock.as_os_str().len() <= 95 {
            return Some(sock);
        }
    }
    let private_dir =
        ensure_private_socket_dir(&std::env::temp_dir().join(format!("{}-{uid}", cfg.app_id)))?;
    let sock = private_dir.join("tray.sock");
    (sock.as_os_str().len() <= 95).then_some(sock)
}

fn is_lock_held(path: &Path) -> bool {
    let Ok(file) = fs::OpenOptions::new().read(true).write(true).open(path) else {
        return false;
    };
    matches!(file.try_lock(), Err(fs::TryLockError::WouldBlock))
}

fn verify_owned_socket(sock: &Path) -> Result<bool, String> {
    let meta = match fs::symlink_metadata(sock) {
        Ok(meta) => meta,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(err) => return Err(format!("could not inspect tray socket: {err}")),
    };
    if !meta.file_type().is_socket() || meta.uid() != current_euid() || (meta.mode() & 0o077) != 0 {
        return Err("tray socket has unexpected ownership or permissions".to_owned());
    }
    Ok(true)
}

pub fn remove_tray_socket(cfg: &TrayIpcConfig) {
    if let Some(sock) = tray_socket_file(cfg) {
        let _ = fs::remove_file(sock);
    }
}

pub struct TrayUpdateRequest {
    pub release: Release,
    reply: Option<UnixStream>,
}

impl TrayUpdateRequest {
    pub fn reply(mut self, result: Result<(), &str>) {
        let Some(mut stream) = self.reply.take() else {
            return;
        };
        let mut line = encode_tray_reply(result);
        line.push('\n');
        let _ = stream.write_all(line.as_bytes());
        let _ = stream.flush();
    }
}

pub fn start_tray_ipc(
    cfg: TrayIpcConfig,
    on_request: impl Fn(TrayUpdateRequest) + Send + Sync + 'static,
) -> std::io::Result<()> {
    let Some(sock) = tray_socket_file(&cfg) else {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "could not derive a valid Unix socket path within 95 bytes",
        ));
    };
    if let Some(parent) = sock.parent() {
        fs::create_dir_all(parent)?;
    }
    let _ = fs::remove_file(&sock);
    let listener = UnixListener::bind(&sock)?;
    fs::set_permissions(&sock, fs::Permissions::from_mode(0o600))?;
    std::thread::Builder::new()
        .name(format!("{}-update-ipc", cfg.app_id))
        .spawn(move || {
            for incoming in listener.incoming() {
                let Ok(mut stream) = incoming else { continue };
                let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
                let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));
                let mut line = String::new();
                let read_ok = {
                    let mut reader =
                        BufReader::new((&mut stream).take((MAX_IPC_BYTES + 1) as u64));
                    reader.read_line(&mut line).is_ok()
                };
                let parsed = (read_ok && line.len() <= MAX_IPC_BYTES)
                    .then(|| json::parse(line.trim()).ok())
                    .flatten()
                    .and_then(|val| {
                        parse_release_value(
                            &val,
                            &cfg.releases_page_url,
                            &cfg.allowed_download_prefixes,
                            cfg.allow_prerelease,
                            cfg.max_asset_bytes,
                        )
                        .ok()
                        .flatten()
                    });
                let Some(release) = parsed else {
                    let mut err = encode_tray_reply(Err("Invalid update request."));
                    err.push('\n');
                    let _ = stream.write_all(err.as_bytes());
                    continue;
                };
                on_request(TrayUpdateRequest {
                    release,
                    reply: Some(stream),
                });
            }
        })?;
    Ok(())
}

pub fn request_tray_update(
    cfg: &TrayIpcConfig,
    release: &Release,
    connect_budget: Duration,
) -> TrayDispatch {
    let tray_lock = cfg.state_dir.join("tray.lock");
    if !is_lock_held(&tray_lock) {
        return TrayDispatch::NoTray;
    }
    let Some(sock) = tray_socket_file(cfg) else {
        return TrayDispatch::Error("live tray socket path is unavailable".to_owned());
    };

    let deadline = Instant::now() + connect_budget;
    let mut stream = loop {
        match verify_owned_socket(&sock) {
            Ok(true) => {
                if let Ok(s) = UnixStream::connect(&sock) {
                    break s;
                }
            }
            Ok(false) => {}
            Err(msg) => return TrayDispatch::Error(msg),
        }
        if !is_lock_held(&tray_lock) {
            return TrayDispatch::NoTray;
        }
        if Instant::now() >= deadline {
            return TrayDispatch::Error("could not reach running tray process".to_owned());
        }
        std::thread::sleep(Duration::from_millis(50));
    };

    let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));
    let _ = stream.set_read_timeout(Some(Duration::from_secs(360)));
    let mut line = release.to_json_value().encode();
    line.push('\n');
    if stream.write_all(line.as_bytes()).is_err() || stream.flush().is_err() {
        return TrayDispatch::Error("failed sending update request to tray".to_owned());
    }
    let _ = stream.shutdown(Shutdown::Write);

    let mut reply = String::new();
    let read_ok = {
        let mut reader = BufReader::new((&mut stream).take((MAX_IPC_BYTES + 1) as u64));
        reader.read_line(&mut reply).is_ok()
    };
    if !read_ok || reply.trim().is_empty() {
        return TrayDispatch::Error("tray closed before finishing the update".to_owned());
    }
    decode_tray_reply(&reply)
}
