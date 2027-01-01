//! Local cross-process update coordination for desktop apps with a live tray process and a
//! separate settings/UI process (enabled via the `tray-ipc` feature).

use std::collections::BTreeMap;
use std::path::PathBuf;

use crate::json::{self, Value};

#[cfg(unix)]
mod unix;
#[cfg(windows)]
mod windows;

#[cfg(unix)]
pub use unix::{TrayUpdateRequest, remove_tray_socket, request_tray_update, start_tray_ipc};
#[cfg(windows)]
pub use windows::{
    COPYDATA_ACCEPTED, COPYDATA_BUSY, parse_win_update_request, request_tray_update,
    write_win_update_reply,
};

pub const MAX_IPC_BYTES: usize = 512 * 1024;

/// Configuration identifying one app's tray IPC endpoints.
#[derive(Clone, Debug)]
pub struct TrayIpcConfig {
    /// Short ASCII app identifier (e.g. `"enquadre"`, `"clept"`).
    pub app_id: String,
    /// Per-user state directory holding `tray.lock`, `tray.sock` (Unix), and `updates/` (Windows).
    pub state_dir: PathBuf,
    /// Releases base URL used when validating forwarded release payloads.
    pub releases_page_url: String,
    /// Allowed download prefixes for forwarded signed manifests.
    pub allowed_download_prefixes: Vec<String>,
    pub allow_prerelease: bool,
    pub max_asset_bytes: u64,
    #[cfg(windows)]
    pub win_window_class: String,
    #[cfg(windows)]
    pub win_window_title: String,
    #[cfg(windows)]
    pub win_tray_mutex: String,
    #[cfg(windows)]
    pub win_copydata_tag: usize,
}

/// Result of forwarding an update request from a settings/CLI process to the live tray process.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TrayDispatch {
    /// The live tray verified, applied, and relaunched the update; caller should exit.
    Completed,
    /// A live tray handled (or blocked) the request and reported an error.
    Error(String),
    /// No live tray instance is active; caller may install directly.
    NoTray,
}

pub(crate) fn encode_tray_reply(result: Result<(), &str>) -> String {
    let mut map = BTreeMap::new();
    match result {
        Ok(()) => {
            map.insert("ok".into(), Value::Bool(true));
        }
        Err(err) => {
            map.insert("ok".into(), Value::Bool(false));
            map.insert("error".into(), Value::Str(err.to_owned()));
        }
    }
    Value::Object(map).encode()
}

pub(crate) fn decode_tray_reply(raw: &str) -> TrayDispatch {
    let Ok(val) = json::parse(raw.trim()) else {
        return TrayDispatch::Error("unexpected tray reply payload".to_owned());
    };
    let Some(obj) = val.as_object() else {
        return TrayDispatch::Error("unexpected tray reply payload".to_owned());
    };
    if obj.get("ok").and_then(Value::as_bool) == Some(true) {
        TrayDispatch::Completed
    } else {
        let msg = obj
            .get("error")
            .and_then(Value::as_str)
            .unwrap_or("update failed in tray");
        TrayDispatch::Error(msg.to_owned())
    }
}
