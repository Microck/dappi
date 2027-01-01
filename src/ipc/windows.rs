//! Windows tray IPC over `WM_COPYDATA`, named synchronization events, and atomic reply files.

use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;
use std::ptr::null;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use windows_sys::Win32::Foundation::{CloseHandle, HANDLE, LPARAM};
use windows_sys::Win32::System::DataExchange::COPYDATASTRUCT;
use windows_sys::Win32::System::Threading::{
    CreateEventW, EVENT_MODIFY_STATE, OpenEventW, OpenMutexW, SYNCHRONIZATION_SYNCHRONIZE,
    SetEvent, WaitForSingleObject,
};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    FindWindowW, SMTO_ABORTIFHUNG, SendMessageTimeoutW, WM_COPYDATA,
};

use crate::fs_util::TempFile;
use crate::ipc::{MAX_IPC_BYTES, TrayDispatch, TrayIpcConfig, decode_tray_reply, encode_tray_reply};
use crate::json::{self, Value};
use crate::source::{Release, parse_release_value};

pub const COPYDATA_ACCEPTED: usize = 1;
pub const COPYDATA_BUSY: usize = 2;

struct HandleGuard(HANDLE);

impl Drop for HandleGuard {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe { CloseHandle(self.0) };
        }
    }
}

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain([0]).collect()
}

fn is_valid_reply_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 48
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

fn reply_file(cfg: &TrayIpcConfig, reply_id: &str) -> PathBuf {
    cfg.state_dir
        .join("updates")
        .join(format!("reply-{reply_id}.json"))
}

fn reply_event_name(cfg: &TrayIpcConfig, reply_id: &str) -> Vec<u16> {
    wide(&format!("Local\\{}.Update.{reply_id}", cfg.app_id))
}

pub fn parse_win_update_request(cfg: &TrayIpcConfig, bytes: &[u8]) -> Option<(String, Release)> {
    if bytes.is_empty() || bytes.len() > MAX_IPC_BYTES {
        return None;
    }
    let text = std::str::from_utf8(bytes).ok()?;
    let val = json::parse(text).ok()?;
    let obj = val.as_object()?;
    let reply_id = obj.get("reply_id")?.as_str()?;
    if !is_valid_reply_id(reply_id) {
        return None;
    }
    let release = parse_release_value(
        obj.get("release")?,
        &cfg.releases_page_url,
        &cfg.allowed_download_prefixes,
        cfg.allow_prerelease,
        cfg.max_asset_bytes,
    )
    .ok()
    .flatten()?;
    Some((reply_id.to_owned(), release))
}

pub fn write_win_update_reply(cfg: &TrayIpcConfig, reply_id: &str, result: Result<(), &str>) {
    if !is_valid_reply_id(reply_id) {
        return;
    }
    let payload = encode_tray_reply(result);
    let path = reply_file(cfg, reply_id);
    if let Some(parent) = path.parent()
        && let Ok((tmp, mut file)) = TempFile::create_in(parent, ".reply-")
    {
        use std::io::Write;
        if file.write_all(payload.as_bytes()).is_ok() {
            drop(file);
            let _ = tmp.persist(&path);
        }
    }
    let name = reply_event_name(cfg, reply_id);
    let event = unsafe { OpenEventW(EVENT_MODIFY_STATE, 0, name.as_ptr()) };
    if !event.is_null() {
        unsafe {
            SetEvent(event);
            CloseHandle(event);
        }
    }
}

fn tray_mutex_active(cfg: &TrayIpcConfig) -> bool {
    let mutex_name = wide(&cfg.win_tray_mutex);
    let mutex = unsafe { OpenMutexW(SYNCHRONIZATION_SYNCHRONIZE, 0, mutex_name.as_ptr()) };
    if mutex.is_null() {
        false
    } else {
        unsafe { CloseHandle(mutex) };
        true
    }
}

pub fn request_tray_update(
    cfg: &TrayIpcConfig,
    release: &Release,
    connect_budget: Duration,
) -> TrayDispatch {
    static SEQ: AtomicU64 = AtomicU64::new(1);

    let class_w = wide(&cfg.win_window_class);
    let title_w = wide(&cfg.win_window_title);
    let deadline = Instant::now() + connect_budget;
    let tray_hwnd = loop {
        let hwnd = unsafe { FindWindowW(class_w.as_ptr(), title_w.as_ptr()) };
        if !hwnd.is_null() {
            break hwnd;
        }
        if !tray_mutex_active(cfg) {
            return TrayDispatch::NoTray;
        }
        if Instant::now() >= deadline {
            return TrayDispatch::Error("could not reach running Windows tray".to_owned());
        }
        std::thread::sleep(Duration::from_millis(50));
    };

    let reply_id = format!("{}-{}", std::process::id(), SEQ.fetch_add(1, Ordering::Relaxed));
    let event_name = reply_event_name(cfg, &reply_id);
    let event = HandleGuard(unsafe { CreateEventW(null(), 1, 0, event_name.as_ptr()) });
    if event.0.is_null() {
        return TrayDispatch::Error("could not create tray IPC event".to_owned());
    }

    let mut req_map = BTreeMap::new();
    req_map.insert("reply_id".into(), Value::Str(reply_id.clone()));
    req_map.insert("release".into(), release.to_json_value());
    let mut payload = Value::Object(req_map).encode().into_bytes();
    let Ok(cb_data) = u32::try_from(payload.len()) else {
        return TrayDispatch::Error("update request payload too large".to_owned());
    };

    let cds = COPYDATASTRUCT {
        dwData: cfg.win_copydata_tag,
        cbData: cb_data,
        lpData: payload.as_mut_ptr().cast(),
    };
    let mut result: usize = 0;
    let sent = unsafe {
        SendMessageTimeoutW(
            tray_hwnd,
            WM_COPYDATA,
            0,
            (&cds as *const COPYDATASTRUCT) as LPARAM,
            SMTO_ABORTIFHUNG,
            5_000,
            &mut result,
        )
    };
    if sent == 0 {
        return TrayDispatch::Error("running tray did not respond".to_owned());
    }
    if result == COPYDATA_BUSY {
        return TrayDispatch::Error("an update is already in progress".to_owned());
    }
    if result != COPYDATA_ACCEPTED {
        return TrayDispatch::Error("running tray rejected the update request".to_owned());
    }

    unsafe { WaitForSingleObject(event.0, 360_000) };
    let rpath = reply_file(cfg, &reply_id);
    let text = fs::read_to_string(&rpath).ok();
    let _ = fs::remove_file(&rpath);
    match text {
        Some(raw) => decode_tray_reply(&raw),
        None => TrayDispatch::Error("tray did not report an update result".to_owned()),
    }
}
