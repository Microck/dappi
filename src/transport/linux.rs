//! Linux native HTTPS transport: runtime `dlopen("libcurl.so.4")` with fallback to `curl` CLI.
//!
//! Loading `libcurl` dynamically avoids a hard link-time dependency on any specific distro SONAME
//! while eliminating subprocess overhead on normal desktops.

use std::ffi::{CStr, CString, c_char, c_int, c_long, c_void};
use std::io::{Read, Write};
use std::process::{Command, Stdio};
use std::sync::OnceLock;

use crate::error::Error;
use crate::fs_util::TempDir;
use crate::transport::{HttpRequest, Method, RawResponse, is_redirect_status};

// Stable numeric constants from curl/curl.h (ABI-stable across libcurl 7.x and 8.x).
const CURL_GLOBAL_DEFAULT: c_long = 3;
const CURLE_OK: c_int = 0;
const CURLE_UNKNOWN_OPTION: c_int = 48;

const CURLOPT_WRITEDATA: c_int = 10_001;
const CURLOPT_URL: c_int = 10_002;
const CURLOPT_ERRORBUFFER: c_int = 10_010;
const CURLOPT_USERAGENT: c_int = 10_018;
const CURLOPT_HEADERDATA: c_int = 10_029;
const CURLOPT_PROTOCOLS_STR: c_int = 10_318;

const CURLOPT_TIMEOUT: c_int = 13;
const CURLOPT_NOBODY: c_int = 44;
const CURLOPT_FOLLOWLOCATION: c_int = 52;
const CURLOPT_CONNECTTIMEOUT: c_int = 78;
const CURLOPT_NOSIGNAL: c_int = 99;
const CURLOPT_PROTOCOLS: c_int = 181;

const CURLOPT_WRITEFUNCTION: c_int = 20_011;
const CURLOPT_HEADERFUNCTION: c_int = 20_079;

const CURLINFO_RESPONSE_CODE: c_int = 0x20_0002;
const CURLPROTO_HTTP: c_long = 1;
const CURLPROTO_HTTPS: c_long = 2;

type CurlGlobalInit = unsafe extern "C" fn(c_long) -> c_int;
type CurlEasyInit = unsafe extern "C" fn() -> *mut c_void;
type CurlEasyCleanup = unsafe extern "C" fn(*mut c_void);
type CurlEasyPerform = unsafe extern "C" fn(*mut c_void) -> c_int;
type CurlEasySetoptPtr = unsafe extern "C" fn(*mut c_void, c_int, *const c_void) -> c_int;
type CurlEasySetoptLong = unsafe extern "C" fn(*mut c_void, c_int, c_long) -> c_int;
type CurlEasyGetinfoLong = unsafe extern "C" fn(*mut c_void, c_int, *mut c_long) -> c_int;

struct LibCurl {
    easy_init: CurlEasyInit,
    easy_cleanup: CurlEasyCleanup,
    easy_perform: CurlEasyPerform,
    setopt_ptr: CurlEasySetoptPtr,
    setopt_long: CurlEasySetoptLong,
    getinfo_long: CurlEasyGetinfoLong,
}

unsafe impl Send for LibCurl {}
unsafe impl Sync for LibCurl {}

static LIBCURL: OnceLock<Option<LibCurl>> = OnceLock::new();

fn load_libcurl() -> Option<&'static LibCurl> {
    LIBCURL
        .get_or_init(|| unsafe {
            for candidate in [
                c"libcurl.so.4",
                c"libcurl-gnutls.so.4",
                c"libcurl-nss.so.4",
            ] {
                let handle = libc::dlopen(candidate.as_ptr(), libc::RTLD_LAZY | libc::RTLD_LOCAL);
                if handle.is_null() {
                    continue;
                }
                let global_init = libc::dlsym(handle, c"curl_global_init".as_ptr());
                let easy_init = libc::dlsym(handle, c"curl_easy_init".as_ptr());
                let easy_cleanup = libc::dlsym(handle, c"curl_easy_cleanup".as_ptr());
                let easy_perform = libc::dlsym(handle, c"curl_easy_perform".as_ptr());
                let easy_setopt = libc::dlsym(handle, c"curl_easy_setopt".as_ptr());
                let easy_getinfo = libc::dlsym(handle, c"curl_easy_getinfo".as_ptr());
                if [
                    global_init,
                    easy_init,
                    easy_cleanup,
                    easy_perform,
                    easy_setopt,
                    easy_getinfo,
                ]
                .into_iter()
                .any(|p| p.is_null())
                {
                    libc::dlclose(handle);
                    continue;
                }
                let init_fn = std::mem::transmute::<*mut c_void, CurlGlobalInit>(global_init);
                if init_fn(CURL_GLOBAL_DEFAULT) != CURLE_OK {
                    libc::dlclose(handle);
                    continue;
                }
                return Some(LibCurl {
                    easy_init: std::mem::transmute::<*mut c_void, CurlEasyInit>(easy_init),
                    easy_cleanup: std::mem::transmute::<*mut c_void, CurlEasyCleanup>(easy_cleanup),
                    easy_perform: std::mem::transmute::<*mut c_void, CurlEasyPerform>(easy_perform),
                    setopt_ptr: std::mem::transmute::<*mut c_void, CurlEasySetoptPtr>(easy_setopt),
                    setopt_long: std::mem::transmute::<*mut c_void, CurlEasySetoptLong>(easy_setopt),
                    getinfo_long: std::mem::transmute::<*mut c_void, CurlEasyGetinfoLong>(easy_getinfo),
                });
            }
            None
        })
        .as_ref()
}

pub(crate) fn is_available() -> bool {
    load_libcurl().is_some() || has_curl_cli()
}

fn has_curl_cli() -> bool {
    use std::os::unix::fs::PermissionsExt;
    let Some(path_env) = std::env::var_os("PATH") else {
        return false;
    };
    std::env::split_paths(&path_env).any(|dir| {
        let candidate = dir.join("curl");
        std::fs::metadata(candidate)
            .is_ok_and(|meta| meta.is_file() && (meta.permissions().mode() & 0o111) != 0)
    })
}

pub(crate) fn execute_once(
    req: &HttpRequest<'_>,
    sink: &mut dyn Write,
) -> Result<RawResponse, Error> {
    if let Some(curl) = load_libcurl() {
        return execute_libcurl(curl, req, sink);
    }
    execute_curl_cli(req, sink)
}

struct TransferState<'a> {
    sink: &'a mut dyn Write,
    is_head: bool,
    max_bytes: u64,
    written: u64,
    status: u16,
    location: Option<String>,
    content_length: Option<u64>,
    error: Option<Error>,
}

unsafe extern "C" fn write_callback(
    ptr: *const c_char,
    size: usize,
    nmemb: usize,
    userdata: *mut c_void,
) -> usize {
    let total = match size.checked_mul(nmemb) {
        Some(0) => return 0,
        Some(n) => n,
        None => return 0,
    };
    let state = unsafe { &mut *(userdata as *mut TransferState<'_>) };
    // Never write HEAD or 3xx redirect HTML bodies into the caller's sink.
    if state.is_head || is_redirect_status(state.status) {
        return total;
    }
    let next = state.written.saturating_add(total as u64);
    if next > state.max_bytes {
        state.error = Some(Error::SizeExceeded {
            limit: state.max_bytes,
            actual: next,
        });
        return 0;
    }
    let slice = unsafe { std::slice::from_raw_parts(ptr.cast::<u8>(), total) };
    if let Err(err) = state.sink.write_all(slice) {
        state.error = Some(Error::io("writing libcurl response", err));
        return 0;
    }
    state.written = next;
    total
}

unsafe extern "C" fn header_callback(
    ptr: *const c_char,
    size: usize,
    nmemb: usize,
    userdata: *mut c_void,
) -> usize {
    let Some(total) = size.checked_mul(nmemb) else {
        return 0;
    };
    let slice = unsafe { std::slice::from_raw_parts(ptr.cast::<u8>(), total) };
    if let Ok(line) = std::str::from_utf8(slice) {
        let line = line.trim_end_matches(['\r', '\n']);
        let state = unsafe { &mut *(userdata as *mut TransferState<'_>) };
        if let Some(rest) = line.strip_prefix("HTTP/") {
            if let Some(code) = rest.split_whitespace().nth(1).and_then(|s| s.parse::<u16>().ok()) {
                state.status = code;
                state.location = None;
                state.content_length = None;
            }
        } else if let Some((name, value)) = line.split_once(':') {
            let trimmed = value.trim();
            if name.eq_ignore_ascii_case("location") && !trimmed.is_empty() {
                state.location = Some(trimmed.to_owned());
            } else if name.eq_ignore_ascii_case("content-length")
                && let Ok(len) = trimmed.parse::<u64>()
            {
                state.content_length = Some(len);
            }
        }
    }
    total
}

struct EasyGuard<'a> {
    curl: &'a LibCurl,
    handle: *mut c_void,
}

impl Drop for EasyGuard<'_> {
    fn drop(&mut self) {
        unsafe { (self.curl.easy_cleanup)(self.handle) };
    }
}

fn execute_libcurl(
    curl: &LibCurl,
    req: &HttpRequest<'_>,
    sink: &mut dyn Write,
) -> Result<RawResponse, Error> {
    let handle = unsafe { (curl.easy_init)() };
    if handle.is_null() {
        return Err(Error::Network("curl_easy_init returned null".to_owned()));
    }
    let _guard = EasyGuard { curl, handle };

    let c_url = CString::new(req.url)
        .map_err(|_| Error::RedirectBlocked("URL contains NUL byte".to_owned()))?;
    let c_ua = CString::new(req.user_agent)
        .map_err(|_| Error::InvalidConfig("User-Agent contains NUL byte".to_owned()))?;
    let is_https = req.url.starts_with("https://");
    let proto_str = if is_https { c"https" } else { c"http" };
    let proto_bits = if is_https { CURLPROTO_HTTPS } else { CURLPROTO_HTTP };

    let mut err_buf = [0u8; 256];
    let mut state = TransferState {
        sink,
        is_head: req.method == Method::Head,
        max_bytes: req.max_bytes,
        written: 0,
        status: 0,
        location: None,
        content_length: None,
        error: None,
    };

    let timeout_secs = req.timeout.as_secs().clamp(1, i32::MAX as u64) as c_long;
    let connect_secs = timeout_secs.min(15);

    unsafe {
        (curl.setopt_ptr)(handle, CURLOPT_URL, c_url.as_ptr().cast());
        (curl.setopt_ptr)(handle, CURLOPT_USERAGENT, c_ua.as_ptr().cast());
        (curl.setopt_ptr)(handle, CURLOPT_ERRORBUFFER, err_buf.as_mut_ptr().cast());
        (curl.setopt_long)(handle, CURLOPT_NOSIGNAL, 1);
        (curl.setopt_long)(handle, CURLOPT_FOLLOWLOCATION, 0);
        (curl.setopt_long)(handle, CURLOPT_TIMEOUT, timeout_secs);
        (curl.setopt_long)(handle, CURLOPT_CONNECTTIMEOUT, connect_secs);
        if req.method == Method::Head {
            (curl.setopt_long)(handle, CURLOPT_NOBODY, 1);
        }
        if (curl.setopt_ptr)(handle, CURLOPT_PROTOCOLS_STR, proto_str.as_ptr().cast())
            == CURLE_UNKNOWN_OPTION
        {
            (curl.setopt_long)(handle, CURLOPT_PROTOCOLS, proto_bits);
        }
        let state_ptr: *mut c_void = (&mut state as *mut TransferState<'_>).cast();
        (curl.setopt_ptr)(handle, CURLOPT_HEADERFUNCTION, header_callback as *const c_void);
        (curl.setopt_ptr)(handle, CURLOPT_HEADERDATA, state_ptr);
        (curl.setopt_ptr)(handle, CURLOPT_WRITEFUNCTION, write_callback as *const c_void);
        (curl.setopt_ptr)(handle, CURLOPT_WRITEDATA, state_ptr);
    }

    let code = unsafe { (curl.easy_perform)(handle) };
    if let Some(err) = state.error.take() {
        return Err(err);
    }
    if code != CURLE_OK {
        let detail = CStr::from_bytes_until_nul(&err_buf)
            .ok()
            .and_then(|s| s.to_str().ok())
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned)
            .unwrap_or_else(|| format!("libcurl error code {code}"));
        return Err(Error::Network(detail));
    }

    let mut status_code: c_long = state.status as c_long;
    unsafe { (curl.getinfo_long)(handle, CURLINFO_RESPONSE_CODE, &mut status_code) };

    Ok(RawResponse {
        status: status_code.clamp(0, u16::MAX as c_long) as u16,
        location: state.location,
        content_length: state.content_length,
        bytes_written: state.written,
    })
}

/// Fallback when no `libcurl` shared library is installed, invoking the `curl` CLI directly.
fn execute_curl_cli(req: &HttpRequest<'_>, sink: &mut dyn Write) -> Result<RawResponse, Error> {
    let stage = TempDir::create_in(&std::env::temp_dir(), ".dappi-curl-")?;
    let header_path = stage.path().join("headers.txt");
    let timeout_str = req.timeout.as_secs().max(1).to_string();
    let proto_flag = if req.url.starts_with("https://") {
        "=https"
    } else {
        "=http"
    };

    let mut cmd = Command::new("curl");
    // `-q` must be first so ~/.curlrc cannot alter flags or redirect policy.
    cmd.arg("-q")
        .args(["--silent", "--show-error", "--max-time", &timeout_str])
        .args(["--proto", proto_flag])
        .args(["--user-agent", req.user_agent])
        .arg("--dump-header")
        .arg(&header_path);
    if req.method == Method::Head {
        cmd.arg("--head");
    }
    cmd.arg(req.url)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    let mut child = cmd
        .spawn()
        .map_err(|_| Error::TransportUnavailable("install libcurl or curl to check for updates"))?;

    let mut written = 0u64;
    let mut size_err = None;
    if let Some(mut stdout) = child.stdout.take() {
        let mut buf = [0u8; 32_768];
        loop {
            let n = stdout
                .read(&mut buf)
                .map_err(|e| Error::io("reading curl output", e))?;
            if n == 0 {
                break;
            }
            if req.method == Method::Head {
                continue;
            }
            let next = written.saturating_add(n as u64);
            if next > req.max_bytes {
                size_err = Some(Error::SizeExceeded {
                    limit: req.max_bytes,
                    actual: next,
                });
                let _ = child.kill();
                break;
            }
            if let Err(err) = sink.write_all(&buf[..n]) {
                let _ = child.kill();
                let _ = child.wait();
                return Err(Error::io("writing curl response", err));
            }
            written = next;
        }
    }

    let output = child
        .wait_with_output()
        .map_err(|e| Error::io("waiting for curl", e))?;
    if let Some(err) = size_err {
        return Err(err);
    }
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        let first = stderr
            .lines()
            .next()
            .unwrap_or("curl failed")
            .trim()
            .to_owned();
        return Err(Error::Network(first));
    }

    let headers_raw = std::fs::read_to_string(&header_path)
        .map_err(|e| Error::io("reading curl response headers", e))?;
    let (status, location, content_length) = parse_http_headers(&headers_raw)?;
    Ok(RawResponse {
        status,
        location,
        content_length,
        bytes_written: written,
    })
}

fn parse_http_headers(raw: &str) -> Result<(u16, Option<String>, Option<u64>), Error> {
    let mut status = 0u16;
    let mut location = None;
    let mut content_length = None;
    for line in raw.lines() {
        let line = line.trim_end_matches('\r');
        if let Some(rest) = line.strip_prefix("HTTP/") {
            if let Some(code_str) = rest.split_whitespace().nth(1)
                && let Ok(code) = code_str.parse::<u16>()
            {
                status = code;
                location = None;
                content_length = None;
            }
            continue;
        }
        if let Some((name, val)) = line.split_once(':') {
            let trimmed = val.trim();
            if name.eq_ignore_ascii_case("location") && !trimmed.is_empty() {
                location = Some(trimmed.to_owned());
            } else if name.eq_ignore_ascii_case("content-length")
                && let Ok(len) = trimmed.parse::<u64>()
            {
                content_length = Some(len);
            }
        }
    }
    if status == 0 {
        return Err(Error::Network(
            "could not parse HTTP status from curl headers".to_owned(),
        ));
    }
    Ok((status, location, content_length))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{BufRead, BufReader, Write};
    use std::net::TcpListener;
    use std::time::Duration;

    #[test]
    fn curl_cli_fallback_reads_headers_and_body_from_loopback() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = std::thread::spawn(move || {
            for _ in 0..2 {
                let (mut stream, _) = listener.accept().unwrap();
                let mut reader = BufReader::new(stream.try_clone().unwrap());
                let mut line = String::new();
                reader.read_line(&mut line).unwrap();
                loop {
                    let mut h = String::new();
                    if reader.read_line(&mut h).unwrap() == 0 || h == "\r\n" || h == "\n" {
                        break;
                    }
                }
                if line.starts_with("HEAD ") {
                    let resp = "HTTP/1.1 302 Found\r\nLocation: https://github.com/Microck/demo/releases/tag/v0.9.0\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                    stream.write_all(resp.as_bytes()).unwrap();
                } else {
                    let resp = "HTTP/1.1 200 OK\r\nContent-Length: 11\r\nConnection: close\r\n\r\nhello world";
                    stream.write_all(resp.as_bytes()).unwrap();
                }
            }
        });

        let url = format!("http://{addr}/test");
        let mut discard = std::io::sink();
        let head = execute_curl_cli(
            &HttpRequest {
                method: Method::Head,
                url: &url,
                user_agent: "dappi-test/0.1",
                timeout: Duration::from_secs(5),
                max_bytes: 0,
            },
            &mut discard,
        )
        .unwrap();
        assert_eq!(head.status, 302);
        assert_eq!(
            head.location.as_deref(),
            Some("https://github.com/Microck/demo/releases/tag/v0.9.0")
        );

        let mut body = Vec::new();
        let get = execute_curl_cli(
            &HttpRequest {
                method: Method::Get,
                url: &url,
                user_agent: "dappi-test/0.1",
                timeout: Duration::from_secs(5),
                max_bytes: 1024,
            },
            &mut body,
        )
        .unwrap();
        assert_eq!(get.status, 200);
        assert_eq!(body, b"hello world");
        srv.join().unwrap();
    }
}
