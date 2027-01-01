//! Windows native HTTPS transport backed by WinHTTP (Schannel TLS 1.3 + automatic system proxy).

use std::ffi::c_void;
use std::io::Write;
use std::ptr::{null, null_mut};

use windows_sys::Win32::Networking::WinHttp::*;
use windows_sys::w;

use crate::error::Error;
use crate::transport::{HttpRequest, Method, RawResponse, split_url_for_winhttp};

struct WinHttpHandle(*mut c_void);

impl Drop for WinHttpHandle {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe { WinHttpCloseHandle(self.0) };
        }
    }
}

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain([0]).collect()
}

pub(crate) fn execute_once(
    req: &HttpRequest<'_>,
    sink: &mut dyn Write,
) -> Result<RawResponse, Error> {
    let (is_https, host, port, path) = split_url_for_winhttp(req.url)?;
    let agent = wide(req.user_agent);
    let session = WinHttpHandle(unsafe {
        WinHttpOpen(
            agent.as_ptr(),
            WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY,
            null(),
            null(),
            0,
        )
    });
    if session.0.is_null() {
        return Err(Error::Network("WinHttpOpen failed".to_owned()));
    }

    let timeout_ms = req.timeout.as_millis().clamp(1_000, i32::MAX as u128) as i32;
    let connect_ms = timeout_ms.min(15_000);
    unsafe { WinHttpSetTimeouts(session.0, connect_ms, connect_ms, timeout_ms, timeout_ms) };

    let host_w = wide(host);
    let connect = WinHttpHandle(unsafe { WinHttpConnect(session.0, host_w.as_ptr(), port, 0) });
    if connect.0.is_null() {
        return Err(Error::Network(format!("WinHttpConnect failed for {host}")));
    }

    let verb = match req.method {
        Method::Get => w!("GET"),
        Method::Head => w!("HEAD"),
    };
    let path_w = wide(path);
    let flags = if is_https { WINHTTP_FLAG_SECURE } else { 0 };
    let request = WinHttpHandle(unsafe {
        WinHttpOpenRequest(connect.0, verb, path_w.as_ptr(), null(), null(), null(), flags)
    });
    if request.0.is_null() {
        return Err(Error::Network("WinHttpOpenRequest failed".to_owned()));
    }

    // Disable automatic redirects so the shared Rust engine validates every hop's scheme and host.
    let disable_redirects = WINHTTP_DISABLE_REDIRECTS;
    let set_ok = unsafe {
        WinHttpSetOption(
            request.0,
            WINHTTP_OPTION_DISABLE_FEATURE,
            (&disable_redirects as *const u32).cast(),
            std::mem::size_of::<u32>() as u32,
        )
    };
    if set_ok == 0 {
        return Err(Error::Network(
            "could not configure WinHTTP redirect policy".to_owned(),
        ));
    }

    let sent = unsafe { WinHttpSendRequest(request.0, null(), 0, null(), 0, 0, 0) };
    if sent == 0 || unsafe { WinHttpReceiveResponse(request.0, null_mut()) } == 0 {
        return Err(Error::Network(format!(
            "WinHTTP request failed for {}",
            req.url
        )));
    }

    let mut status: u32 = 0;
    let mut status_len = std::mem::size_of::<u32>() as u32;
    let queried = unsafe {
        WinHttpQueryHeaders(
            request.0,
            WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
            null(),
            (&mut status as *mut u32).cast(),
            &mut status_len,
            null_mut(),
        )
    };
    if queried == 0 {
        return Err(Error::Network("could not read HTTP status code".to_owned()));
    }

    let location = query_header_string(request.0, WINHTTP_QUERY_LOCATION);
    let content_length = query_header_string(request.0, WINHTTP_QUERY_CONTENT_LENGTH)
        .and_then(|s| s.trim().parse::<u64>().ok());

    if req.method == Method::Head || matches!(status, 301 | 302 | 303 | 307 | 308) {
        return Ok(RawResponse {
            status: status as u16,
            location,
            content_length,
            bytes_written: 0,
        });
    }

    if let Some(len) = content_length
        && len > req.max_bytes
    {
        return Err(Error::SizeExceeded {
            limit: req.max_bytes,
            actual: len,
        });
    }

    let mut bytes_written = 0u64;
    let mut chunk = [0u8; 65_536];
    loop {
        let mut read = 0u32;
        let ok = unsafe {
            WinHttpReadData(
                request.0,
                chunk.as_mut_ptr().cast(),
                chunk.len() as u32,
                &mut read,
            )
        };
        if ok == 0 {
            return Err(Error::Network("download interrupted while reading".to_owned()));
        }
        if read == 0 {
            break;
        }
        let next = bytes_written.saturating_add(read as u64);
        if next > req.max_bytes {
            return Err(Error::SizeExceeded {
                limit: req.max_bytes,
                actual: next,
            });
        }
        sink.write_all(&chunk[..read as usize])
            .map_err(|e| Error::io("writing HTTP response", e))?;
        bytes_written = next;
    }

    Ok(RawResponse {
        status: status as u16,
        location,
        content_length,
        bytes_written,
    })
}

fn query_header_string(request: *mut c_void, header_id: u32) -> Option<String> {
    let mut bytes_needed: u32 = 0;
    unsafe {
        WinHttpQueryHeaders(
            request,
            header_id,
            null(),
            null_mut(),
            &mut bytes_needed,
            null_mut(),
        );
    }
    if bytes_needed == 0 || bytes_needed > 16 * 1024 {
        return None;
    }
    let mut buf = vec![0u16; (bytes_needed as usize).div_ceil(2)];
    let ok = unsafe {
        WinHttpQueryHeaders(
            request,
            header_id,
            null(),
            buf.as_mut_ptr().cast(),
            &mut bytes_needed,
            null_mut(),
        )
    };
    if ok == 0 {
        return None;
    }
    let u16_len = (bytes_needed as usize / 2).min(buf.len());
    String::from_utf16(&buf[..u16_len]).ok()
}
