//! Platform-native HTTPS transport abstraction and shared redirect/verification engine.
//!
//! Each OS backend implements a single primitive (`Transport::execute_once`, with redirects
//! disabled). Redirect loops, HTTPS-only enforcement, host allowlisting, byte caps, and
//! streaming SHA-256 verification live once here so every platform enforces identical invariants.

use std::fs::File;
use std::io::Write;
use std::path::Path;
use std::time::Duration;

use crate::error::Error;
use crate::verify::HashingWriter;

#[cfg(all(feature = "native-transport", target_os = "linux"))]
mod linux;
#[cfg(all(feature = "native-transport", target_os = "macos"))]
mod macos;
#[cfg(all(feature = "native-transport", windows))]
mod windows;

pub const MAX_REDIRECTS: usize = 5;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Method {
    Get,
    Head,
}

#[derive(Clone, Debug)]
pub struct HttpRequest<'a> {
    pub method: Method,
    pub url: &'a str,
    pub user_agent: &'a str,
    pub timeout: Duration,
    pub max_bytes: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RawResponse {
    pub status: u16,
    pub location: Option<String>,
    pub content_length: Option<u64>,
    pub bytes_written: u64,
}

/// Minimal synchronous HTTP primitive implemented by OS-native backends and caller overrides.
///
/// Implementations must **not** follow HTTP redirects automatically; return the 3xx status and
/// `Location` header so the shared engine can enforce HTTPS-only and host allowlists on every hop.
pub trait Transport: Send + Sync {
    fn is_available(&self) -> bool {
        true
    }

    fn execute_once(
        &self,
        req: &HttpRequest<'_>,
        sink: &mut dyn Write,
    ) -> Result<RawResponse, Error>;
}

/// Zero-sized platform-native transport:
/// - Windows: `WinHTTP` (Schannel TLS 1.3 + automatic system proxy)
/// - macOS: `NSURLSession` (Apple TLS + Keychain/proxy integration)
/// - Linux: runtime `dlopen("libcurl.so.4")` with fallback to `curl` CLI
#[cfg(feature = "native-transport")]
#[derive(Clone, Copy, Debug, Default)]
pub struct NativeTransport;

#[cfg(feature = "native-transport")]
impl Transport for NativeTransport {
    fn is_available(&self) -> bool {
        #[cfg(windows)]
        {
            true
        }
        #[cfg(target_os = "macos")]
        {
            true
        }
        #[cfg(target_os = "linux")]
        {
            linux::is_available()
        }
        #[cfg(not(any(windows, target_os = "macos", target_os = "linux")))]
        {
            false
        }
    }

    fn execute_once(
        &self,
        req: &HttpRequest<'_>,
        sink: &mut dyn Write,
    ) -> Result<RawResponse, Error> {
        #[cfg(windows)]
        {
            windows::execute_once(req, sink)
        }
        #[cfg(target_os = "macos")]
        {
            macos::execute_once(req, sink)
        }
        #[cfg(target_os = "linux")]
        {
            linux::execute_once(req, sink)
        }
        #[cfg(not(any(windows, target_os = "macos", target_os = "linux")))]
        {
            let _ = (req, sink);
            Err(Error::TransportUnavailable("no native transport for this OS"))
        }
    }
}

/// Host allowlist enforced on every request and redirect hop.
#[derive(Clone, Debug, Default)]
pub struct HostAllowlist {
    /// Exact hosts (e.g. `"github.com"`) or leading-dot suffixes (e.g. `".githubusercontent.com"`).
    entries: Vec<String>,
}

impl HostAllowlist {
    pub fn new<I, S>(entries: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        let entries = entries
            .into_iter()
            .map(|e| e.into().trim().to_ascii_lowercase())
            .filter(|e| !e.is_empty())
            .collect();
        Self { entries }
    }

    pub fn github_defaults() -> Self {
        Self::new(["github.com", ".githubusercontent.com"])
    }

    pub fn with_host(mut self, host: &str) -> Self {
        let lower = host.trim().to_ascii_lowercase();
        if !lower.is_empty() && !self.entries.contains(&lower) {
            self.entries.push(lower);
        }
        self
    }

    pub fn allows_host(&self, host: &str) -> bool {
        let lower = host.to_ascii_lowercase();
        self.entries.iter().any(|rule| {
            if let Some(suffix) = rule.strip_prefix('.') {
                lower.len() > suffix.len()
                    && lower.ends_with(suffix)
                    && lower.as_bytes()[lower.len() - suffix.len() - 1] == b'.'
            } else {
                lower == *rule
            }
        })
    }
}

/// Bundled parameters for one verified artifact download, eliminating parameter repetition across
/// every OS installer path.
pub(crate) struct VerifiedDownload<'a> {
    pub transport: &'a dyn Transport,
    pub url: &'a str,
    pub user_agent: &'a str,
    pub timeout: Duration,
    pub expected_size: Option<u64>,
    pub max_bytes: u64,
    pub expected_sha256: &'a str,
    pub allowed_hosts: &'a HostAllowlist,
}

impl VerifiedDownload<'_> {
    /// Streams the artifact into `dest` while enforcing redirect allowlists, byte caps, and SHA-256.
    pub(crate) fn download_to(&self, dest: &Path) -> Result<u64, Error> {
        let hard_limit = match self.expected_size {
            Some(0) => {
                return Err(Error::InvalidManifest(
                    "expected asset size cannot be zero".to_owned(),
                ));
            }
            Some(sz) if sz > self.max_bytes => {
                return Err(Error::SizeExceeded {
                    limit: self.max_bytes,
                    actual: sz,
                });
            }
            Some(sz) => sz,
            None => self.max_bytes,
        };

        let writer = get_with_redirects(
            self.transport,
            self.url,
            self.user_agent,
            self.timeout,
            hard_limit,
            self.allowed_hosts,
            || {
                let file = File::create(dest)
                    .map_err(|e| Error::io("creating download destination", e))?;
                Ok(HashingWriter::new(file, hard_limit))
            },
            HashingWriter::exceeded_limit,
        )?;

        let (file, written, digest) = writer.finish()?;
        file.sync_all()
            .map_err(|e| Error::io("syncing downloaded update", e))?;
        drop(file);

        if let Some(exp) = self.expected_size
            && written != exp
        {
            return Err(Error::SizeExceeded {
                limit: exp,
                actual: written,
            });
        }
        if written == 0 {
            return Err(Error::InvalidManifest("downloaded asset was empty".to_owned()));
        }
        if digest != self.expected_sha256 {
            return Err(Error::ChecksumMismatch {
                expected: self.expected_sha256.to_owned(),
                actual: digest,
            });
        }
        Ok(written)
    }
}

/// Parses `https://<host><path_and_query>` without pulling an external URL crate.
///
/// Rejects non-HTTPS schemes, embedded credentials, non-default ports, whitespace, control
/// characters, backslashes, and dot-segment / encoded-separator path traversal.
pub fn parse_https_url(url: &str) -> Result<(&str, &str), Error> {
    let rest = url
        .strip_prefix("https://")
        .ok_or_else(|| Error::RedirectBlocked(format!("only https:// URLs are allowed: {url}")))?;
    if rest.is_empty()
        || url
            .chars()
            .any(|c| c.is_whitespace() || c.is_control() || c == '\\')
    {
        return Err(Error::RedirectBlocked(format!("malformed URL: {url}")));
    }
    let (authority, path_and_query) = match rest.find('/') {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, "/"),
    };
    if authority.is_empty()
        || authority.contains('@')
        || authority.contains('?')
        || authority.contains('#')
    {
        return Err(Error::RedirectBlocked(format!("invalid URL authority: {url}")));
    }
    let host = match authority.split_once(':') {
        Some((h, "443")) if !h.is_empty() => h,
        Some(_) => {
            return Err(Error::RedirectBlocked(format!(
                "non-443 HTTPS port is not allowed: {url}"
            )));
        }
        None => authority,
    };
    if !host
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-')
        || host.starts_with('.')
        || host.ends_with('.')
        || host.contains("..")
    {
        return Err(Error::RedirectBlocked(format!("invalid host in URL: {url}")));
    }

    let path_only = path_and_query.split(['?', '#']).next().unwrap_or("/");
    let lower_path = path_only.to_ascii_lowercase();
    if lower_path.contains("%2e") || lower_path.contains("%2f") || lower_path.contains("%5c") {
        return Err(Error::RedirectBlocked(format!(
            "encoded traversal in URL path: {url}"
        )));
    }
    if path_only.split('/').any(|seg| seg == "." || seg == "..") {
        return Err(Error::RedirectBlocked(format!(
            "dot-segment traversal in URL path: {url}"
        )));
    }
    Ok((host, path_and_query))
}

fn validate_allowed_url<'a>(url: &'a str, allowed: &HostAllowlist) -> Result<&'a str, Error> {
    let (host, _) = parse_https_url(url)?;
    if !allowed.allows_host(host) {
        return Err(Error::RedirectBlocked(format!(
            "host {host} is outside the allowed update hosts"
        )));
    }
    Ok(url)
}

fn resolve_redirect(
    current_url: &str,
    location: &str,
    allowed: &HostAllowlist,
) -> Result<String, Error> {
    let trimmed = location.trim();
    if trimmed.is_empty() {
        return Err(Error::RedirectBlocked("empty redirect Location header".to_owned()));
    }
    let resolved = if trimmed.starts_with("https://") {
        trimmed.to_owned()
    } else if trimmed.starts_with('/') && !trimmed.starts_with("//") {
        let (host, _) = parse_https_url(current_url)?;
        format!("https://{host}{trimmed}")
    } else {
        return Err(Error::RedirectBlocked(format!(
            "disallowed redirect target: {trimmed}"
        )));
    };
    validate_allowed_url(&resolved, allowed)?;
    Ok(resolved)
}

pub(crate) fn is_redirect_status(status: u16) -> bool {
    matches!(status, 301 | 302 | 303 | 307 | 308)
}

/// Issues a single `HEAD` request without following redirects and returns the raw `Location` header.
pub(crate) fn head_redirect_location(
    transport: &dyn Transport,
    url: &str,
    user_agent: &str,
    timeout: Duration,
    allowed: &HostAllowlist,
) -> Result<String, Error> {
    validate_allowed_url(url, allowed)?;
    let mut discard = std::io::sink();
    let req = HttpRequest {
        method: Method::Head,
        url,
        user_agent,
        timeout,
        max_bytes: 0,
    };
    let resp = transport.execute_once(&req, &mut discard)?;
    if !is_redirect_status(resp.status) {
        return Err(Error::Http {
            status: resp.status,
            url: url.to_owned(),
        });
    }
    resp.location
        .filter(|l| !l.trim().is_empty())
        .ok_or_else(|| Error::InvalidManifest("redirect response had no Location header".to_owned()))
}

/// Fetches a UTF-8 text payload (manifest, checksums, or signature) following validated HTTPS redirects.
pub(crate) fn fetch_text(
    transport: &dyn Transport,
    url: &str,
    user_agent: &str,
    timeout: Duration,
    max_bytes: u64,
    allowed: &HostAllowlist,
) -> Result<String, Error> {
    let buf = get_with_redirects(
        transport,
        url,
        user_agent,
        timeout,
        max_bytes,
        allowed,
        || Ok(BoundedVec::new(max_bytes)),
        BoundedVec::exceeded,
    )?;
    String::from_utf8(buf.into_inner())
        .map_err(|_| Error::InvalidManifest("response was not valid UTF-8".to_owned()))
}

/// Shared bounded-redirect `GET` engine used by both text manifests and streaming file downloads.
#[allow(clippy::too_many_arguments)]
fn get_with_redirects<S: Write>(
    transport: &dyn Transport,
    url: &str,
    user_agent: &str,
    timeout: Duration,
    max_bytes: u64,
    allowed: &HostAllowlist,
    mut make_sink: impl FnMut() -> Result<S, Error>,
    exceeded: impl Fn(&S) -> Option<(u64, u64)>,
) -> Result<S, Error> {
    validate_allowed_url(url, allowed)?;
    let mut current = url.to_owned();
    for _ in 0..=MAX_REDIRECTS {
        let mut sink = make_sink()?;
        let req = HttpRequest {
            method: Method::Get,
            url: &current,
            user_agent,
            timeout,
            max_bytes,
        };
        let resp = match transport.execute_once(&req, &mut sink) {
            Ok(resp) => resp,
            Err(err) => {
                if let Some((limit, actual)) = exceeded(&sink) {
                    return Err(Error::SizeExceeded { limit, actual });
                }
                return Err(err);
            }
        };
        if let Some((limit, actual)) = exceeded(&sink) {
            return Err(Error::SizeExceeded { limit, actual });
        }
        if resp.status == 200 {
            return Ok(sink);
        }
        if is_redirect_status(resp.status) {
            drop(sink);
            let loc = resp.location.ok_or_else(|| {
                Error::RedirectBlocked("redirect response had no Location header".to_owned())
            })?;
            current = resolve_redirect(&current, &loc, allowed)?;
            continue;
        }
        return Err(Error::Http {
            status: resp.status,
            url: current,
        });
    }
    Err(Error::RedirectBlocked("exceeded maximum redirect hops".to_owned()))
}

struct BoundedVec {
    buf: Vec<u8>,
    limit: u64,
    written: u64,
    exceeded: bool,
}

impl BoundedVec {
    fn new(limit: u64) -> Self {
        Self {
            buf: Vec::new(),
            limit,
            written: 0,
            exceeded: false,
        }
    }

    fn exceeded(&self) -> Option<(u64, u64)> {
        self.exceeded.then_some((self.limit, self.written))
    }

    fn into_inner(self) -> Vec<u8> {
        self.buf
    }
}

impl Write for BoundedVec {
    fn write(&mut self, data: &[u8]) -> std::io::Result<usize> {
        let next = self.written.saturating_add(data.len() as u64);
        if next > self.limit {
            self.written = next;
            self.exceeded = true;
            return Err(std::io::Error::new(
                std::io::ErrorKind::FileTooLarge,
                "response exceeded size limit",
            ));
        }
        self.buf.extend_from_slice(data);
        self.written = next;
        Ok(data.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// Parses an HTTP/HTTPS URL into `(is_https, host, port, path_and_query)` for WinHTTP.
#[cfg(all(feature = "native-transport", windows))]
pub(crate) fn split_url_for_winhttp(url: &str) -> Result<(bool, &str, u16, &str), Error> {
    let (is_https, rest, default_port) = if let Some(r) = url.strip_prefix("https://") {
        (true, r, 443u16)
    } else if let Some(r) = url.strip_prefix("http://") {
        (false, r, 80u16)
    } else {
        return Err(Error::RedirectBlocked(format!("unsupported URL scheme: {url}")));
    };
    let (authority, path) = match rest.find('/') {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, "/"),
    };
    let (host, port) = match authority.split_once(':') {
        Some((h, p)) => (
            h,
            p.parse::<u16>()
                .map_err(|_| Error::RedirectBlocked(format!("invalid port in {url}")))?,
        ),
        None => (authority, default_port),
    };
    Ok((is_https, host, port, path))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_https_urls_and_hosts() {
        let allow = HostAllowlist::github_defaults();
        assert!(allow.allows_host("github.com"));
        assert!(allow.allows_host("release-assets.githubusercontent.com"));
        assert!(!allow.allows_host("evilgithubusercontent.com"));
        assert!(!allow.allows_host("github.com.evil.example"));

        assert!(parse_https_url("https://github.com/Microck/enquadre/releases/latest").is_ok());
        for bad in [
            "http://github.com/a",
            "https://github.com:8443/a",
            "https://user@github.com/a",
            "https://github.com/a/../b",
            "https://github.com/a/%2e%2e/b",
            "https://github.com/a%2fb",
            "https://github.com/a\\b",
        ] {
            assert!(parse_https_url(bad).is_err(), "expected error for {bad}");
        }
    }
}
