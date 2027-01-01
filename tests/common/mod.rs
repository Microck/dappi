#![allow(dead_code)]

use std::collections::HashMap;
use std::io::{BufRead, BufReader, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread::{self, JoinHandle};

use blake2::{Blake2b512, Digest};
use ed25519_compact::{KeyPair, Seed};
use dappi::{Error, HttpRequest, RawResponse, Transport};
#[cfg(not(feature = "native-transport"))]
use dappi::Method;

/// Real Ed25519 minisign keypair generating spec-compliant pre-hashed ("ED") signatures
/// verified by `minisign-verify` without any mocking or external `minisign` binary.
pub struct TestSigningKey {
    pub key_id: [u8; 8],
    pub pair: KeyPair,
}

impl TestSigningKey {
    pub fn from_seed_byte(seed_byte: u8) -> Self {
        let seed = Seed::new([seed_byte; 32]);
        let pair = KeyPair::from_seed(seed);
        let key_id = [seed_byte; 8];
        Self { key_id, pair }
    }

    pub fn public_key_base64(&self) -> String {
        let mut raw = Vec::with_capacity(42);
        raw.extend_from_slice(b"Ed");
        raw.extend_from_slice(&self.key_id);
        raw.extend_from_slice(self.pair.pk.as_ref());
        b64_encode(&raw)
    }

    pub fn public_key_file(&self) -> String {
        format!(
            "untrusted comment: test minisign public key
{}
",
            self.public_key_base64()
        )
    }

    pub fn sign(&self, data: &[u8], trusted_comment: &str) -> String {
        let prehash = Blake2b512::digest(data);
        let sig = self.pair.sk.sign(prehash, None);

        let mut sig_line = Vec::with_capacity(74);
        sig_line.extend_from_slice(b"ED");
        sig_line.extend_from_slice(&self.key_id);
        sig_line.extend_from_slice(sig.as_ref());

        let mut global_msg = Vec::with_capacity(64 + trusted_comment.len());
        global_msg.extend_from_slice(sig.as_ref());
        global_msg.extend_from_slice(trusted_comment.as_bytes());
        let global_sig = self.pair.sk.sign(&global_msg, None);

        format!(
            "untrusted comment: test signature
{}
trusted comment: {}
{}
",
            b64_encode(&sig_line),
            trusted_comment,
            b64_encode(global_sig.as_ref()),
        )
    }
}

fn b64_encode(bytes: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = chunk.get(1).copied().unwrap_or(0) as u32;
        let b2 = chunk.get(2).copied().unwrap_or(0) as u32;
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[((n >> 18) & 63) as usize] as char);
        out.push(TABLE[((n >> 12) & 63) as usize] as char);
        if chunk.len() > 1 {
            out.push(TABLE[((n >> 6) & 63) as usize] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(TABLE[(n & 63) as usize] as char);
        } else {
            out.push('=');
        }
    }
    out
}

#[derive(Clone)]
pub struct RouteResponse {
    pub status: u16,
    pub location: Option<String>,
    pub body: Vec<u8>,
}

/// Real loopback TCP HTTP/1.1 test server running on an ephemeral port.
pub struct LoopbackServer {
    addr: SocketAddr,
    stop: Arc<AtomicBool>,
    handle: Option<JoinHandle<()>>,
}

impl LoopbackServer {
    pub fn start(routes: HashMap<(String, String), RouteResponse>) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback server");
        listener.set_nonblocking(true).expect("nonblocking");
        let addr = listener.local_addr().expect("local addr");
        let stop = Arc::new(AtomicBool::new(false));
        let stop_flag = stop.clone();

        let handle = thread::spawn(move || {
            while !stop_flag.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((stream, _)) => {
                        let _ = handle_conn(stream, &routes);
                    }
                    Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(std::time::Duration::from_millis(5));
                    }
                    Err(_) => break,
                }
            }
        });

        Self {
            addr,
            stop,
            handle: Some(handle),
        }
    }

    pub fn addr(&self) -> SocketAddr {
        self.addr
    }

    pub fn base_http_url(&self) -> String {
        format!("http://{}", self.addr)
    }
}

impl Drop for LoopbackServer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        let _ = TcpStream::connect(self.addr);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

fn handle_conn(mut stream: TcpStream, routes: &HashMap<(String, String), RouteResponse>) -> std::io::Result<()> {
    let _ = stream.set_nonblocking(false);
    let _ = stream.set_read_timeout(Some(std::time::Duration::from_secs(2)));
    let mut reader = BufReader::new(stream.try_clone()?);
    let mut request_line = String::new();
    if reader.read_line(&mut request_line)? == 0 {
        return Ok(());
    }
    // Drain request headers.
    loop {
        let mut line = String::new();
        if reader.read_line(&mut line)? == 0 || line == "\r\n" || line == "\n" {
            break;
        }
    }
    let mut parts = request_line.split_whitespace();
    let method = parts.next().unwrap_or("GET").to_owned();
    let path = parts.next().unwrap_or("/").to_owned();

    let resp = routes.get(&(method.clone(), path.clone())).cloned().unwrap_or(RouteResponse {
        status: 404,
        location: None,
        body: b"not found".to_vec(),
    });

    let reason = match resp.status {
        200 => "OK",
        302 => "Found",
        404 => "Not Found",
        _ => "Response",
    };
    write!(stream, "HTTP/1.1 {} {}\r\n", resp.status, reason)?;
    if let Some(loc) = &resp.location {
        write!(stream, "Location: {loc}\r\n")?;
    }
    write!(stream, "Content-Length: {}\r\nConnection: close\r\n\r\n", resp.body.len())?;
    if method != "HEAD" {
        stream.write_all(&resp.body)?;
    }
    stream.flush()
}

/// Transport adapter that maps `https://<host><path>` requests onto a real loopback TCP server
/// using `NativeTransport` over `http://127.0.0.1:<port><path>`, keeping production HTTPS-only
/// invariants untouched while exercising real socket I/O end to end.
pub struct LoopbackHttpsTransport {
    addr: SocketAddr,
}

impl LoopbackHttpsTransport {
    pub fn new(addr: SocketAddr) -> Self {
        Self { addr }
    }
}

impl Transport for LoopbackHttpsTransport {
    fn execute_once(
        &self,
        req: &HttpRequest<'_>,
        sink: &mut dyn Write,
    ) -> Result<RawResponse, Error> {
        let (_, path) = dappi::transport::parse_https_url(req.url)?;
        let local_url = format!("http://{}{}", self.addr, path);
        let mapped = HttpRequest {
            method: req.method,
            url: &local_url,
            user_agent: req.user_agent,
            timeout: req.timeout,
            max_bytes: req.max_bytes,
        };
        #[cfg(feature = "native-transport")]
        {
            dappi::NativeTransport.execute_once(&mapped, sink)
        }
        #[cfg(not(feature = "native-transport"))]
        {
            // Minimal raw TCP fallback when built with --no-default-features.
            let _ = mapped;
            let mut stream =
                TcpStream::connect(self.addr).map_err(|e| Error::Network(e.to_string()))?;
            let verb = match req.method {
                Method::Get => "GET",
                Method::Head => "HEAD",
            };
            write!(
                stream,
                "{verb} {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nUser-Agent: {}\r\nConnection: close\r\n\r\n",
                req.user_agent
            )
            .map_err(|e| Error::Network(e.to_string()))?;
            let mut reader = BufReader::new(stream);
            let mut status_line = String::new();
            reader.read_line(&mut status_line).map_err(|e| Error::Network(e.to_string()))?;
            let status = status_line
                .split_whitespace()
                .nth(1)
                .and_then(|s| s.parse::<u16>().ok())
                .unwrap_or(0);
            let mut location = None;
            let mut content_length = None;
            loop {
                let mut line = String::new();
                reader.read_line(&mut line).map_err(|e| Error::Network(e.to_string()))?;
                if line == "\r\n" || line == "\n" || line.is_empty() {
                    break;
                }
                if let Some((k, v)) = line.split_once(':') {
                    if k.eq_ignore_ascii_case("location") {
                        location = Some(v.trim().to_owned());
                    } else if k.eq_ignore_ascii_case("content-length") {
                        content_length = v.trim().parse().ok();
                    }
                }
            }
            let mut written = 0u64;
            if req.method == Method::Get {
                let mut buf = [0u8; 8192];
                loop {
                    let n = std::io::Read::read(&mut reader, &mut buf)
                        .map_err(|e| Error::Network(e.to_string()))?;
                    if n == 0 {
                        break;
                    }
                    sink.write_all(&buf[..n])
                        .map_err(|e| Error::Network(e.to_string()))?;
                    written += n as u64;
                }
            }
            Ok(RawResponse {
                status,
                location,
                content_length,
                bytes_written: written,
            })
        }
    }
}
