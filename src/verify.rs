//! Cryptographic verification: Ed25519 minisign dual-key verification, anti-rollback
//! trusted-comment binding, optional freshness enforcement, and streaming SHA-256 hashing.

use std::io::{self, Write};

use minisign_verify::{PublicKey, Signature};
use sha2::{Digest, Sha256};

use crate::error::Error;
use crate::version::Version;

/// One or more trusted minisign public keys.
///
/// Supplying two keys (active + next) allows seamless key rotation across releases without
/// stranding older installations.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PublicKeys {
    keys: Vec<String>,
}

impl PublicKeys {
    /// Accepts either raw base64 public keys (`RWQ...`) or full two-line `.pub` files.
    pub fn new<I, S>(keys: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        let keys = keys
            .into_iter()
            .map(|k| k.into().trim().to_owned())
            .filter(|k| !k.is_empty())
            .collect();
        Self { keys }
    }

    pub fn single(key: impl Into<String>) -> Self {
        Self::new([key])
    }

    pub fn is_empty(&self) -> bool {
        self.keys.is_empty()
    }

    pub fn as_slice(&self) -> &[String] {
        &self.keys
    }
}

/// Cryptographic binding rules checked on the minisign trusted comment.
///
/// By default, trusted comments must start with `"{app_id}-release:v{version}"` (exact boundary),
/// matching the format already used by Enquadre and Ekorre and preventing cross-app replay and
/// CVE-2026-95625 style version-downgrade attacks.
///
/// An optional `ts=<unix_seconds>` token after whitespace enables anti-freeze and monotonic
/// release-time checks when configured.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignaturePolicy {
    /// Prefix before `:v{version}`, e.g. `"enquadre-release"`.
    pub comment_prefix: String,
    /// If set, requires a `ts=<unix_secs>` token no older than `max_age_secs` relative to `now`.
    pub max_age_secs: Option<u64>,
    /// If set, requires `ts=<unix_secs>` to be `>= min_timestamp` (e.g. build timestamp).
    pub min_timestamp: Option<u64>,
}

impl SignaturePolicy {
    pub fn for_app(app_id: &str) -> Self {
        Self {
            comment_prefix: format!("{app_id}-release"),
            max_age_secs: None,
            min_timestamp: None,
        }
    }
}

/// Verifies `sums_text` against `sig_text` using any trusted key in `keys`, enforces `policy`
/// against `version` and `now_secs`, and returns the unique lowercase 64-hex SHA-256 for `asset`.
pub fn verify_signed_sums(
    keys: &PublicKeys,
    policy: &SignaturePolicy,
    version: &Version,
    sums_text: &str,
    sig_text: &str,
    asset_name: &str,
    now_secs: u64,
) -> Result<String, Error> {
    if keys.is_empty() {
        return Err(Error::Signature("no embedded update public key configured".to_owned()));
    }
    let sig = Signature::decode(sig_text)
        .map_err(|_| Error::Signature("release signature could not be decoded".to_owned()))?;

    let mut parsed_any_key = false;
    let mut verified = false;
    for raw_key in keys.as_slice() {
        let Ok(pk) = parse_public_key(raw_key) else {
            continue;
        };
        parsed_any_key = true;
        if pk.verify(sums_text.as_bytes(), &sig, false).is_ok() {
            verified = true;
            break;
        }
    }
    if !parsed_any_key {
        return Err(Error::Signature("embedded update public key is invalid".to_owned()));
    }
    if !verified {
        return Err(Error::Signature("Ed25519 signature verification failed".to_owned()));
    }

    verify_trusted_comment(sig.trusted_comment(), policy, version, now_secs)?;
    lookup_sha256(sums_text, asset_name)
}

fn parse_public_key(raw: &str) -> Result<PublicKey, minisign_verify::Error> {
    let trimmed = raw.trim();
    if trimmed.contains('\n') {
        PublicKey::decode(trimmed)
    } else {
        PublicKey::from_base64(trimmed)
    }
}

fn verify_trusted_comment(
    comment: &str,
    policy: &SignaturePolicy,
    version: &Version,
    now_secs: u64,
) -> Result<(), Error> {
    let trimmed = comment.trim();
    let expected = format!("{}:v{version}", policy.comment_prefix);
    let Some(rest) = trimmed.strip_prefix(&expected) else {
        return Err(Error::Signature(format!(
            "trusted comment does not match expected {expected}"
        )));
    };
    // Require exact token boundary so v1.0.0 never matches v1.0.0-rc.1 or v1.0.01.
    if !rest.is_empty() && !rest.starts_with(char::is_whitespace) {
        return Err(Error::Signature(format!(
            "trusted comment version boundary mismatch for {expected}"
        )));
    }

    let ts = parse_timestamp_token(rest)?;
    if let Some(min_ts) = policy.min_timestamp {
        let Some(sig_ts) = ts else {
            return Err(Error::Signature(
                "trusted comment missing required ts=<unix> timestamp".to_owned(),
            ));
        };
        if sig_ts < min_ts {
            return Err(Error::Signature(format!(
                "signature timestamp {sig_ts} predates minimum allowed {min_ts}"
            )));
        }
    }
    if let Some(max_age) = policy.max_age_secs {
        let Some(sig_ts) = ts else {
            return Err(Error::Signature(
                "trusted comment missing required ts=<unix> timestamp".to_owned(),
            ));
        };
        if now_secs.saturating_sub(sig_ts) > max_age {
            return Err(Error::Signature(format!(
                "signature timestamp {sig_ts} is older than allowed {max_age}s freshness window"
            )));
        }
    }
    Ok(())
}

fn parse_timestamp_token(rest: &str) -> Result<Option<u64>, Error> {
    let mut found = None;
    for token in rest.split_whitespace() {
        if let Some(val) = token.strip_prefix("ts=") {
            let parsed = val
                .parse::<u64>()
                .map_err(|_| Error::Signature(format!("invalid signature timestamp token: {token}")))?;
            if found.replace(parsed).is_some() {
                return Err(Error::Signature(
                    "duplicate ts= token in trusted comment".to_owned(),
                ));
            }
        }
    }
    Ok(found)
}

/// Finds the unique SHA-256 hex digest for `asset_name` inside a standard `sha256sum` file.
pub fn lookup_sha256(sums_text: &str, asset_name: &str) -> Result<String, Error> {
    let mut found: Option<String> = None;
    for raw_line in sums_text.lines() {
        let line = raw_line.trim();
        if line.is_empty() {
            continue;
        }
        let Some((hash, rest)) = line.split_once(|c: char| c.is_ascii_whitespace()) else {
            continue;
        };
        let rest = rest.trim_start();
        let filename = rest.strip_prefix('*').unwrap_or(rest);
        if filename != asset_name {
            continue;
        }
        if hash.len() != 64 || !hash.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(Error::InvalidManifest(format!(
                "malformed SHA-256 digest for {asset_name}"
            )));
        }
        let digest = hash.to_ascii_lowercase();
        if let Some(prev) = &found {
            if prev != &digest {
                return Err(Error::InvalidManifest(format!(
                    "conflicting SHA-256 entries for {asset_name}"
                )));
            }
        } else {
            found = Some(digest);
        }
    }
    found.ok_or_else(|| Error::AssetMissing(asset_name.to_owned()))
}

/// Wraps a `Write` sink to compute a streaming SHA-256 digest while enforcing a hard byte limit.
pub(crate) struct HashingWriter<W> {
    inner: W,
    hasher: Sha256,
    written: u64,
    limit: u64,
    exceeded: bool,
}

impl<W: Write> HashingWriter<W> {
    pub(crate) fn new(inner: W, limit: u64) -> Self {
        Self {
            inner,
            hasher: Sha256::new(),
            written: 0,
            limit,
            exceeded: false,
        }
    }

    pub(crate) fn finish(mut self) -> Result<(W, u64, String), Error> {
        self.inner
            .flush()
            .map_err(|e| Error::io("flushing downloaded file", e))?;
        let digest = hex_lower(&self.hasher.finalize());
        Ok((self.inner, self.written, digest))
    }

    pub(crate) fn exceeded_limit(&self) -> Option<(u64, u64)> {
        self.exceeded.then_some((self.limit, self.written))
    }
}

impl<W: Write> Write for HashingWriter<W> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let next = self.written.saturating_add(buf.len() as u64);
        if next > self.limit {
            self.written = next;
            self.exceeded = true;
            return Err(io::Error::new(
                io::ErrorKind::FileTooLarge,
                "payload exceeded maximum allowed size",
            ));
        }
        let n = self.inner.write(buf)?;
        self.hasher.update(&buf[..n]);
        self.written = self.written.saturating_add(n as u64);
        Ok(n)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

/// Lowercase hexadecimal SHA-256 digest of `bytes`.
pub fn sha256_hex(bytes: &[u8]) -> String {
    hex_lower(&Sha256::digest(bytes))
}

fn hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0F) as usize] as char);
    }
    out
}
