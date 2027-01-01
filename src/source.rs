//! Release discovery sources: zero-infrastructure GitHub `releases/latest` redirect (default)
//! and static `latest.json` manifests, unified into a single typed `Release` contract.

#[cfg(feature = "tray-ipc")]
use std::collections::BTreeMap;
use std::time::Duration;

use crate::error::Error;
use crate::json::{self, Value};
use crate::transport::{
    HostAllowlist, Transport, fetch_text, head_redirect_location, parse_https_url,
};
use crate::version::{Version, is_eligible_update};

pub const DEFAULT_MAX_MANIFEST_BYTES: u64 = 512 * 1024;
pub const DEFAULT_MAX_ASSET_BYTES: u64 = 128 * 1024 * 1024;

/// Where the updater discovers new releases and fetches signed checksums.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Source {
    /// Zero-infrastructure discovery via `HEAD https://github.com/{owner}/{repo}/releases/latest`.
    ///
    /// Reads the `302 Location` tag URL directly (no GitHub API rate limit, no hosted website,
    /// no JSON parsing), then fetches `SHA256SUMS.txt` and `SHA256SUMS.txt.minisig` only when
    /// a newer release is available.
    GitHubReleases {
        owner: String,
        repo: String,
        sums_asset: String,
        sig_asset: String,
    },
    /// Static CDN / GitHub Pages JSON manifest (e.g. `https://enquadre.micr.dev/latest.json`).
    ManifestUrl {
        url: String,
        releases_page_url: String,
        allowed_download_prefixes: Vec<String>,
    },
}

impl Source {
    /// Zero-infrastructure GitHub Releases source using standard `SHA256SUMS.txt(.minisig)`.
    pub fn github_releases(owner: impl Into<String>, repo: impl Into<String>) -> Self {
        Self::GitHubReleases {
            owner: owner.into(),
            repo: repo.into(),
            sums_asset: "SHA256SUMS.txt".to_owned(),
            sig_asset: "SHA256SUMS.txt.minisig".to_owned(),
        }
    }

    /// Static `latest.json` manifest hosted on your site or CDN, allowing downloads only from
    /// `allowed_download_prefixes` (such as `https://github.com/Owner/Repo/releases/download/`).
    pub fn manifest_url(
        url: impl Into<String>,
        releases_page_url: impl Into<String>,
        allowed_download_prefixes: impl IntoIterator<Item = impl Into<String>>,
    ) -> Self {
        Self::ManifestUrl {
            url: url.into(),
            releases_page_url: releases_page_url.into(),
            allowed_download_prefixes: allowed_download_prefixes
                .into_iter()
                .map(Into::into)
                .collect(),
        }
    }

    pub fn releases_page_url(&self) -> String {
        match self {
            Self::GitHubReleases { owner, repo, .. } => {
                format!("https://github.com/{owner}/{repo}/releases")
            }
            Self::ManifestUrl {
                releases_page_url, ..
            } => releases_page_url.clone(),
        }
    }

    pub(crate) fn download_prefixes(&self) -> Vec<String> {
        match self {
            Self::GitHubReleases { owner, repo, .. } => {
                vec![format!(
                    "https://github.com/{owner}/{repo}/releases/download/"
                )]
            }
            Self::ManifestUrl {
                allowed_download_prefixes,
                ..
            } => allowed_download_prefixes.clone(),
        }
    }

    pub(crate) fn allowed_hosts(&self) -> Result<HostAllowlist, Error> {
        let mut list = HostAllowlist::github_defaults();
        match self {
            Self::GitHubReleases { .. } => Ok(list),
            Self::ManifestUrl {
                url,
                allowed_download_prefixes,
                ..
            } => {
                let (host, _) = parse_https_url(url)?;
                list = list.with_host(host);
                for prefix in allowed_download_prefixes {
                    let (dl_host, _) = parse_https_url(prefix)?;
                    list = list.with_host(dl_host);
                }
                Ok(list)
            }
        }
    }
}

/// One downloadable release artifact.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReleaseAsset {
    pub name: String,
    pub url: String,
    /// Known byte size when advertised by a static manifest; `None` in redirect mode.
    pub size: Option<u64>,
}

/// Signed checksum list and asset catalog attached to a discovered `Release`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignedManifest {
    pub sha256sums: String,
    pub sha256sums_sig: String,
    pub assets: Vec<ReleaseAsset>,
}

impl SignedManifest {
    pub fn asset(&self, name: &str) -> Option<&ReleaseAsset> {
        self.assets.iter().find(|a| a.name == name)
    }
}

/// A newer release discovered from the configured `Source`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Release {
    pub version: Version,
    pub tag: String,
    pub notes_url: String,
    pub manifest: Option<SignedManifest>,
}

impl Release {
    /// Resolves the download URL and optional expected byte size for `asset_name`.
    pub fn resolve_asset(&self, source: &Source, asset_name: &str) -> Option<ReleaseAsset> {
        if let Some(manifest) = &self.manifest
            && let Some(explicit) = manifest.asset(asset_name)
        {
            return Some(explicit.clone());
        }
        match source {
            Source::GitHubReleases { owner, repo, .. } => Some(ReleaseAsset {
                name: asset_name.to_owned(),
                url: format!(
                    "https://github.com/{owner}/{repo}/releases/download/{}/{asset_name}",
                    self.tag
                ),
                size: None,
            }),
            Source::ManifestUrl { .. } => None,
        }
    }

    #[cfg(feature = "tray-ipc")]
    pub(crate) fn to_json_value(&self) -> Value {
        let mut obj = BTreeMap::new();
        obj.insert("tag_name".into(), Value::Str(self.tag.clone()));
        obj.insert("html_url".into(), Value::Str(self.notes_url.clone()));
        if let Some(manifest) = &self.manifest {
            let mut assets = BTreeMap::new();
            for asset in &manifest.assets {
                let mut entry = BTreeMap::new();
                entry.insert("url".into(), Value::Str(asset.url.clone()));
                if let Some(sz) = asset.size {
                    entry.insert("size".into(), Value::U64(sz));
                }
                assets.insert(asset.name.clone(), Value::Object(entry));
            }
            obj.insert("assets".into(), Value::Object(assets));
            obj.insert(
                "sha256sums".into(),
                Value::Str(manifest.sha256sums.clone()),
            );
            obj.insert(
                "sha256sums_sig".into(),
                Value::Str(manifest.sha256sums_sig.clone()),
            );
        }
        Value::Object(obj)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CheckResult {
    UpToDate,
    UpdateAvailable(Release),
}

/// Restricts URLs opened in the browser to the project's releases namespace.
pub fn safe_release_url<'a>(url: &'a str, fallback_base: &'a str) -> &'a str {
    let base = fallback_base.trim_end_matches('/');
    if url == base {
        return url;
    }
    let prefix = format!("{base}/");
    let Some(rest) = url.strip_prefix(&prefix) else {
        return base;
    };
    if rest.is_empty() || parse_https_url(url).is_err() {
        return base;
    }
    url
}

/// Restricts asset download URLs to configured HTTPS prefixes without traversal or queries.
pub fn safe_download_url<'a>(url: &'a str, allowed_prefixes: &[String]) -> Option<&'a str> {
    let matched = allowed_prefixes.iter().any(|p| {
        url.strip_prefix(p.as_str())
            .is_some_and(|rest| !rest.is_empty() && !rest.contains(['?', '#']))
    });
    if !matched {
        return None;
    }
    parse_https_url(url).ok()?;
    Some(url)
}

pub(crate) struct CheckParams<'a> {
    pub source: &'a Source,
    pub current: &'a Version,
    pub allow_prerelease: bool,
    pub user_agent: &'a str,
    pub timeout: Duration,
    pub max_manifest_bytes: u64,
    pub max_asset_bytes: u64,
}

/// Checks `params.source` for an update strictly newer than `params.current`.
pub(crate) fn check_source(
    transport: &dyn Transport,
    params: &CheckParams<'_>,
) -> Result<CheckResult, Error> {
    let CheckParams {
        source,
        current,
        allow_prerelease,
        user_agent,
        timeout,
        max_manifest_bytes,
        max_asset_bytes,
    } = *params;
    let allowed_hosts = source.allowed_hosts()?;
    match source {
        Source::GitHubReleases {
            owner,
            repo,
            sums_asset,
            sig_asset,
        } => {
            let latest_url = format!("https://github.com/{owner}/{repo}/releases/latest");
            let location =
                head_redirect_location(transport, &latest_url, user_agent, timeout, &allowed_hosts)?;
            let tag_prefix = format!("https://github.com/{owner}/{repo}/releases/tag/");
            let Some(tag) = location.strip_prefix(&tag_prefix) else {
                // GitHub redirects /releases/latest -> /releases when no release exists yet.
                if location.trim_end_matches('/') == format!("https://github.com/{owner}/{repo}/releases") {
                    return Ok(CheckResult::UpToDate);
                }
                return Err(Error::RedirectBlocked(format!(
                    "unexpected latest release redirect target: {location}"
                )));
            };
            if tag.is_empty() || tag.contains(['/', '?', '#', '\\']) {
                return Err(Error::InvalidManifest(format!("invalid release tag: {tag}")));
            }
            let version = Version::parse(tag)
                .ok_or_else(|| Error::InvalidManifest(format!("unrecognized SemVer tag: {tag}")))?;
            if !is_eligible_update(current, &version, allow_prerelease) {
                return Ok(CheckResult::UpToDate);
            }

            let dl_base = format!("https://github.com/{owner}/{repo}/releases/download/{tag}");
            let sums_res = fetch_text(
                transport,
                &format!("{dl_base}/{sums_asset}"),
                user_agent,
                timeout,
                max_manifest_bytes,
                &allowed_hosts,
            );
            let sig_res = fetch_text(
                transport,
                &format!("{dl_base}/{sig_asset}"),
                user_agent,
                timeout,
                max_manifest_bytes,
                &allowed_hosts,
            );
            let manifest = match (sums_res, sig_res) {
                (Ok(sha256sums), Ok(sha256sums_sig))
                    if !sha256sums.trim().is_empty() && !sha256sums_sig.trim().is_empty() =>
                {
                    Some(SignedManifest {
                        sha256sums,
                        sha256sums_sig,
                        assets: Vec::new(),
                    })
                }
                // Treat missing checksum/signature files as notify-only rather than failing the check.
                (Err(Error::Http { status: 404, .. }), _)
                | (_, Err(Error::Http { status: 404, .. })) => None,
                (Err(err), _) | (_, Err(err)) => return Err(err),
                _ => None,
            };

            Ok(CheckResult::UpdateAvailable(Release {
                version,
                tag: tag.to_owned(),
                notes_url: location,
                manifest,
            }))
        }
        Source::ManifestUrl {
            url,
            releases_page_url,
            allowed_download_prefixes,
        } => {
            let body = fetch_text(
                transport,
                url,
                user_agent,
                timeout,
                max_manifest_bytes,
                &allowed_hosts,
            )?;
            let Some(release) = parse_manifest_json(
                &body,
                releases_page_url,
                allowed_download_prefixes,
                allow_prerelease,
                max_asset_bytes,
            )?
            else {
                return Ok(CheckResult::UpToDate);
            };
            if is_eligible_update(current, &release.version, allow_prerelease) {
                Ok(CheckResult::UpdateAvailable(release))
            } else {
                Ok(CheckResult::UpToDate)
            }
        }
    }
}

/// Parses a static `latest.json` release manifest (or IPC-forwarded release JSON).
pub fn parse_manifest_json(
    raw: &str,
    releases_page_url: &str,
    allowed_download_prefixes: &[String],
    allow_prerelease: bool,
    max_asset_bytes: u64,
) -> Result<Option<Release>, Error> {
    let val = json::parse(raw).map_err(Error::InvalidManifest)?;
    parse_release_value(
        &val,
        releases_page_url,
        allowed_download_prefixes,
        allow_prerelease,
        max_asset_bytes,
    )
}

pub(crate) fn parse_release_value(
    val: &Value,
    releases_page_url: &str,
    allowed_download_prefixes: &[String],
    allow_prerelease: bool,
    max_asset_bytes: u64,
) -> Result<Option<Release>, Error> {
    let obj = val
        .as_object()
        .ok_or_else(|| Error::InvalidManifest("expected JSON object".to_owned()))?;
    if obj.get("draft").and_then(Value::as_bool).unwrap_or(false) {
        return Ok(None);
    }
    if !allow_prerelease
        && obj
            .get("prerelease")
            .and_then(Value::as_bool)
            .unwrap_or(false)
    {
        return Ok(None);
    }
    let tag = obj
        .get("tag_name")
        .and_then(Value::as_str)
        .ok_or_else(|| Error::InvalidManifest("manifest missing tag_name".to_owned()))?;
    let version = Version::parse(tag)
        .ok_or_else(|| Error::InvalidManifest(format!("unrecognized tag_name: {tag}")))?;
    let fallback = format!("{}/tag/{tag}", releases_page_url.trim_end_matches('/'));
    let raw_url = obj
        .get("html_url")
        .and_then(Value::as_str)
        .unwrap_or(&fallback);
    let notes_url = safe_release_url(raw_url, releases_page_url).to_owned();

    let manifest = parse_signed_manifest(obj, allowed_download_prefixes, max_asset_bytes);
    Ok(Some(Release {
        version,
        tag: tag.to_owned(),
        notes_url,
        manifest,
    }))
}

fn parse_signed_manifest(
    obj: &std::collections::BTreeMap<String, Value>,
    allowed_download_prefixes: &[String],
    max_asset_bytes: u64,
) -> Option<SignedManifest> {
    let sha256sums = obj.get("sha256sums")?.as_str()?.to_owned();
    let sha256sums_sig = obj.get("sha256sums_sig")?.as_str()?.to_owned();
    if sha256sums.trim().is_empty() || sha256sums_sig.trim().is_empty() {
        return None;
    }
    let mut assets = Vec::new();
    if let Some(assets_obj) = obj.get("assets").and_then(Value::as_object) {
        for (name, entry) in assets_obj {
            let Some(map) = entry.as_object() else {
                continue;
            };
            let Some(url) = map.get("url").and_then(Value::as_str) else {
                continue;
            };
            let size = map.get("size").and_then(Value::as_u64);
            if let Some(valid_url) = safe_download_url(url, allowed_download_prefixes)
                && size.is_none_or(|s| s > 0 && s <= max_asset_bytes)
            {
                assets.push(ReleaseAsset {
                    name: name.clone(),
                    url: valid_url.to_owned(),
                    size,
                });
            }
        }
    }
    Some(SignedManifest {
        sha256sums,
        sha256sums_sig,
        assets,
    })
}
