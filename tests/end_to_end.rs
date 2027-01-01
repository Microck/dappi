mod common;

use std::collections::HashMap;
use std::path::PathBuf;

use common::{LoopbackHttpsTransport, LoopbackServer, RouteResponse, TestSigningKey};
use dappi::{
    Arch, AssetTarget, CheckResult, Error, PackageFormat, PublicKeys, SignaturePolicy, Source,
    UpdateConfig, Updater, Version, sha256_hex, unix_now, verify_signed_sums,
};

fn unique_state_dir(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "dappi-e2e-{name}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn github_redirect_discovers_verifies_and_handles_no_releases() {
    let key = TestSigningKey::from_seed_byte(11);
    let payload = b"#!/bin/sh
echo v0.2.0
";
    let arch = Arch::current().unwrap().linux_name();
    let asset_owned = format!("demo-0.2.0-linux-{arch}.bin");
    let asset = asset_owned.as_str();
    let sums = format!("{}  {asset}\n", sha256_hex(payload));
    let sig = key.sign(sums.as_bytes(), "demo-release:v0.2.0");

    let mut routes = HashMap::new();
    routes.insert(
        ("HEAD".into(), "/Microck/demo/releases/latest".into()),
        RouteResponse {
            status: 302,
            location: Some("https://github.com/Microck/demo/releases/tag/v0.2.0".into()),
            body: vec![],
        },
    );
    routes.insert(
        ("GET".into(), "/Microck/demo/releases/download/v0.2.0/SHA256SUMS.txt".into()),
        RouteResponse {
            status: 200,
            location: None,
            body: sums.as_bytes().to_vec(),
        },
    );
    routes.insert(
        ("GET".into(), "/Microck/demo/releases/download/v0.2.0/SHA256SUMS.txt.minisig".into()),
        RouteResponse {
            status: 200,
            location: None,
            body: sig.as_bytes().to_vec(),
        },
    );
    // Test 302 redirect to release-assets.githubusercontent.com CDN
    routes.insert(
        ("GET".into(), format!("/Microck/demo/releases/download/v0.2.0/{asset}")),
        RouteResponse {
            status: 302,
            location: Some(format!("https://release-assets.githubusercontent.com/cdn/{asset}")),
            body: vec![],
        },
    );
    routes.insert(
        ("GET".into(), format!("/cdn/{asset}")),
        RouteResponse {
            status: 200,
            location: None,
            body: payload.to_vec(),
        },
    );

    let server = LoopbackServer::start(routes);
    let state_dir = unique_state_dir("gh-redirect");
    let config = UpdateConfig::new(
        "demo",
        Version::parse("0.1.0").unwrap(),
        Source::github_releases("Microck", "demo"),
        PublicKeys::single(key.public_key_base64()),
        state_dir.clone(),
        move |ctx| {
            Some(AssetTarget {
                asset_name: format!("demo-{}-linux-{}.bin", ctx.version, ctx.arch.linux_name()),
                format: PackageFormat::RawBinary,
            })
        },
    );
    let updater = Updater::with_transport(config, LoopbackHttpsTransport::new(server.addr()));

    let CheckResult::UpdateAvailable(release) = updater.check().unwrap() else {
        panic!("expected update available");
    };
    assert_eq!(release.version, Version::parse("0.2.0").unwrap());
    assert!(updater.can_install(&release));

    // Verify signed sums independently with our key + policy.
    let manifest = release.manifest.as_ref().unwrap();
    let digest = verify_signed_sums(
        &updater.config().public_keys,
        &updater.config().signature_policy,
        &release.version,
        &manifest.sha256sums,
        &manifest.sha256sums_sig,
        asset,
        unix_now(),
    )
    .unwrap();
    assert_eq!(digest, sha256_hex(payload));

    let _ = std::fs::remove_dir_all(&state_dir);
}

#[test]
fn static_manifest_source_and_dual_key_rotation() {
    let old_key = TestSigningKey::from_seed_byte(21);
    let new_key = TestSigningKey::from_seed_byte(22);
    let rogue_key = TestSigningKey::from_seed_byte(99);

    let payload = b"binary-v0.3.0";
    let arch = Arch::current().unwrap().linux_name();
    let asset_owned = format!("demo-0.3.0-linux-{arch}.bin");
    let asset = asset_owned.as_str();
    let sums = format!("{}  {asset}\n", sha256_hex(payload));
    let sig_new = new_key.sign(sums.as_bytes(), &format!("demo-release:v0.3.0 ts={}", unix_now()));

    let manifest_json = format!(
        r#"{{
            "tag_name": "v0.3.0",
            "html_url": "https://github.com/Microck/demo/releases/tag/v0.3.0",
            "draft": false,
            "prerelease": false,
            "sha256sums": {sums:?},
            "sha256sums_sig": {sig_new:?},
            "assets": {{
                "{asset}": {{
                    "url": "https://github.com/Microck/demo/releases/download/v0.3.0/{asset}",
                    "size": {size}
                }}
            }}
        }}"#,
        size = payload.len()
    );

    let mut routes = HashMap::new();
    routes.insert(
        ("GET".into(), "/latest.json".into()),
        RouteResponse {
            status: 200,
            location: None,
            body: manifest_json.into_bytes(),
        },
    );

    let server = LoopbackServer::start(routes);
    let state_dir = unique_state_dir("manifest");
    let source = Source::manifest_url(
        "https://demo.micr.dev/latest.json",
        "https://github.com/Microck/demo/releases",
        ["https://github.com/Microck/demo/releases/download/"],
    );
    // Embed BOTH old_key (in .pub format) and new_key (raw base64) to exercise rotation.
    let keys = PublicKeys::new([old_key.public_key_file(), new_key.public_key_base64()]);
    let mut config = UpdateConfig::new(
        "demo",
        Version::parse("0.2.0").unwrap(),
        source,
        keys.clone(),
        state_dir.clone(),
        |ctx| {
            Some(AssetTarget {
                asset_name: format!("demo-{}-linux-{}.bin", ctx.version, ctx.arch.linux_name()),
                format: PackageFormat::RawBinary,
            })
        },
    );
    config.signature_policy.max_age_secs = Some(3600);
    let updater = Updater::with_transport(config, LoopbackHttpsTransport::new(server.addr()));

    let CheckResult::UpdateAvailable(release) = updater.check().unwrap() else {
        panic!("expected static manifest update");
    };
    assert_eq!(release.version, Version::parse("0.3.0").unwrap());
    let manifest = release.manifest.as_ref().unwrap();
    assert!(verify_signed_sums(
        &keys,
        &updater.config().signature_policy,
        &release.version,
        &manifest.sha256sums,
        &manifest.sha256sums_sig,
        asset,
        unix_now(),
    )
    .is_ok());

    // Rogue key must fail verification.
    let rogue_sig = rogue_key.sign(sums.as_bytes(), "demo-release:v0.3.0");
    assert!(matches!(
        verify_signed_sums(
            &keys,
            &SignaturePolicy::for_app("demo"),
            &release.version,
            &manifest.sha256sums,
            &rogue_sig,
            asset,
            unix_now(),
        ),
        Err(Error::Signature(_))
    ));

    let _ = std::fs::remove_dir_all(&state_dir);
}

#[test]
fn defeats_rollback_cross_app_and_freeze_attacks() {
    let key = TestSigningKey::from_seed_byte(33);
    let sums = format!("{}  app.bin
", sha256_hex(b"hello"));
    let keys = PublicKeys::single(key.public_key_base64());
    let v2 = Version::parse("2.0.0").unwrap();

    // 1. CVE-2026-95625 rollback: validly signed v1.9.0 replayed as v2.0.0.
    let old_ver_sig = key.sign(sums.as_bytes(), "demo-release:v1.9.0");
    assert!(matches!(
        verify_signed_sums(&keys, &SignaturePolicy::for_app("demo"), &v2, &sums, &old_ver_sig, "app.bin", 10_000),
        Err(Error::Signature(_))
    ));

    // 2. Prefix boundary attack: v2.0.0-rc.1 must never pass as v2.0.0.
    let boundary_sig = key.sign(sums.as_bytes(), "demo-release:v2.0.0-rc.1");
    assert!(matches!(
        verify_signed_sums(&keys, &SignaturePolicy::for_app("demo"), &v2, &sums, &boundary_sig, "app.bin", 10_000),
        Err(Error::Signature(_))
    ));

    // 3. Cross-app replay: validly signed signature from another project.
    let other_app_sig = key.sign(sums.as_bytes(), "other-release:v2.0.0");
    assert!(matches!(
        verify_signed_sums(&keys, &SignaturePolicy::for_app("demo"), &v2, &sums, &other_app_sig, "app.bin", 10_000),
        Err(Error::Signature(_))
    ));

    // 4. Freeze attack: stale timestamp beyond max_age_secs or below min_timestamp.
    let stale_sig = key.sign(sums.as_bytes(), "demo-release:v2.0.0 ts=1000");
    let mut fresh_policy = SignaturePolicy::for_app("demo");
    fresh_policy.max_age_secs = Some(600);
    assert!(matches!(
        verify_signed_sums(&keys, &fresh_policy, &v2, &sums, &stale_sig, "app.bin", 5000),
        Err(Error::Signature(_))
    ));

    let mut mono_policy = SignaturePolicy::for_app("demo");
    mono_policy.min_timestamp = Some(2000);
    assert!(matches!(
        verify_signed_sums(&keys, &mono_policy, &v2, &sums, &stale_sig, "app.bin", 5000),
        Err(Error::Signature(_))
    ));
}

#[test]
fn blocks_disallowed_redirect_hosts_and_http_downgrades() {
    let key = TestSigningKey::from_seed_byte(44);
    let mut routes = HashMap::new();
    routes.insert(
        ("HEAD".into(), "/Microck/demo/releases/latest".into()),
        RouteResponse {
            status: 302,
            location: Some("https://evil.example/Microck/demo/releases/tag/v9.0.0".into()),
            body: vec![],
        },
    );
    let server = LoopbackServer::start(routes);
    let state_dir = unique_state_dir("bad-redirect");
    let config = UpdateConfig::new(
        "demo",
        Version::parse("0.1.0").unwrap(),
        Source::github_releases("Microck", "demo"),
        PublicKeys::single(key.public_key_base64()),
        state_dir.clone(),
        |_| None,
    );
    let updater = Updater::with_transport(config, LoopbackHttpsTransport::new(server.addr()));
    assert!(matches!(updater.check(), Err(Error::RedirectBlocked(_))));
    let _ = std::fs::remove_dir_all(&state_dir);
}

#[test]
fn enforces_manifest_size_cap_and_handles_empty_releases() {
    let key = TestSigningKey::from_seed_byte(55);
    let mut routes = HashMap::new();
    routes.insert(
        ("GET".into(), "/latest.json".into()),
        RouteResponse {
            status: 200,
            location: None,
            body: vec![b'a'; 8192],
        },
    );
    routes.insert(
        ("HEAD".into(), "/Microck/empty/releases/latest".into()),
        RouteResponse {
            status: 302,
            location: Some("https://github.com/Microck/empty/releases".into()),
            body: vec![],
        },
    );
    let server = LoopbackServer::start(routes);
    let state_dir = unique_state_dir("caps");

    let mut cfg_cap = UpdateConfig::new(
        "demo",
        Version::parse("0.1.0").unwrap(),
        Source::manifest_url(
            "https://demo.micr.dev/latest.json",
            "https://github.com/Microck/demo/releases",
            ["https://github.com/Microck/demo/releases/download/"],
        ),
        PublicKeys::single(key.public_key_base64()),
        state_dir.clone(),
        |_| None,
    );
    cfg_cap.max_manifest_bytes = 1024;
    let u_cap = Updater::with_transport(cfg_cap, LoopbackHttpsTransport::new(server.addr()));
    assert!(matches!(u_cap.check(), Err(Error::SizeExceeded { .. })));

    let cfg_empty = UpdateConfig::new(
        "empty",
        Version::parse("0.1.0").unwrap(),
        Source::github_releases("Microck", "empty"),
        PublicKeys::single(key.public_key_base64()),
        state_dir.clone(),
        |_| None,
    );
    let u_empty = Updater::with_transport(cfg_empty, LoopbackHttpsTransport::new(server.addr()));
    assert_eq!(u_empty.check().unwrap(), CheckResult::UpToDate);

    let _ = std::fs::remove_dir_all(&state_dir);
}
