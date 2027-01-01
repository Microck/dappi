#![cfg(feature = "native-transport")]

mod common;

use std::collections::HashMap;
use std::time::Duration;

use common::{LoopbackServer, RouteResponse};
use dappi::{Error, HttpRequest, Method, NativeTransport, Transport};

#[test]
fn native_transport_streams_body_reads_head_location_and_enforces_size_cap() {
    let mut routes = HashMap::new();
    routes.insert(
        ("HEAD".into(), "/releases/latest".into()),
        RouteResponse {
            status: 302,
            location: Some("https://github.com/Microck/demo/releases/tag/v1.2.3".into()),
            body: vec![],
        },
    );
    routes.insert(
        ("GET".into(), "/payload.bin".into()),
        RouteResponse {
            status: 200,
            location: None,
            body: vec![0xAB; 128 * 1024],
        },
    );

    let server = LoopbackServer::start(routes);
    assert!(NativeTransport.is_available());

    // 1. HEAD 302 without following redirects.
    let head_url = format!("{}/releases/latest", server.base_http_url());
    let mut discard = std::io::sink();
    let head_resp = NativeTransport
        .execute_once(
            &HttpRequest {
                method: Method::Head,
                url: &head_url,
                user_agent: "dappi-test/0.1.0",
                timeout: Duration::from_secs(5),
                max_bytes: 0,
            },
            &mut discard,
        )
        .unwrap();
    assert_eq!(head_resp.status, 302);
    assert_eq!(
        head_resp.location.as_deref(),
        Some("https://github.com/Microck/demo/releases/tag/v1.2.3")
    );

    // 2. GET 200 streaming 128 KiB payload.
    let get_url = format!("{}/payload.bin", server.base_http_url());
    let mut body = Vec::new();
    let get_resp = NativeTransport
        .execute_once(
            &HttpRequest {
                method: Method::Get,
                url: &get_url,
                user_agent: "dappi-test/0.1.0",
                timeout: Duration::from_secs(5),
                max_bytes: 256 * 1024,
            },
            &mut body,
        )
        .unwrap();
    assert_eq!(get_resp.status, 200);
    assert_eq!(body.len(), 128 * 1024);
    assert!(body.iter().all(|&b| b == 0xAB));

    // 3. Hard byte cap aborts with SizeExceeded.
    let mut capped = Vec::new();
    let err = NativeTransport.execute_once(
        &HttpRequest {
            method: Method::Get,
            url: &get_url,
            user_agent: "dappi-test/0.1.0",
            timeout: Duration::from_secs(5),
            max_bytes: 1024,
        },
        &mut capped,
    );
    assert!(matches!(err, Err(Error::SizeExceeded { limit: 1024, .. })));
}
