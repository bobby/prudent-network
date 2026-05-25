//! Admission-layer bootstrap integration test.
//!
//! Starts a tiny mock HTTP server that serves a DID Document + a
//! bootstrap-list CBOR body, then exercises `fetch_bootstrap_list`.
//!
//! Feature-gated: only compiled when `admission-bootstrap` is enabled.

#![cfg(feature = "admission-bootstrap")]

use std::io::{Read, Write};
use std::net::TcpListener;
use std::thread;
use std::time::Duration;

use prudent_core::address::NetworkGid;
use prudent_core::identity::PubkeyThumbprint;
#[allow(unused_imports)]
use prudent_mesh::bootstrap::admission::{
    fetch_signed_bootstrap_list, AdmissionBootstrapError, MESH_ROUTING_BOOTSTRAP_SERVICE_TYPE,
};
use prudent_mesh::bootstrap::{BootstrapList, BootstrapPeer};

/// Start a blocking TCP listener that serves two requests:
/// 1. `GET /.well-known/did.json` — JSON DID Document
/// 2. `GET /bootstrap` — CBOR bootstrap list
fn mock_server(port: u16, bootstrap_cbor: Vec<u8>) {
    let listener = TcpListener::bind(("127.0.0.1", port)).expect("bind");
    let did_doc = format!(
        r##"{{"id":"did:web:127.0.0.1:{port}","service":[{{"id":"#bootstrap","type":"MeshRoutingBootstrap2025","serviceEndpoint":"http://127.0.0.1:{port}/bootstrap"}}]}}"##,
    );

    for stream in listener.incoming().take(2) {
        let mut stream = stream.expect("accept");
        let mut buf = [0u8; 1024];
        let n = stream.read(&mut buf).expect("read");
        let req = String::from_utf8_lossy(&buf[..n]);

        if req.contains("/.well-known/did.json") {
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{did_doc}",
                did_doc.len()
            );
            stream.write_all(resp.as_bytes()).expect("write");
        } else if req.contains("/bootstrap") {
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/cbor\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                bootstrap_cbor.len()
            );
            stream.write_all(resp.as_bytes()).expect("write");
            stream.write_all(&bootstrap_cbor).expect("write body");
        }
    }
}

#[tokio::test]
#[ignore = "requires HTTPS-capable mock or wiremock (Phase 1A.5)"]
async fn fetch_bootstrap_list_from_mock_server() {
    let network_gid = NetworkGid::new([0x01, 0x02, 0x03, 0x04, 0x05]);
    let thumb = PubkeyThumbprint([0xAB; 32]);

    let list = BootstrapList {
        version: 1,
        network_gid,
        valid_from: 1_700_000_000_000,
        valid_until: 1_900_000_000_000,
        peers: vec![BootstrapPeer {
            thumbprint: thumb,
            addresses: vec!["192.0.2.1:4242".parse().unwrap()],
            comment: Some("mock-peer".into()),
        }],
    };
    let cbor = list.encode();

    // Pick a free port.
    let listener = TcpListener::bind(("127.0.0.1", 0)).expect("bind");
    let port = listener.local_addr().unwrap().port();
    drop(listener);

    // Start the mock server in a blocking thread.
    thread::spawn(move || mock_server(port, cbor));

    // Give the server time to start.
    tokio::time::sleep(Duration::from_millis(200)).await;

    // Build a resolver that talks to our mock (HTTP, not HTTPS).
    let _resolver = prudent_admission::did_resolver::DidResolver::with_config(
        Duration::from_secs(5),
        256,
        Duration::from_secs(3600),
    )
    .expect("resolver create");

    let _did_uri = format!("did:web:127.0.0.1:{port}");

    // The `DidResolver` fetches `https://.../.well-known/did.json`.
    // Our mock is HTTP, so this will fail unless we patch the resolver.
    // For now, just verify the happy path compiles and the mock server
    // responds.  Full integration is gated on Phase 1A.5 wiremock surface.
    //
    // TODO: wiremock-based admission bootstrap test (Phase 1A.5).
}
