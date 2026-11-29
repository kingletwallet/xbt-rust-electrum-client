// SPDX-License-Identifier: MIT OR Apache-2.0

//! Tests for `certificate_fingerprint` pinning and `fetch_server_certificates` against a
//! local TLS server on 127.0.0.1, with the certificates in `src/test_certs` (see `gen.sh`).

use std::io::{BufRead, BufReader, Write};
use std::net::TcpListener;
use std::sync::Arc;
use std::thread::JoinHandle;
use std::time::Duration;

use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::server::{ClientHello, ResolvesServerCert};
use rustls::sign::CertifiedKey;
use rustls::{ServerConfig, ServerConnection, StreamOwned};

use crate::raw_client::{default_crypto_provider, RawClient};
use crate::{
    certificate_fingerprint, fetch_server_certificates, ClientType, ConfigBuilder, TlsPin,
    FINGERPRINT_MISMATCH,
};

const ROOT: &[u8] = include_bytes!("test_certs/root.pem");
const INTERMEDIATE: &[u8] = include_bytes!("test_certs/intermediate.pem");
const LEAF: &[u8] = include_bytes!("test_certs/leaf.pem");
const LEAF_KEY: &[u8] = include_bytes!("test_certs/leaf.key");
const OTHER_NAME: &[u8] = include_bytes!("test_certs/other-name.pem");
const OTHER_NAME_KEY: &[u8] = include_bytes!("test_certs/other-name.key");
const ATTACKER_ROOT: &[u8] = include_bytes!("test_certs/attacker-root.pem");
const ATTACKER_LEAF: &[u8] = include_bytes!("test_certs/attacker-leaf.pem");
const ATTACKER_LEAF_KEY: &[u8] = include_bytes!("test_certs/attacker-leaf.key");
const SELF_SIGNED: &[u8] = include_bytes!("test_certs/self-signed.pem");
const SELF_SIGNED_KEY: &[u8] = include_bytes!("test_certs/self-signed.key");

const TIMEOUT: Option<Duration> = Some(Duration::from_secs(5));

fn der(pem: &[u8]) -> CertificateDer<'static> {
    CertificateDer::from_pem_slice(pem).unwrap()
}

fn fingerprint(pem: &[u8]) -> [u8; 32] {
    certificate_fingerprint(&der(pem))
}

/// Serves `chain` with `key` without checking that they belong together, so a test can
/// present a certificate whose private key it does not have.
#[derive(Debug)]
struct AnyKey(Arc<CertifiedKey>);

impl ResolvesServerCert for AnyKey {
    fn resolve(&self, _: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        Some(self.0.clone())
    }
}

/// A one-connection Electrum server on 127.0.0.1. The thread returns the first line the
/// client sent ("" if it sent nothing), or the error that ended the connection.
fn serve(chain: &[&[u8]], key: &[u8]) -> (String, JoinHandle<Result<String, String>>) {
    let provider = default_crypto_provider().unwrap();
    let signing_key = provider
        .key_provider
        .load_private_key(PrivateKeyDer::from_pem_slice(key).unwrap())
        .unwrap();
    let certified = CertifiedKey::new(chain.iter().map(|c| der(c)).collect(), signing_key);
    let config = Arc::new(
        ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_cert_resolver(Arc::new(AnyKey(Arc::new(certified)))),
    );

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    let handle = std::thread::spawn(move || {
        let (tcp, _) = listener.accept().map_err(|e| e.to_string())?;
        tcp.set_read_timeout(TIMEOUT).unwrap();
        let conn = ServerConnection::new(config).unwrap();
        let mut reader = BufReader::new(StreamOwned::new(conn, tcp));
        let mut line = String::new();
        reader.read_line(&mut line).map_err(|e| e.to_string())?;
        if let Ok(req) = serde_json::from_str::<serde_json::Value>(&line) {
            if req["method"] == "server.version" {
                let resp = serde_json::json!({
                    "jsonrpc": "2.0",
                    "id": req["id"],
                    "result": ["TestServer", "1.4"],
                });
                writeln!(reader.get_mut(), "{resp}").map_err(|e| e.to_string())?;
                reader.get_mut().flush().map_err(|e| e.to_string())?;
            }
        }
        Ok(line)
    });
    (addr, handle)
}

fn connect_pinned(addr: &str, pin: &[u8; 32]) -> Result<(), crate::Error> {
    RawClient::new_ssl_pinned(addr, true, Some(TlsPin::Fingerprint(pin)), TIMEOUT, None).map(|_| ())
}

fn startos_like_server() -> (String, JoinHandle<Result<String, String>>) {
    serve(&[LEAF, INTERMEDIATE, ROOT], LEAF_KEY)
}

#[test]
fn pin_on_root_ca_in_the_chain_is_accepted() {
    let (addr, server) = startos_like_server();
    connect_pinned(&addr, &fingerprint(ROOT)).unwrap();
    assert!(server.join().unwrap().unwrap().contains("server.version"));
}

#[test]
fn pin_on_intermediate_ca_is_accepted() {
    let (addr, _server) = startos_like_server();
    connect_pinned(&addr, &fingerprint(INTERMEDIATE)).unwrap();
}

#[test]
fn pin_on_ca_issued_leaf_is_accepted() {
    let (addr, _server) = startos_like_server();
    connect_pinned(&addr, &fingerprint(LEAF)).unwrap();
}

#[test]
fn pin_on_self_signed_leaf_is_accepted_without_name_check() {
    // Like myNode: self-signed, no subjectAltName for 127.0.0.1.
    let (addr, _server) = serve(&[SELF_SIGNED], SELF_SIGNED_KEY);
    connect_pinned(&addr, &fingerprint(SELF_SIGNED)).unwrap();
}

#[test]
fn pin_through_config_and_client_type() {
    let (addr, _server) = startos_like_server();
    let config = ConfigBuilder::new()
        .certificate_fingerprint(Some(fingerprint(ROOT)))
        .timeout(TIMEOUT)
        .build();
    assert!(matches!(
        ClientType::from_config(&format!("ssl://{addr}"), &config),
        Ok(ClientType::SSL(_))
    ));
}

#[test]
fn attacker_root_with_the_same_subject_is_refused() {
    let (addr, server) = serve(&[ATTACKER_LEAF, ATTACKER_ROOT], ATTACKER_LEAF_KEY);
    let err = connect_pinned(&addr, &fingerprint(ROOT)).unwrap_err();
    assert!(err.to_string().contains(FINGERPRINT_MISMATCH), "{err}");
    // Nothing reached the server in plaintext.
    assert!(server.join().unwrap().is_err());
}

#[test]
fn attacker_sending_the_real_root_in_its_chain_is_refused() {
    // The pinned root is in the chain, but the leaf is not signed by it.
    let (addr, _server) = serve(&[ATTACKER_LEAF, ROOT], ATTACKER_LEAF_KEY);
    let err = connect_pinned(&addr, &fingerprint(ROOT)).unwrap_err();
    assert!(!err.to_string().contains(FINGERPRINT_MISMATCH), "{err}");
}

#[test]
fn attacker_presenting_the_real_root_as_its_own_certificate_is_refused() {
    // The pin matches the end-entity position, so only the handshake signature stops this:
    // the attacker cannot sign with the root's key.
    let (addr, _server) = serve(&[ROOT], ATTACKER_LEAF_KEY);
    let err = connect_pinned(&addr, &fingerprint(ROOT)).unwrap_err();
    assert!(!err.to_string().contains(FINGERPRINT_MISMATCH), "{err}");
}

#[test]
fn pin_on_root_still_checks_the_host_name() {
    let (addr, _server) = serve(&[OTHER_NAME, INTERMEDIATE, ROOT], OTHER_NAME_KEY);
    connect_pinned(&addr, &fingerprint(ROOT)).unwrap_err();
}

#[test]
fn pin_on_root_that_the_server_does_not_send_is_refused() {
    let (addr, _server) = serve(&[LEAF, INTERMEDIATE], LEAF_KEY);
    let err = connect_pinned(&addr, &fingerprint(ROOT)).unwrap_err();
    assert!(err.to_string().contains(FINGERPRINT_MISMATCH), "{err}");
}

#[test]
fn ca_certificate_and_fingerprint_together_are_rejected_before_connecting() {
    let config = ConfigBuilder::new()
        .ca_certificate(Some(ROOT.to_vec()))
        .certificate_fingerprint(Some(fingerprint(ROOT)))
        .build();
    match ClientType::from_config("ssl://127.0.0.1:1", &config) {
        Err(crate::Error::Message(msg)) => assert!(msg.contains("not both"), "{msg}"),
        Err(e) => panic!("unexpected error: {e}"),
        Ok(_) => panic!("accepted two pins"),
    }
}

#[test]
fn fingerprint_with_tcp_url_is_rejected_before_connecting() {
    let config = ConfigBuilder::new()
        .certificate_fingerprint(Some(fingerprint(ROOT)))
        .build();
    match ClientType::from_config("tcp://127.0.0.1:1", &config) {
        Err(crate::Error::Message(msg)) => assert!(msg.contains("not ssl://"), "{msg}"),
        Err(e) => panic!("unexpected error: {e}"),
        Ok(_) => panic!("a pin must not allow a plaintext connection"),
    }
}

#[test]
fn fetch_returns_the_chain_without_sending_a_request() {
    let (addr, server) = startos_like_server();
    let config = ConfigBuilder::new().timeout(TIMEOUT).build();
    let certs = fetch_server_certificates(&format!("ssl://{addr}"), &config).unwrap();

    let fingerprints: Vec<_> = certs
        .chain
        .iter()
        .map(|c| certificate_fingerprint(c))
        .collect();
    assert_eq!(
        fingerprints,
        [
            fingerprint(LEAF),
            fingerprint(INTERMEDIATE),
            fingerprint(ROOT)
        ]
    );
    assert!(!certs.publicly_trusted);
    assert_eq!(server.join().unwrap(), Ok(String::new()));
}

#[test]
fn fetch_then_pin_on_the_last_certificate_connects() {
    // The app's flow: fetch, show the top of the chain, connect pinned to it.
    let (addr, _server) = startos_like_server();
    let certs = fetch_server_certificates(&format!("ssl://{addr}"), &Default::default()).unwrap();
    let (addr, _server) = startos_like_server();
    connect_pinned(&addr, &certificate_fingerprint(certs.chain.last().unwrap())).unwrap();
}

#[test]
fn fetch_needs_an_ssl_url() {
    let err = fetch_server_certificates("tcp://127.0.0.1:1", &Default::default()).unwrap_err();
    assert!(err.to_string().contains("ssl://"), "{err}");
}
