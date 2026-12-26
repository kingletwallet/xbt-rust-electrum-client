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

use crate::api::ElectrumApi;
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
    let config = server_config(chain, key);
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    let handle = std::thread::spawn(move || answer_one(&listener, config));
    (addr, handle)
}

/// Like [`serve`], but for two connections in turn, each with its own certificates: a
/// server whose certificate changes between a client's first connection and its reconnect.
fn serve_twice(
    first: (&[&[u8]], &[u8]),
    second: (&[&[u8]], &[u8]),
) -> (String, JoinHandle<Vec<Result<String, String>>>) {
    let configs = [
        server_config(first.0, first.1),
        server_config(second.0, second.1),
    ];
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    let handle = std::thread::spawn(move || {
        configs
            .into_iter()
            .map(|config| answer_one(&listener, config))
            .collect()
    });
    (addr, handle)
}

fn server_config(chain: &[&[u8]], key: &[u8]) -> Arc<ServerConfig> {
    let provider = default_crypto_provider().unwrap();
    let signing_key = provider
        .key_provider
        .load_private_key(PrivateKeyDer::from_pem_slice(key).unwrap())
        .unwrap();
    let certified = CertifiedKey::new(chain.iter().map(|c| der(c)).collect(), signing_key);
    Arc::new(
        ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_cert_resolver(Arc::new(AnyKey(Arc::new(certified)))),
    )
}

/// Takes one connection, answers `server.version` if that is the first request, and
/// closes. Returns the first line, or the error that ended the connection.
fn answer_one(listener: &TcpListener, config: Arc<ServerConfig>) -> Result<String, String> {
    answer_one_after(listener, config, Duration::ZERO)
}

/// [`answer_one`], with `delay` between taking the connection and starting TLS: a server
/// that is there but slow, as over a slow mobile network.
fn answer_one_after(
    listener: &TcpListener,
    config: Arc<ServerConfig>,
    delay: Duration,
) -> Result<String, String> {
    let (tcp, _) = listener.accept().map_err(|e| e.to_string())?;
    std::thread::sleep(delay);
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

/// Resolves to the given addresses in order, with 127.0.0.1 as the name to verify, like a
/// host name with an IPv6 and an IPv4 address.
#[derive(Clone)]
struct Addresses(Vec<std::net::SocketAddr>);

impl std::net::ToSocketAddrs for Addresses {
    type Iter = std::vec::IntoIter<std::net::SocketAddr>;
    fn to_socket_addrs(&self) -> std::io::Result<Self::Iter> {
        Ok(self.0.clone().into_iter())
    }
}

impl crate::raw_client::ToSocketAddrsDomain for Addresses {
    fn domain(&self) -> Option<&str> {
        Some("127.0.0.1")
    }
}

/// Picks no certificate for any name.
#[derive(Debug)]
struct NoCertificate;

impl ResolvesServerCert for NoCertificate {
    fn resolve(&self, _: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        None
    }
}

/// Like StartOS on an IPv6 address for a service that listens on IPv4 only: the port is
/// open and answers TLS, but ends the handshake with an alert. Serves `connections`
/// connections; the thread returns how many it saw.
fn refuse_tls(connections: usize) -> (std::net::SocketAddr, JoinHandle<usize>) {
    let provider = default_crypto_provider().unwrap();
    let config = Arc::new(
        ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_cert_resolver(Arc::new(NoCertificate)),
    );
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = std::thread::spawn(move || {
        let mut seen = 0;
        for _ in 0..connections {
            let Ok((tcp, _)) = listener.accept() else {
                break;
            };
            seen += 1;
            tcp.set_read_timeout(TIMEOUT).unwrap();
            let mut stream = StreamOwned::new(ServerConnection::new(config.clone()).unwrap(), tcp);
            let _ = stream.flush();
            let mut byte = [0u8; 1];
            let _ = std::io::Read::read(&mut stream, &mut byte);
        }
        seen
    });
    (addr, handle)
}

#[test]
fn an_address_that_refuses_tls_moves_on_to_the_next() {
    let (refusing, refuser) = refuse_tls(1);
    let (good, server) = startos_like_server();
    let addresses = Addresses(vec![refusing, good.parse().unwrap()]);
    RawClient::new_ssl_pinned(
        addresses,
        true,
        Some(TlsPin::Fingerprint(&fingerprint(ROOT))),
        TIMEOUT,
        None,
    )
    .unwrap();
    assert_eq!(refuser.join().unwrap(), 1);
    assert!(server.join().unwrap().unwrap().contains("server.version"));
}

#[test]
fn a_rejected_certificate_does_not_move_on() {
    // A pin that fails on the first address must not be retried elsewhere: the error is
    // the pin's, and the second address is never contacted.
    let (attacker, _attacker) = serve(&[ATTACKER_LEAF, ATTACKER_ROOT], ATTACKER_LEAF_KEY);
    let untouched = TcpListener::bind("127.0.0.1:0").unwrap();
    untouched.set_nonblocking(true).unwrap();
    let addresses = Addresses(vec![
        attacker.parse().unwrap(),
        untouched.local_addr().unwrap(),
    ]);
    let err = RawClient::new_ssl_pinned(
        addresses,
        true,
        Some(TlsPin::Fingerprint(&fingerprint(ROOT))),
        TIMEOUT,
        None,
    )
    .unwrap_err();
    assert!(err.to_string().contains(FINGERPRINT_MISMATCH), "{err}");
    assert_eq!(
        untouched.accept().unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock
    );
}

#[test]
fn every_address_refusing_reports_each_attempt() {
    let (first, _a) = refuse_tls(1);
    let (second, _b) = refuse_tls(1);
    let err = RawClient::new_ssl_pinned(
        Addresses(vec![first, second]),
        true,
        Some(TlsPin::Fingerprint(&fingerprint(ROOT))),
        TIMEOUT,
        None,
    )
    .unwrap_err();
    match err {
        crate::Error::AllAttemptsErrored(errors) => assert_eq!(errors.len(), 2),
        e => panic!("unexpected error: {e}"),
    }
}

#[test]
fn one_address_refusing_reports_its_own_error() {
    let (only, _a) = refuse_tls(1);
    let err = RawClient::new_ssl_pinned(
        Addresses(vec![only]),
        true,
        Some(TlsPin::Fingerprint(&fingerprint(ROOT))),
        TIMEOUT,
        None,
    )
    .unwrap_err();
    assert!(
        matches!(err, crate::Error::IOError(_)),
        "unexpected error: {err}"
    );
}

#[test]
fn fetch_moves_on_from_an_address_that_refuses_tls() {
    // localhost resolves to ::1 and 127.0.0.1. Refuse on ::1 and serve on 127.0.0.1 at
    // the same port, whichever order the resolver gives.
    let (good, server) = startos_like_server();
    let port = good.rsplit(':').next().unwrap();
    let Ok(v6) = TcpListener::bind(format!("[::1]:{port}")) else {
        return; // no IPv6 loopback here
    };
    // Only meaningful when ::1 comes first: otherwise nothing is refused and the test
    // would pass without moving on. Say so instead of passing quietly.
    let first = std::net::ToSocketAddrs::to_socket_addrs(&format!("localhost:{port}"))
        .unwrap()
        .next();
    if !first.is_some_and(|a| a.is_ipv6()) {
        eprintln!("skipped: localhost does not resolve to ::1 first here");
        return;
    }
    let refuser = std::thread::spawn(move || {
        let (tcp, _) = v6.accept().unwrap();
        drop(tcp); // closes before any TLS: UnexpectedEof on the client
    });
    let config = ConfigBuilder::new().timeout(TIMEOUT).build();
    let certs = fetch_server_certificates(&format!("ssl://localhost:{port}"), &config).unwrap();
    assert_eq!(certs.chain.len(), 3);
    assert_eq!(server.join().unwrap(), Ok(String::new()));
    // ::1 was tried and refused before 127.0.0.1 answered.
    refuser.join().unwrap();
}

#[test]
fn a_certificate_change_on_reconnect_is_reported() {
    // The first connection is the real server. It closes after one answer, so the next
    // call reconnects, and there the certificate has changed. With retries left the
    // client gives up while reconnecting, and the list it returns must end with the pin's
    // error, not only the closed connection before it.
    let (addr, server) = serve_twice(
        (&[LEAF, INTERMEDIATE, ROOT], LEAF_KEY),
        (&[ATTACKER_LEAF, ATTACKER_ROOT], ATTACKER_LEAF_KEY),
    );
    let config = ConfigBuilder::new()
        .certificate_fingerprint(Some(fingerprint(ROOT)))
        .timeout(TIMEOUT)
        .retry(1)
        .build();
    let client = crate::Client::from_config(&format!("ssl://{addr}"), config).unwrap();
    let err = client.ping().unwrap_err();
    match &err {
        crate::Error::AllAttemptsErrored(errors) => {
            let last = errors.last().map(|e| e.to_string()).unwrap_or_default();
            assert!(last.contains(FINGERPRINT_MISMATCH), "{err:?}");
        }
        other => panic!("expected AllAttemptsErrored, got {other:?}"),
    }
    drop(client);
    server.join().unwrap();
}

/// Through a SOCKS5 proxy an IP address reaches the session as `TargetAddr::Ip`, which has
/// no domain. A pin must still work there, with the IP address as the server name, as it
/// does without a proxy. The stream is a direct connection standing in for the proxy's.
#[cfg(feature = "proxy")]
#[test]
fn pin_works_for_an_ip_address_behind_a_proxy() {
    use crate::socks::TargetAddr;
    let (addr, _server) = startos_like_server();
    let socket: std::net::SocketAddr = addr.parse().unwrap();
    let tcp = std::net::TcpStream::connect(socket).unwrap();
    tcp.set_read_timeout(TIMEOUT).unwrap();
    RawClient::new_ssl_from_stream_pinned(
        TargetAddr::Ip(socket),
        true,
        Some(TlsPin::Fingerprint(&fingerprint(ROOT))),
        tcp,
        None,
    )
    .unwrap();
}

/// The same with the wrong pin: an IP address must not loosen the check.
#[cfg(feature = "proxy")]
#[test]
fn wrong_pin_for_an_ip_address_behind_a_proxy_is_refused() {
    use crate::socks::TargetAddr;
    let (addr, _server) = serve(&[ATTACKER_LEAF, ATTACKER_ROOT], ATTACKER_LEAF_KEY);
    let socket: std::net::SocketAddr = addr.parse().unwrap();
    let tcp = std::net::TcpStream::connect(socket).unwrap();
    tcp.set_read_timeout(TIMEOUT).unwrap();
    let err = RawClient::new_ssl_from_stream_pinned(
        TargetAddr::Ip(socket),
        true,
        Some(TlsPin::Fingerprint(&fingerprint(ROOT))),
        tcp,
        None,
    )
    .unwrap_err();
    assert!(err.to_string().contains(FINGERPRINT_MISMATCH), "{err}");
}

/// A server that takes the connection but never answers the handshake must not hang the
/// caller when no timeout is set: fetching gives up after its own default.
#[test]
fn fetch_without_a_timeout_gives_up_on_a_silent_server() {
    let silent = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = silent.local_addr().unwrap();
    let holder = std::thread::spawn(move || {
        let held = silent.accept();
        std::thread::sleep(Duration::from_secs(10));
        drop(held);
    });
    let started = std::time::Instant::now();
    let result = fetch_server_certificates(&format!("ssl://{addr}"), &Default::default());
    assert!(result.is_err());
    assert!(
        started.elapsed() < Duration::from_secs(8),
        "{:?}",
        started.elapsed()
    );
    drop(holder);
}

/// A refusal on one address and a wrong certificate on the next end in the certificate's
/// error: moving on never hides a failed pin behind the refusal before it.
#[test]
fn a_refusal_then_a_wrong_certificate_reports_the_certificate() {
    let (refusing, refuser) = refuse_tls(1);
    let (attacker, _attacker) = serve(&[ATTACKER_LEAF, ATTACKER_ROOT], ATTACKER_LEAF_KEY);
    let addresses = Addresses(vec![refusing, attacker.parse().unwrap()]);
    let err = RawClient::new_ssl_pinned(
        addresses,
        true,
        Some(TlsPin::Fingerprint(&fingerprint(ROOT))),
        TIMEOUT,
        None,
    )
    .unwrap_err();
    assert!(err.to_string().contains(FINGERPRINT_MISMATCH), "{err}");
    assert_eq!(refuser.join().unwrap(), 1);
}

/// A server that is there but slow to start TLS is not passed over for the next address:
/// the handshake has the whole timeout, and only a refusal moves on.
#[test]
fn a_slow_first_address_is_not_skipped() {
    let config = server_config(&[LEAF, INTERMEDIATE, ROOT], LEAF_KEY);
    let slow = TcpListener::bind("127.0.0.1:0").unwrap();
    let slow_addr = slow.local_addr().unwrap();
    let server =
        std::thread::spawn(move || answer_one_after(&slow, config, Duration::from_millis(3500)));
    let (refusing, _refuser) = refuse_tls(1);
    RawClient::new_ssl_pinned(
        Addresses(vec![slow_addr, refusing]),
        true,
        Some(TlsPin::Fingerprint(&fingerprint(ROOT))),
        TIMEOUT,
        None,
    )
    .unwrap();
    assert!(server.join().unwrap().unwrap().contains("server.version"));
}

/// Something other than TLS on an address, such as a web server, is the wrong service
/// there, like the StartOS case: move on to the next address.
#[test]
fn an_address_that_answers_without_tls_moves_on() {
    let plain = TcpListener::bind("127.0.0.1:0").unwrap();
    let plain_addr = plain.local_addr().unwrap();
    std::thread::spawn(move || {
        if let Ok((mut tcp, _)) = plain.accept() {
            let _ = tcp.write_all(b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n");
            let _ = tcp.flush();
            std::thread::sleep(Duration::from_secs(3));
        }
    });
    let (good, server) = startos_like_server();
    RawClient::new_ssl_pinned(
        Addresses(vec![plain_addr, good.parse().unwrap()]),
        true,
        Some(TlsPin::Fingerprint(&fingerprint(ROOT))),
        TIMEOUT,
        None,
    )
    .unwrap();
    assert!(server.join().unwrap().unwrap().contains("server.version"));
}

// Review of d852bee (26 Dec).

/// An IP address reached through a SOCKS5 proxy has no domain, but validating it against
/// the webpki roots needs only a server name, as it does without a proxy: the error is
/// the certificate's, not a missing domain.
#[cfg(feature = "proxy")]
#[test]
fn validation_without_a_pin_works_for_an_ip_address_behind_a_proxy() {
    use crate::socks::TargetAddr;
    let (addr, _server) = startos_like_server();
    let socket: std::net::SocketAddr = addr.parse().unwrap();
    let tcp = std::net::TcpStream::connect(socket).unwrap();
    tcp.set_read_timeout(TIMEOUT).unwrap();
    let err = RawClient::new_ssl_from_stream_pinned(TargetAddr::Ip(socket), true, None, tcp, None)
        .unwrap_err();
    assert!(!matches!(err, crate::Error::MissingDomain), "{err:?}");
}

/// An IPv6 literal in brackets is the address, not "[".
#[test]
fn an_ipv6_literal_is_its_own_server_name() {
    use crate::raw_client::ToSocketAddrsDomain;
    use rustls::pki_types::ServerName;
    let addr = "[2001:db8::1]:50002";
    assert_eq!(addr.domain(), Some("2001:db8::1"));
    assert!(matches!(addr.server_name(), Some(ServerName::IpAddress(_))));
    assert_eq!("example.com:50002".domain(), Some("example.com"));
    assert_eq!("127.0.0.1:50002".domain(), Some("127.0.0.1"));
}

/// The same IPv6 literal connects, where this machine has an IPv6 loopback.
#[test]
fn an_ipv6_literal_connects() {
    let Ok(listener) = TcpListener::bind("[::1]:0") else {
        eprintln!("skipped: no IPv6 loopback here");
        return;
    };
    let port = listener.local_addr().unwrap().port();
    let config = server_config(&[SELF_SIGNED], SELF_SIGNED_KEY);
    let server = std::thread::spawn(move || answer_one(&listener, config));
    connect_pinned(&format!("[::1]:{port}"), &fingerprint(SELF_SIGNED)).unwrap();
    assert!(server.join().unwrap().unwrap().contains("server.version"));
}

/// Without a timeout, one address whose TCP connect fails reports that error, as
/// `TcpStream::connect` does and the client did before the addresses were tried in turn.
#[test]
fn without_a_timeout_one_closed_address_reports_its_own_error() {
    let closed = TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap();
    let err = RawClient::new_ssl_pinned(
        Addresses(vec![closed]),
        true,
        Some(TlsPin::Fingerprint(&fingerprint(ROOT))),
        None,
        None,
    )
    .unwrap_err();
    assert!(matches!(err, crate::Error::IOError(_)), "{err:?}");
}

/// A name that resolves to no address says so.
#[test]
fn no_address_says_it_could_not_resolve() {
    for timeout in [None, TIMEOUT] {
        let err = RawClient::new_ssl_pinned(
            Addresses(vec![]),
            true,
            Some(TlsPin::Fingerprint(&fingerprint(ROOT))),
            timeout,
            None,
        )
        .unwrap_err();
        assert!(err.to_string().contains("resolve"), "{err:?}");
    }
}

/// An address that takes the connection and then says nothing, such as an IPv6 route that
/// goes nowhere, is given up after the timeout, and the next address is tried.
#[test]
fn a_silent_address_moves_on_after_the_timeout() {
    let silent = TcpListener::bind("127.0.0.1:0").unwrap();
    let silent_addr = silent.local_addr().unwrap();
    let holder = std::thread::spawn(move || {
        let held = silent.accept();
        std::thread::sleep(Duration::from_secs(6));
        drop(held);
    });
    let (good, server) = startos_like_server();
    RawClient::new_ssl_pinned(
        Addresses(vec![silent_addr, good.parse().unwrap()]),
        true,
        Some(TlsPin::Fingerprint(&fingerprint(ROOT))),
        Some(Duration::from_secs(1)),
        None,
    )
    .unwrap();
    assert!(server.join().unwrap().unwrap().contains("server.version"));
    drop(holder);
}

/// A server that sends its handshake a byte at a time, each in time for the read timeout,
/// cannot keep the fetch going past its timeout.
#[test]
fn fetch_gives_up_on_a_trickling_server_at_its_timeout() {
    let trickler = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = trickler.local_addr().unwrap();
    std::thread::spawn(move || {
        let Ok((mut tcp, _)) = trickler.accept() else {
            return;
        };
        // A TLS 1.2 handshake record of 16 kB, the length a server hello and chain may have.
        if tcp.write_all(&[0x16, 0x03, 0x03, 0x40, 0x00]).is_err() {
            return;
        }
        for _ in 0..200 {
            std::thread::sleep(Duration::from_millis(200));
            if tcp.write_all(&[0x02]).is_err() {
                return;
            }
        }
    });
    let (tx, rx) = std::sync::mpsc::channel();
    let started = std::time::Instant::now();
    std::thread::spawn(move || {
        let config = ConfigBuilder::new()
            .timeout(Some(Duration::from_secs(1)))
            .build();
        let _ = tx.send(fetch_server_certificates(&format!("ssl://{addr}"), &config).is_err());
    });
    let failed = rx.recv_timeout(Duration::from_secs(6));
    assert_eq!(
        failed,
        Ok(true),
        "still fetching after {:?}",
        started.elapsed()
    );
    assert!(
        started.elapsed() < Duration::from_secs(3),
        "{:?}",
        started.elapsed()
    );
}
