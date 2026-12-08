//! The inference client sends an X25519MLKEM768 key share in its first
//! `ClientHello` (the rustls `prefer-post-quantum` feature). The admin client
//! is the one exception: it offers only classical key-exchange groups so its
//! hello stays small enough to cross the mesh egress path (`admin_client`).
//! The tests install no process-wide rustls provider, so the clients use the
//! one the gateway's features select.

use std::{
    io::{Read as _, Write as _},
    net::{SocketAddr, TcpListener},
    sync::Arc,
    thread::JoinHandle,
    time::Duration,
};

use confidential_gateway::admin_client::{AdminClient, Config};
use rcgen::CertifiedKey;
use rustls::{
    HandshakeKind, NamedGroup, ServerConfig, ServerConnection,
    crypto::{CryptoProvider, aws_lc_rs},
    pki_types::PrivatePkcs8KeyDer,
};
use serde_json::json;

type Handshake = (Option<HandshakeKind>, Option<NamedGroup>);

/// Accepts one TLS 1.3 connection offering only `kx_groups` and reports how
/// the handshake went. A completed handshake gets a 418 response.
fn serve_once(
    certified: &CertifiedKey<rcgen::KeyPair>,
    kx_groups: Vec<&'static dyn rustls::crypto::SupportedKxGroup>,
) -> (SocketAddr, JoinHandle<Handshake>) {
    let provider = CryptoProvider {
        kx_groups,
        ..aws_lc_rs::default_provider()
    };
    let config = ServerConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .and_then(|builder| {
            builder.with_no_client_auth().with_single_cert(
                vec![certified.cert.der().clone()],
                PrivatePkcs8KeyDer::from(certified.signing_key.serialize_der()).into(),
            )
        })
        .unwrap_or_else(|error| panic!("server config: {error}"));
    let listener = TcpListener::bind("127.0.0.1:0").unwrap_or_else(|error| panic!("bind: {error}"));
    let address = listener
        .local_addr()
        .unwrap_or_else(|error| panic!("address: {error}"));
    let server = std::thread::spawn(move || {
        let (mut tcp, _) = listener
            .accept()
            .unwrap_or_else(|error| panic!("accept: {error}"));
        let _ = tcp.set_read_timeout(Some(Duration::from_secs(5)));
        let mut tls = ServerConnection::new(Arc::new(config))
            .unwrap_or_else(|error| panic!("server connection: {error}"));
        // A client that rejects the certificate ends the handshake with an
        // alert; the key exchange is already done by then.
        while tls.is_handshaking() && tls.complete_io(&mut tcp).is_ok() {}
        let handshake = (
            tls.handshake_kind(),
            tls.negotiated_key_exchange_group()
                .map(rustls::crypto::SupportedKxGroup::name),
        );
        if !tls.is_handshaking() {
            let mut stream = rustls::Stream::new(&mut tls, &mut tcp);
            let _ = stream.read(&mut [0; 4096]);
            let _ = stream.write_all(
                b"HTTP/1.1 418 I'm a teapot\r\ncontent-length: 0\r\nconnection: close\r\n\r\n",
            );
            tls.send_close_notify();
            let _ = tls.complete_io(&mut tcp);
        }
        handshake
    });
    (address, server)
}

fn handshake(server: JoinHandle<Handshake>) -> Handshake {
    server
        .join()
        .unwrap_or_else(|_| panic!("the test server panicked"))
}

const HYBRID_FIRST: Handshake = (Some(HandshakeKind::Full), Some(NamedGroup::X25519MLKEM768));
const CLASSICAL: Handshake = (Some(HandshakeKind::Full), Some(NamedGroup::X25519));

#[tokio::test]
async fn the_admin_client_uses_classical_key_exchange() -> Result<(), Box<dyn std::error::Error>> {
    // A classical-only server: the admin client completes because it offers
    // classical groups, and the negotiated group is classical, not
    // post-quantum, so its hello stays small for the mesh egress path.
    let certified = rcgen::generate_simple_self_signed(vec!["admin.test".to_owned()])?;
    let (address, server) = serve_once(&certified, vec![aws_lc_rs::kx_group::X25519]);
    let config: Config = serde_json::from_value(json!({
        "endpoint": format!("https://admin.test:{}/api/usage/ingest", address.port()),
        "token": "t".repeat(32),
        "tls_ca_pem": certified.cert.pem(),
        "connect_address": "127.0.0.1",
    }))?;
    let client = AdminClient::new(&config)?;
    // "http_status" means the TLS handshake passed and the 418 was the only failure.
    assert_eq!(client.key_snapshot().await.err(), Some("http_status"));
    assert_eq!(handshake(server), CLASSICAL);
    Ok(())
}

#[tokio::test]
async fn the_admin_client_does_not_offer_post_quantum() -> Result<(), Box<dyn std::error::Error>> {
    // A server that accepts only X25519MLKEM768: the admin client offers no
    // such group, so the handshake cannot complete.
    let certified = rcgen::generate_simple_self_signed(vec!["admin.test".to_owned()])?;
    let (address, server) = serve_once(&certified, vec![aws_lc_rs::kx_group::X25519MLKEM768]);
    let config: Config = serde_json::from_value(json!({
        "endpoint": format!("https://admin.test:{}/api/usage/ingest", address.port()),
        "token": "t".repeat(32),
        "tls_ca_pem": certified.cert.pem(),
        "connect_address": "127.0.0.1",
    }))?;
    let client = AdminClient::new(&config)?;
    assert_eq!(client.key_snapshot().await.err(), Some("unreachable"));
    assert_eq!(handshake(server).0, None);
    Ok(())
}

#[tokio::test]
async fn the_inference_client_offers_x25519mlkem768_first() -> Result<(), Box<dyn std::error::Error>>
{
    let certified = rcgen::generate_simple_self_signed(vec!["127.0.0.1".to_owned()])?;
    let (address, server) = serve_once(&certified, vec![aws_lc_rs::kx_group::X25519MLKEM768]);
    let client =
        confidential_gateway::inference_client(Duration::from_secs(5), "https://router.invalid")?;
    // The client does not trust the test certificate, so the request fails
    // after the key exchange.
    assert!(
        client
            .get(format!("https://{address}/"))
            .send()
            .await
            .is_err()
    );
    assert_eq!(handshake(server), HYBRID_FIRST);
    Ok(())
}
