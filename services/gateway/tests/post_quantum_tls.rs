//! The gateway's outbound TLS clients must send an X25519MLKEM768 key share
//! in their first `ClientHello`. A server that accepts only that group then
//! completes a full handshake without a `HelloRetryRequest`, which needs the
//! rustls `prefer-post-quantum` feature. The tests install no process-wide
//! rustls provider, so the clients use the one the gateway's features select.

use std::{
    io::{Read as _, Write as _},
    net::{SocketAddr, TcpListener},
    sync::Arc,
    thread::JoinHandle,
    time::Duration,
};

use confidential_gateway::{
    ApiKeyVerifier, KeyCheck,
    cloud_keys::{self, CloudKeys},
    metrics::GatewayMetrics,
    reporter::ReporterKey,
    usage_client::{self, SendError, UsageClient},
};
use rcgen::CertifiedKey;
use rustls::{
    HandshakeKind, NamedGroup, ServerConfig, ServerConnection,
    crypto::{CryptoProvider, aws_lc_rs},
    pki_types::PrivatePkcs8KeyDer,
};

type Handshake = (Option<HandshakeKind>, Option<NamedGroup>);

/// Accepts one TLS 1.3 connection with only X25519MLKEM768 and reports how
/// the handshake went. A completed handshake gets a 418 response.
fn serve_once(certified: &CertifiedKey<rcgen::KeyPair>) -> (SocketAddr, JoinHandle<Handshake>) {
    let hybrid_only = CryptoProvider {
        kx_groups: vec![aws_lc_rs::kx_group::X25519MLKEM768],
        ..aws_lc_rs::default_provider()
    };
    let config = ServerConfig::builder_with_provider(Arc::new(hybrid_only))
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

#[tokio::test]
async fn the_cloud_key_client_offers_x25519mlkem768_first() -> Result<(), Box<dyn std::error::Error>>
{
    let certified = rcgen::generate_simple_self_signed(vec!["cloud.test".to_owned()])?;
    let (address, server) = serve_once(&certified);
    let keys = CloudKeys::new(
        &cloud_keys::Config {
            tls_ca_pem: Some(certified.cert.pem()),
            connect_address: Some(address.ip()),
            ..cloud_keys::Config::new(format!("https://cloud.test:{}", address.port()))
        },
        Arc::new(GatewayMetrics::new("test")),
    )?;
    // The 418 after a full handshake is the only failure.
    let key = format!("ci_{}", "a".repeat(43));
    assert!(matches!(keys.check(&key).await, KeyCheck::Unavailable));
    assert_eq!(handshake(server), HYBRID_FIRST);
    Ok(())
}

#[tokio::test]
async fn the_usage_client_offers_x25519mlkem768_first() -> Result<(), Box<dyn std::error::Error>> {
    let certified = rcgen::generate_simple_self_signed(vec!["usage.test".to_owned()])?;
    let (address, server) = serve_once(&certified);
    let reporter = ReporterKey::from_secret(&[7; 32])?;
    let client = UsageClient::new(&usage_client::Config {
        origin: format!("https://usage.test:{}", address.port()),
        identity_pem: reporter.identity_pem().to_owned(),
        tls_ca_pem: Some(certified.cert.pem()),
        connect_address: Some(address.ip()),
    })?;
    // "http_status" means the TLS handshake passed and the 418 was the only failure.
    assert_eq!(
        client.report(&[]).await.err(),
        Some(SendError::Retry("http_status"))
    );
    assert_eq!(handshake(server), HYBRID_FIRST);
    Ok(())
}

#[tokio::test]
async fn the_inference_client_offers_x25519mlkem768_first() -> Result<(), Box<dyn std::error::Error>>
{
    let certified = rcgen::generate_simple_self_signed(vec!["127.0.0.1".to_owned()])?;
    let (address, server) = serve_once(&certified);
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

/// Accepts one TLS 1.3 connection that offers both `h2` and `http/1.1` in
/// ALPN and reports the protocol it negotiated with the client.
fn serve_once_with_alpn(
    certified: &CertifiedKey<rcgen::KeyPair>,
) -> (SocketAddr, JoinHandle<Option<Vec<u8>>>) {
    let hybrid_only = CryptoProvider {
        kx_groups: vec![aws_lc_rs::kx_group::X25519MLKEM768],
        ..aws_lc_rs::default_provider()
    };
    let mut config = ServerConfig::builder_with_provider(Arc::new(hybrid_only))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .and_then(|builder| {
            builder.with_no_client_auth().with_single_cert(
                vec![certified.cert.der().clone()],
                PrivatePkcs8KeyDer::from(certified.signing_key.serialize_der()).into(),
            )
        })
        .unwrap_or_else(|error| panic!("server config: {error}"));
    config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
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
        // ALPN is settled in the server's first flight, before the client
        // rejects the untrusted certificate and ends the handshake.
        while tls.is_handshaking() && tls.complete_io(&mut tcp).is_ok() {}
        tls.alpn_protocol().map(<[u8]>::to_vec)
    });
    (address, server)
}

#[tokio::test]
async fn the_inference_client_offers_h2_in_alpn_for_https() -> Result<(), Box<dyn std::error::Error>>
{
    let certified = rcgen::generate_simple_self_signed(vec!["127.0.0.1".to_owned()])?;
    let (address, server) = serve_once_with_alpn(&certified);
    let client =
        confidential_gateway::inference_client(Duration::from_secs(5), "https://router.invalid")?;
    // The client rejects the test certificate, but ALPN is negotiated first.
    let _ = client.get(format!("https://{address}/")).send().await;
    let negotiated = server
        .join()
        .unwrap_or_else(|_| panic!("the test server panicked"));
    assert_eq!(negotiated.as_deref(), Some(b"h2".as_slice()));
    Ok(())
}
