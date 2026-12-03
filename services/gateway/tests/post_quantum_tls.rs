//! The gateway's outbound TLS must negotiate a post-quantum key exchange.
//! This test installs no process-wide rustls provider, so it uses the
//! provider the gateway's own dependency features select.

use std::sync::Arc;

use axum::{Router, http::StatusCode, routing::get};
use axum_server::tls_rustls::RustlsConfig;
use confidential_gateway::admin_client::{AdminClient, Config};
use rustls::{
    ServerConfig,
    crypto::{CryptoProvider, aws_lc_rs},
    pki_types::PrivatePkcs8KeyDer,
};
use serde_json::json;

#[tokio::test]
async fn the_admin_client_connects_to_a_server_that_accepts_only_x25519mlkem768()
-> Result<(), Box<dyn std::error::Error>> {
    let certified = rcgen::generate_simple_self_signed(vec!["admin.test".to_owned()])?;
    let hybrid_only = CryptoProvider {
        kx_groups: vec![aws_lc_rs::kx_group::X25519MLKEM768],
        ..aws_lc_rs::default_provider()
    };
    let server = ServerConfig::builder_with_provider(Arc::new(hybrid_only))
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_no_client_auth()
        .with_single_cert(
            vec![certified.cert.der().clone()],
            PrivatePkcs8KeyDer::from(certified.signing_key.serialize_der()).into(),
        )?;
    let listener = std::net::TcpListener::bind("127.0.0.1:0")?;
    let address = listener.local_addr()?;
    let app = Router::new().route(
        "/api/gateway/key-snapshot",
        get(|| async { StatusCode::IM_A_TEAPOT }),
    );
    tokio::spawn(
        axum_server::from_tcp_rustls(listener, RustlsConfig::from_config(Arc::new(server)))
            .serve(app.into_make_service()),
    );

    let config: Config = serde_json::from_value(json!({
        "endpoint": format!("https://admin.test:{}/api/usage/ingest", address.port()),
        "token": "t".repeat(32),
        "tls_ca_pem": certified.cert.pem(),
        "connect_address": "127.0.0.1",
    }))?;
    let client = AdminClient::new(&config)?;
    // "http_status" means the TLS handshake passed and the 418 was the only failure.
    assert_eq!(client.key_snapshot().await.err(), Some("http_status"));
    Ok(())
}
