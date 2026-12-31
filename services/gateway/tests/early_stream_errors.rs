//! The gateway's `early_stream` classifies a silent-then-dead router after it
//! has answered 200: a timed-out send is `timeout`, a dropped connection is
//! `upstream_unreachable`. Each ends the SSE body with the API's `server_error`
//! event and records the matching stream-error reason.

use std::{sync::Arc, time::Duration};

use axum::{
    Router,
    body::{Body, Bytes, to_bytes},
    http::{Request, StatusCode, header},
    response::Response,
    routing::post,
};
use confidential_gateway::routing_key::{RoutingKeys, RoutingPepper};
use confidential_gateway::{
    ApiKeyVerifier, AuditEvent, AuditSink, GatewayConfig,
    metrics::{GatewayMetrics, MetricsSource},
    protection::ProtectionConfig,
    router,
};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tower::ServiceExt as _;

struct Keys;

impl ApiKeyVerifier for Keys {
    fn verify_bearer(&self, bearer: &str) -> Option<String> {
        (bearer == "valid").then(|| "key-a".to_owned())
    }
    fn routing_keys(&self, bearer: &str) -> RoutingKeys {
        RoutingPepper::new(b"test pepper").routing_keys(bearer)
    }
}

struct Audit;

impl AuditSink for Audit {
    fn record(&self, _: AuditEvent) {}
}

/// A router stand-in that accepts a streaming request, waits past
/// `stream_header_wait`, and then never answers (a hung, silent router).
async fn silent_upstream() -> String {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .unwrap_or_else(|_| unreachable!());
    let address = listener.local_addr().unwrap_or_else(|_| unreachable!());
    let answer = |_: Bytes| async move {
        tokio::time::sleep(Duration::from_secs(30)).await;
        Response::new(Body::empty())
    };
    tokio::spawn(async move {
        axum::serve(
            listener,
            Router::new().route("/v1/chat/completions", post(answer)),
        )
        .await
        .unwrap_or_else(|_| unreachable!());
    });
    format!("http://{address}")
}

/// A router stand-in that accepts the connection, waits past
/// `stream_header_wait`, and then drops the socket without a response (a dead
/// router that closes the connection rather than hanging).
async fn dropping_upstream() -> String {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .unwrap_or_else(|_| unreachable!());
    let address = listener.local_addr().unwrap_or_else(|_| unreachable!());
    tokio::spawn(async move {
        while let Ok((mut tcp, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut buffer = [0_u8; 4096];
                let _ = tcp.read(&mut buffer).await;
                tokio::time::sleep(Duration::from_millis(400)).await;
                let _ = tcp.shutdown().await;
            });
        }
    });
    format!("http://{address}")
}

fn app(upstream: String, upstream_timeout: Duration, metrics: Arc<GatewayMetrics>) -> Router {
    router(
        GatewayConfig {
            catalog_model_ids: vec!["deepseek".to_owned()],
            inference_model_ids: vec!["deepseek".to_owned()],
            upstream_base_url: upstream,
            maximum_body_bytes: 1_024,
            upstream_timeout,
            protection: ProtectionConfig {
                stream_header_wait: Duration::from_millis(200),
                requests_per_address_per_second: 10_000,
                ..ProtectionConfig::default()
            },
            supported_parameters: Vec::new(),
            provider_feed: None,
        },
        Arc::new(Keys),
        Arc::new(Audit),
        metrics,
        reqwest::Client::new(),
    )
}

async fn open_stream(app: Router) -> String {
    let request = Request::builder()
        .method("POST")
        .uri("/v1/chat/completions")
        .header(header::AUTHORIZATION, "Bearer valid")
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(
            r#"{"model":"deepseek","stream":true,"messages":[{"role":"user","content":"hi"}]}"#,
        ))
        .unwrap_or_else(|_| unreachable!());
    let response = app
        .oneshot(request)
        .await
        .unwrap_or_else(|_| unreachable!());
    assert_eq!(response.status(), StatusCode::OK);
    to_bytes(response.into_body(), 1 << 20).await.map_or_else(
        |error| format!("body error: {error}"),
        |bytes| String::from_utf8_lossy(&bytes).into_owned(),
    )
}

#[tokio::test]
async fn a_timed_out_send_after_the_early_200_is_classified_timeout() {
    let metrics = Arc::new(GatewayMetrics::new("test"));
    let app = app(
        silent_upstream().await,
        Duration::from_secs(1),
        metrics.clone(),
    );
    let started = std::time::Instant::now();
    let body = open_stream(app).await;
    assert!(started.elapsed() < Duration::from_secs(10), "slow: {body}");
    assert!(body.starts_with(": keep-alive\n\n"), "{body}");
    assert!(body.contains("\"type\":\"server_error\""), "{body}");
    let scrape = metrics.render_prometheus();
    assert!(
        scrape.contains("reason=\"timeout\""),
        "expected a timeout stream error, got:\n{scrape}"
    );
}

#[tokio::test]
async fn a_dropped_connection_after_the_early_200_is_classified_unreachable() {
    let metrics = Arc::new(GatewayMetrics::new("test"));
    let app = app(
        dropping_upstream().await,
        Duration::from_secs(30),
        metrics.clone(),
    );
    let started = std::time::Instant::now();
    let body = open_stream(app).await;
    assert!(started.elapsed() < Duration::from_secs(10), "slow: {body}");
    assert!(body.starts_with(": keep-alive\n\n"), "{body}");
    assert!(body.contains("\"type\":\"server_error\""), "{body}");
    let scrape = metrics.render_prometheus();
    assert!(
        scrape.contains("reason=\"upstream_unreachable\""),
        "expected an unreachable stream error, got:\n{scrape}"
    );
}
