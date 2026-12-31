//! The request body limit at the value documented for a 1M-token context.
//! A body of exactly the limit reaches the router whole; one byte more gets
//! 413 `request_too_large` and never reaches the router.

use std::{
    net::SocketAddr,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};

use axum::{
    Json, Router,
    body::{Body, to_bytes},
    extract::{DefaultBodyLimit, State},
    http::{Request, StatusCode, header},
    routing::post,
};
use confidential_gateway::routing_key::{RoutingKeys, RoutingPepper};
use confidential_gateway::{
    ApiKeyVerifier, AuditEvent, AuditSink, GatewayConfig, MAXIMUM_BODY_BYTES_CEILING,
    metrics::GatewayMetrics, protection::ProtectionConfig, router,
};
use serde_json::{Value, json};
use tower::ServiceExt as _;

/// The limit `docs/request-body-limit.md` recommends for a 1M-token context.
const ONE_MILLION_TOKEN_LIMIT: usize = 32 * 1024 * 1024;
const CHAT_PREFIX: &[u8] = br#"{"model":"deepseek","messages":[{"role":"user","content":""#;
const CHAT_SUFFIX: &[u8] = br#""}]}"#;

struct Keys;

impl ApiKeyVerifier for Keys {
    fn verify_bearer(&self, bearer: &str) -> Option<String> {
        (bearer == "valid").then(|| "key".to_owned())
    }
    fn routing_keys(&self, bearer: &str) -> RoutingKeys {
        RoutingPepper::new(b"test pepper").routing_keys(bearer)
    }
}

struct Audit;

impl AuditSink for Audit {
    fn record(&self, _: AuditEvent) {}
}

/// A router stand-in that records the complete prompt after gateway rewriting.
async fn start_upstream(received: Arc<AtomicUsize>) -> String {
    async fn completion(
        State(received): State<Arc<AtomicUsize>>,
        Json(body): Json<Value>,
    ) -> Json<Value> {
        assert_eq!(body["model"], "deepseek");
        assert!(
            body["cache_salt"]
                .as_str()
                .is_some_and(|salt| !salt.is_empty())
        );
        let prompt = body["messages"][0]["content"].as_str().unwrap_or_default();
        assert!(prompt.bytes().all(|byte| byte == b'x'));
        received.store(prompt.len(), Ordering::SeqCst);
        Json(json!({"id":"ok"}))
    }
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .unwrap_or_else(|_| unreachable!());
    let address = listener.local_addr().unwrap_or_else(|_| unreachable!());
    tokio::spawn(async move {
        axum::serve(
            listener,
            Router::new()
                .route("/v1/chat/completions", post(completion))
                .layer(DefaultBodyLimit::disable())
                .with_state(received),
        )
        .await
        .unwrap_or_else(|_| unreachable!());
    });
    format!("http://{address}")
}

async fn app(maximum_body_bytes: usize, received: Arc<AtomicUsize>) -> Router {
    app_with_caps(maximum_body_bytes, maximum_body_bytes, received).await
}

/// Builds the app with the gateway cap (the oversize decision) and the
/// protection cap (other pre-body refusal drains) set separately, so a test can
/// show the oversize drain follows the gateway cap.
async fn app_with_caps(
    gateway_cap: usize,
    protection_cap: usize,
    received: Arc<AtomicUsize>,
) -> Router {
    router(
        GatewayConfig {
            catalog_model_ids: vec!["deepseek".to_owned()],
            inference_model_ids: vec!["deepseek".to_owned()],
            upstream_base_url: start_upstream(received).await,
            maximum_body_bytes: gateway_cap,
            upstream_timeout: Duration::from_secs(30),
            protection: ProtectionConfig {
                maximum_body_bytes: protection_cap,
                body_timeout: Duration::from_secs(30),
                ..ProtectionConfig::default()
            },
            supported_parameters: Vec::new(),
            provider_feed: None,
        },
        Arc::new(Keys),
        Arc::new(Audit),
        Arc::new(GatewayMetrics::new("test")),
        reqwest::Client::new(),
    )
}

/// A valid chat request of exactly `size` bytes.
fn chat_body(size: usize) -> Vec<u8> {
    let mut body = Vec::with_capacity(size);
    body.extend_from_slice(CHAT_PREFIX);
    body.resize(size - CHAT_SUFFIX.len(), b'x');
    body.extend_from_slice(CHAT_SUFFIX);
    assert_eq!(body.len(), size);
    body
}

fn request(body: Vec<u8>) -> Request<Body> {
    Request::builder()
        .method("POST")
        .uri("/v1/chat/completions")
        .header(header::AUTHORIZATION, "Bearer valid")
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(body))
        .unwrap_or_else(|_| unreachable!())
}

#[test]
fn the_ceiling_admits_the_1m_context_limit() {
    const { assert!(ONE_MILLION_TOKEN_LIMIT <= MAXIMUM_BODY_BYTES_CEILING) };
    assert_eq!(MAXIMUM_BODY_BYTES_CEILING, 64 * 1024 * 1024);
}

#[tokio::test]
async fn a_body_of_exactly_the_limit_reaches_the_router_whole() {
    let received = Arc::new(AtomicUsize::new(0));
    let app = app(ONE_MILLION_TOKEN_LIMIT, received.clone()).await;
    let response = app
        .oneshot(request(chat_body(ONE_MILLION_TOKEN_LIMIT)))
        .await
        .unwrap_or_else(|_| unreachable!());
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        received.load(Ordering::SeqCst),
        ONE_MILLION_TOKEN_LIMIT - CHAT_PREFIX.len() - CHAT_SUFFIX.len()
    );
}

#[tokio::test]
async fn one_byte_over_the_limit_is_413_and_never_reaches_the_router() {
    let received = Arc::new(AtomicUsize::new(0));
    let app = app(ONE_MILLION_TOKEN_LIMIT, received.clone()).await;
    let response = app
        .oneshot(request(chat_body(ONE_MILLION_TOKEN_LIMIT + 1)))
        .await
        .unwrap_or_else(|_| unreachable!());
    assert_eq!(response.status(), StatusCode::PAYLOAD_TOO_LARGE);
    let bytes = to_bytes(response.into_body(), 4_096)
        .await
        .unwrap_or_else(|_| unreachable!());
    assert!(String::from_utf8_lossy(&bytes).contains("request_too_large"));
    assert_eq!(received.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn a_body_over_the_ceiling_is_413_whatever_the_setting() {
    let received = Arc::new(AtomicUsize::new(0));
    // A setting above the ceiling cannot pass startup checks; the router
    // layer still bounds it.
    let app = app(MAXIMUM_BODY_BYTES_CEILING * 2, received.clone()).await;
    let response = app
        .oneshot(request(chat_body(MAXIMUM_BODY_BYTES_CEILING + 1)))
        .await
        .unwrap_or_else(|_| unreachable!());
    assert_eq!(response.status(), StatusCode::PAYLOAD_TOO_LARGE);
    assert_eq!(received.load(Ordering::SeqCst), 0);
}

/// Sends one request with the given declared `Content-Length`, holding part of
/// the body back until after the server has decided, as a client still
/// uploading does, and reads the whole response. An empty answer means the
/// connection was reset.
async fn send_oversize(stream: &mut tokio::net::TcpStream, body: &[u8]) -> String {
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
    let head = format!(
        "POST /v1/chat/completions HTTP/1.1\r\nHost: gateway\r\nAuthorization: Bearer valid\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n",
        body.len()
    );
    if stream.write_all(head.as_bytes()).await.is_err() {
        return String::new();
    }
    let (first, rest) = body.split_at(body.len() / 2);
    if stream.write_all(first).await.is_err() {
        return String::new();
    }
    // The rest arrives after the refusal has decided, behind its headers.
    tokio::time::sleep(Duration::from_millis(100)).await;
    if stream.write_all(rest).await.is_err() {
        return String::new();
    }
    let mut answer = Vec::new();
    let mut buffer = [0u8; 4096];
    loop {
        let read =
            match tokio::time::timeout(Duration::from_secs(5), stream.read(&mut buffer)).await {
                Ok(Ok(read)) => read,
                _ => 0,
            };
        if read == 0 {
            break;
        }
        answer.extend_from_slice(&buffer[..read]);
        let text = String::from_utf8_lossy(&answer);
        if let Some(end) = text.find("\r\n\r\n") {
            let length = text[..end]
                .lines()
                .find_map(|line| {
                    line.to_ascii_lowercase()
                        .strip_prefix("content-length: ")
                        .map(|value| value.trim().parse::<usize>().unwrap_or(0))
                })
                .unwrap_or(0);
            if answer.len() >= end + 4 + length {
                break;
            }
        }
    }
    String::from_utf8_lossy(&answer).into_owned()
}

/// A declared body over the cap but within the lingering bound gets the JSON
/// 413 on a connection that is not reset while the client is still uploading,
/// so the front door relays the 413 instead of a bare 502 (OR-TRAFFIC-TESTS
/// T5). The connection stays reusable.
#[tokio::test]
async fn an_oversize_declared_body_gets_a_json_413_without_a_reset() {
    let received = Arc::new(AtomicUsize::new(0));
    let app = app(1_024, received.clone()).await;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .unwrap_or_else(|_| unreachable!());
    let address = listener.local_addr().unwrap_or_else(|_| unreachable!());
    tokio::spawn(async move {
        let _ = axum::serve(
            listener,
            app.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .await;
    });
    let mut stream = tokio::net::TcpStream::connect(address)
        .await
        .unwrap_or_else(|_| unreachable!());
    // 1.5x the cap: over the limit, within the lingering bound.
    let body = vec![b'x'; 1_536];

    let refused = send_oversize(&mut stream, &body).await;
    assert!(refused.starts_with("HTTP/1.1 413"), "{refused:?}");
    assert!(refused.contains("request_too_large"), "{refused:?}");
    assert!(
        !refused.to_ascii_lowercase().contains("connection: close"),
        "{refused:?}"
    );

    let again = send_oversize(&mut stream, &body).await;
    assert!(
        again.starts_with("HTTP/1.1 413"),
        "the connection did not survive the oversize refusal: {again:?}"
    );
    assert_eq!(received.load(Ordering::SeqCst), 0);
}

/// A declared body past twice the cap is over the lingering drain bound, so the
/// gateway answers 413 and closes the connection (`Connection: close`) rather
/// than draining — the full handler-to-`refuse_oversize` wiring at the upper
/// bound.
#[tokio::test]
async fn a_declared_body_past_twice_the_cap_is_413_and_closes() {
    let received = Arc::new(AtomicUsize::new(0));
    let app = app(1_024, received.clone()).await;
    let size = 2 * 1_024 + 1;
    let request = Request::builder()
        .method("POST")
        .uri("/v1/chat/completions")
        .header(header::AUTHORIZATION, "Bearer valid")
        .header(header::CONTENT_TYPE, "application/json")
        .header(header::CONTENT_LENGTH, size.to_string())
        .body(Body::from(vec![b'x'; size]))
        .unwrap_or_else(|_| unreachable!());
    let response = app
        .oneshot(request)
        .await
        .unwrap_or_else(|_| unreachable!());
    assert_eq!(response.status(), StatusCode::PAYLOAD_TOO_LARGE);
    assert_eq!(
        response
            .headers()
            .get(header::CONNECTION)
            .and_then(|value| value.to_str().ok()),
        Some("close"),
        "a body past twice the cap is not drained, so the connection closes"
    );
    let bytes = to_bytes(response.into_body(), 4_096)
        .await
        .unwrap_or_else(|_| unreachable!());
    assert!(String::from_utf8_lossy(&bytes).contains("request_too_large"));
    assert_eq!(received.load(Ordering::SeqCst), 0);
}

/// The oversize drain bound follows the gateway cap used for the oversize
/// decision, not `ProtectionConfig.maximum_body_bytes`. With a smaller
/// protection cap, a body within twice the gateway cap still drains (413, no
/// `Connection: close`); the old wiring used the 512-byte protection cap, whose
/// `2x` bound is 1024, and would have closed the connection on the 1536-byte
/// body.
#[tokio::test]
async fn the_oversize_drain_follows_the_gateway_cap() {
    let received = Arc::new(AtomicUsize::new(0));
    let app = app_with_caps(1_024, 512, received.clone()).await;
    let declared = |size: usize| {
        Request::builder()
            .method("POST")
            .uri("/v1/chat/completions")
            .header(header::AUTHORIZATION, "Bearer valid")
            .header(header::CONTENT_TYPE, "application/json")
            .header(header::CONTENT_LENGTH, size.to_string())
            .body(Body::from(vec![b'x'; size]))
            .unwrap_or_else(|_| unreachable!())
    };
    let connection = |response: &axum::http::Response<Body>| {
        response
            .headers()
            .get(header::CONNECTION)
            .and_then(|value| value.to_str().ok())
            .map(str::to_owned)
    };

    // Over the gateway cap (1024) but within its 2x bound (2048): drained.
    let drained = app
        .clone()
        .oneshot(declared(1_536))
        .await
        .unwrap_or_else(|_| unreachable!());
    assert_eq!(drained.status(), StatusCode::PAYLOAD_TOO_LARGE);
    assert_eq!(
        connection(&drained),
        None,
        "a body within twice the gateway cap drains, so the connection stays open"
    );

    // Past twice the gateway cap: not drained, the connection closes.
    let closed = app
        .oneshot(declared(2 * 1_024 + 1))
        .await
        .unwrap_or_else(|_| unreachable!());
    assert_eq!(closed.status(), StatusCode::PAYLOAD_TOO_LARGE);
    assert_eq!(connection(&closed).as_deref(), Some("close"));
    assert_eq!(received.load(Ordering::SeqCst), 0);
}
