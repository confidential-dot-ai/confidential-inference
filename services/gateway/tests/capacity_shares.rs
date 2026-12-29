//! The probes answer while the public request limits are full, and one key's
//! bodies hold only its share of the body memory.

use std::{net::SocketAddr, sync::Arc, time::Duration};

use axum::{
    Json, Router,
    body::{Body, Bytes, to_bytes},
    extract::DefaultBodyLimit,
    http::{Request, StatusCode, header},
    response::Response,
    routing::post,
};
use confidential_gateway::{
    ApiKeyVerifier, AuditEvent, AuditSink, GatewayConfig, metrics::GatewayMetrics,
    protection::ProtectionConfig, request_body, router,
};
use futures_util::StreamExt as _;
use serde_json::{Value, json};
use tokio::sync::mpsc;
use tower::ServiceExt as _;

const LIMIT: usize = 1 << 20;

struct Keys;

impl ApiKeyVerifier for Keys {
    fn verify_bearer(&self, bearer: &str) -> Option<String> {
        bearer.starts_with("key-").then(|| bearer.to_owned())
    }
}

struct Audit;

impl AuditSink for Audit {
    fn record(&self, _: AuditEvent) {}
}

async fn app(protection: ProtectionConfig) -> Router {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .unwrap_or_else(|_| unreachable!());
    let address: SocketAddr = listener.local_addr().unwrap_or_else(|_| unreachable!());
    let upstream = Router::new()
        .route(
            "/v1/chat/completions",
            post(|_: Json<Value>| async { Json(json!({"id": "ok"})) }),
        )
        .layer(DefaultBodyLimit::disable());
    tokio::spawn(async move {
        axum::serve(listener, upstream)
            .await
            .unwrap_or_else(|_| unreachable!());
    });
    router(
        GatewayConfig {
            catalog_model_ids: vec!["deepseek".to_owned()],
            inference_model_ids: vec!["deepseek".to_owned()],
            upstream_base_url: format!("http://{address}"),
            maximum_body_bytes: LIMIT,
            upstream_timeout: Duration::from_secs(30),
            protection: ProtectionConfig {
                maximum_body_bytes: LIMIT,
                body_timeout: Duration::from_secs(3_600),
                queue_timeout: Duration::from_millis(100),
                ..protection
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

fn upload(key: &str, body: Body, declared: Option<usize>) -> Request<Body> {
    let mut request = Request::builder()
        .method("POST")
        .uri("/v1/chat/completions")
        .header(header::AUTHORIZATION, format!("Bearer {key}"))
        .header(header::CONTENT_TYPE, "application/json");
    if let Some(length) = declared {
        request = request.header(header::CONTENT_LENGTH, length);
    }
    request.body(body).unwrap_or_else(|_| unreachable!())
}

fn chat_body(size: usize) -> Bytes {
    let prefix = br#"{"model":"deepseek","messages":[{"role":"user","content":""#;
    let suffix = br#""}]}"#;
    let mut body = prefix.to_vec();
    body.resize(size - suffix.len(), b'x');
    body.extend_from_slice(suffix);
    body.into()
}

async fn send(app: &Router, request: Request<Body>) -> Response {
    app.clone()
        .oneshot(request)
        .await
        .unwrap_or_else(|_| unreachable!())
}

async fn error_code(response: Response) -> String {
    let bytes = to_bytes(response.into_body(), 4_096)
        .await
        .unwrap_or_else(|_| unreachable!());
    serde_json::from_slice::<Value>(&bytes).unwrap_or_default()["error"]["code"]
        .as_str()
        .unwrap_or_default()
        .to_owned()
}

/// Start an upload that sends `first` and then stalls. It returns when the
/// gateway has taken `first` and waits for more. Dropping the sender ends the
/// body.
async fn stalled_upload(
    app: &Router,
    key: &str,
    first: Bytes,
    declared: Option<usize>,
) -> (
    mpsc::UnboundedSender<Bytes>,
    tokio::task::JoinHandle<Response>,
) {
    let (chunks, mut receiver) = mpsc::unbounded_channel::<Bytes>();
    let (waits, mut waiting) = mpsc::unbounded_channel();
    let rest = futures_util::stream::poll_fn(move |context| {
        let _ = waits.send(());
        receiver.poll_recv(context)
    });
    let body = futures_util::stream::iter([first])
        .chain(rest)
        .map(Ok::<_, std::io::Error>);
    let request = upload(key, Body::from_stream(body), declared);
    let app = app.clone();
    let task = tokio::spawn(async move { send(&app, request).await });
    waiting
        .recv()
        .await
        .unwrap_or_else(|| unreachable!("the gateway reads the body"));
    (chunks, task)
}

#[tokio::test]
async fn probes_answer_while_the_request_limits_are_full() {
    let app = app(ProtectionConfig {
        global_request_concurrency: 1,
        requests_per_address_per_second: 1,
        ..ProtectionConfig::default()
    })
    .await;
    let get = |path: &str| {
        Request::get(path)
            .body(Body::empty())
            .unwrap_or_else(|_| unreachable!())
    };
    let (_chunks, _upload) = stalled_upload(&app, "key-a", Bytes::new(), Some(LIMIT)).await;
    for _ in 0..3 {
        for path in ["/health", "/ready"] {
            assert_eq!(send(&app, get(path)).await.status(), StatusCode::OK);
        }
    }
    // Only the exact probe paths are outside of the limits.
    for path in [
        "/v1/models",
        "/v1/provider/models",
        "/v1/chat/completions",
        "/health/",
        "/ready/x",
        "/unknown",
    ] {
        let response = send(&app, get(path)).await;
        assert_eq!(response.status(), StatusCode::TOO_MANY_REQUESTS, "{path}");
        assert_eq!(error_code(response).await, "request_capacity", "{path}");
    }
}

#[tokio::test]
async fn one_key_leaves_body_memory_for_other_keys() {
    // The budget holds four bodies of the limit, a key's share two.
    let app = app(ProtectionConfig {
        body_memory_bytes: 4 * request_body::read_cost(LIMIT),
        ..ProtectionConfig::default()
    })
    .await;
    let mut held = Vec::new();
    for _ in 0..2 {
        held.push(stalled_upload(&app, "key-a", Bytes::new(), Some(LIMIT)).await);
    }
    let body = chat_body(LIMIT);
    let refused = send(&app, upload("key-a", body.clone().into(), Some(LIMIT))).await;
    assert_eq!(refused.status(), StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(refused.headers()[header::RETRY_AFTER], "1");
    assert_eq!(error_code(refused).await, "body_memory_capacity");
    let other = send(&app, upload("key-b", body.clone().into(), Some(LIMIT))).await;
    assert_eq!(other.status(), StatusCode::OK);
    // The key gets its share back when an upload ends.
    let (chunks, upload_task) = held.pop().unwrap_or_else(|| unreachable!());
    drop(chunks);
    let _ = upload_task.await;
    let again = send(&app, upload("key-a", body.into(), Some(LIMIT))).await;
    assert_eq!(again.status(), StatusCode::OK);
}

#[tokio::test]
async fn small_undeclared_bodies_do_not_reserve_for_the_largest_body() {
    // The budget holds one body of the limit.
    let app = app(ProtectionConfig {
        body_memory_bytes: request_body::minimum_budget(LIMIT),
        per_key_concurrency: 8,
        ..ProtectionConfig::default()
    })
    .await;
    let body = chat_body(1_024);
    let mut uploads = Vec::new();
    for _ in 0..8 {
        uploads.push(stalled_upload(&app, "key-a", body.clone(), None).await);
    }
    for (chunks, upload) in uploads {
        drop(chunks);
        let response = upload.await.unwrap_or_else(|_| unreachable!());
        assert_eq!(response.status(), StatusCode::OK);
    }
}

#[tokio::test]
async fn an_undeclared_body_that_cannot_grow_gets_429_at_once() {
    let app = app(ProtectionConfig {
        body_memory_bytes: request_body::minimum_budget(LIMIT),
        ..ProtectionConfig::default()
    })
    .await;
    let body = chat_body(LIMIT);
    let half = body.slice(..LIMIT / 2);
    let (first, first_upload) = stalled_upload(&app, "key-a", half.clone(), None).await;
    let (second, second_upload) = stalled_upload(&app, "key-b", half, None).await;
    // The budget has room for one of the two to grow to the limit.
    let rest = body.slice(LIMIT / 2..);
    let _ = first.send(rest.clone());
    let refused = tokio::time::timeout(Duration::from_secs(60), first_upload)
        .await
        .unwrap_or_else(|_| panic!("the growth waited"))
        .unwrap_or_else(|_| unreachable!());
    assert_eq!(refused.status(), StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(refused.headers()[header::CONNECTION], "close");
    assert_eq!(error_code(refused).await, "body_memory_capacity");
    let _ = second.send(rest);
    drop(second);
    let served = second_upload.await.unwrap_or_else(|_| unreachable!());
    assert_eq!(served.status(), StatusCode::OK);
}
