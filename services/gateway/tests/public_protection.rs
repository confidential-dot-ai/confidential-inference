use std::{sync::Arc, time::Duration};

use axum::{
    Json, Router,
    body::{Body, to_bytes},
    http::{Request, StatusCode, header},
    routing::post,
};
use confidential_gateway::{
    ApiKeyVerifier, AuditEvent, AuditSink, GatewayConfig,
    metrics::GatewayMetrics,
    protection::{ProtectionConfig, ProtectionState},
    router,
};
use serde_json::json;
use tower::ServiceExt as _;

struct Keys;

impl ApiKeyVerifier for Keys {
    fn verify_bearer(&self, bearer: &str) -> Option<String> {
        match bearer {
            "valid-a" => Some("key-a".to_owned()),
            "valid-b" => Some("key-b".to_owned()),
            _ => None,
        }
    }
}

struct Audit;

impl AuditSink for Audit {
    fn record(&self, _: AuditEvent) {}
}

async fn start_upstream() -> String {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .unwrap_or_else(|_| unreachable!());
    let address = listener.local_addr().unwrap_or_else(|_| unreachable!());
    tokio::spawn(async move {
        axum::serve(
            listener,
            Router::new().route(
                "/v1/chat/completions",
                post(|| async { Json(json!({"id":"ok"})) }),
            ),
        )
        .await
        .unwrap_or_else(|_| unreachable!());
    });
    format!("http://{address}")
}

fn request(path: String, key: Option<&str>) -> Request<Body> {
    let method = if path.starts_with("/v1/") && path != "/v1/models" {
        "POST"
    } else {
        "GET"
    };
    let mut builder = Request::builder().method(method).uri(path);
    if let Some(key) = key {
        builder = builder.header(header::AUTHORIZATION, format!("Bearer {key}"));
    }
    builder
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(r#"{"model":"deepseek"}"#))
        .unwrap_or_else(|_| unreachable!())
}

#[tokio::test]
async fn invalid_key_floods_do_not_consume_inference_slots() {
    let protection = ProtectionConfig {
        inference_concurrency: 2,
        inference_queue: 1,
        per_key_concurrency: 1,
        requests_per_address_per_second: 10_000,
        global_request_concurrency: 512,
        per_address_concurrency: 512,
        ..ProtectionConfig::default()
    };
    let app = router(
        GatewayConfig {
            catalog_model_ids: vec!["deepseek".to_owned()],
            inference_model_ids: vec!["deepseek".to_owned()],
            upstream_base_url: start_upstream().await,
            maximum_body_bytes: 1_024,
            upstream_timeout: Duration::from_secs(2),
            protection,
            supported_parameters: Vec::new(),
            provider_feed: None,
        },
        Arc::new(Keys),
        Arc::new(Audit),
        Arc::new(GatewayMetrics::new("test")),
        reqwest::Client::new(),
    );

    let mut flood = Vec::new();
    for _ in 0..256 {
        let service = app.clone();
        flood.push(tokio::spawn(async move {
            service
                .oneshot(request("/v1/chat/completions".to_owned(), Some("invalid")))
                .await
                .unwrap_or_else(|_| unreachable!())
                .status()
        }));
    }
    let valid = app
        .oneshot(request("/v1/chat/completions".to_owned(), Some("valid-a")))
        .await
        .unwrap_or_else(|_| unreachable!());
    assert_eq!(valid.status(), StatusCode::OK);
    assert!(to_bytes(valid.into_body(), 1_024).await.is_ok());

    let statuses = futures_util::future::join_all(flood).await;
    assert!(statuses.iter().all(|status| {
        status
            .as_ref()
            .is_ok_and(|value| *value == StatusCode::UNAUTHORIZED)
    }));
}

#[tokio::test]
async fn key_and_queue_capacity_fail_with_a_bounded_retry() {
    let config = ProtectionConfig {
        inference_concurrency: 1,
        inference_queue: 0,
        per_key_concurrency: 1,
        ..ProtectionConfig::default()
    };
    let state = ProtectionState::new(config);
    let first = state.inference_permits("key-a", None).await;
    assert!(first.is_ok());
    assert!(state.inference_permits("key-a", None).await.is_err());
    assert!(state.inference_permits("key-b", None).await.is_err());
}

#[tokio::test]
async fn a_key_concurrency_replaces_the_per_key_default() {
    let config = ProtectionConfig {
        inference_concurrency: 64,
        per_key_concurrency: 1,
        ..ProtectionConfig::default()
    };
    let state = ProtectionState::new(config);
    let mut held = Vec::new();
    for _ in 0..8 {
        held.push(
            state
                .inference_permits("high-volume", Some(8))
                .await
                .unwrap_or_else(|_| unreachable!()),
        );
    }
    assert!(
        state
            .inference_permits("high-volume", Some(8))
            .await
            .is_err()
    );
    // Other keys keep the deployment's limit.
    let other = state.inference_permits("key-b", None).await;
    assert!(other.is_ok());
    assert!(state.inference_permits("key-b", None).await.is_err());
    // A lower limit applies to new requests at once.
    drop(held);
    let lowered = state.inference_permits("high-volume", Some(1)).await;
    assert!(lowered.is_ok());
    assert!(
        state
            .inference_permits("high-volume", Some(1))
            .await
            .is_err()
    );
}

async fn app(config: ProtectionConfig) -> Router {
    router(
        GatewayConfig {
            catalog_model_ids: vec!["deepseek".to_owned()],
            inference_model_ids: vec!["deepseek".to_owned()],
            upstream_base_url: start_upstream().await,
            maximum_body_bytes: 1_024,
            upstream_timeout: Duration::from_secs(2),
            protection: config,
            supported_parameters: Vec::new(),
            provider_feed: None,
        },
        Arc::new(Keys),
        Arc::new(Audit),
        Arc::new(GatewayMetrics::new("test")),
        reqwest::Client::new(),
    )
}

#[tokio::test]
async fn public_requests_without_a_key_use_the_address_rate_limit() {
    let app = app(ProtectionConfig {
        requests_per_address_per_second: 1,
        ..ProtectionConfig::default()
    })
    .await;
    let first = app
        .clone()
        .oneshot(request("/v1/models".to_owned(), None))
        .await
        .unwrap_or_else(|_| unreachable!());
    assert_eq!(first.status(), StatusCode::OK);
    let second = app
        .oneshot(request("/v1/models".to_owned(), None))
        .await
        .unwrap_or_else(|_| unreachable!());
    assert_eq!(second.status(), StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(second.headers()[header::RETRY_AFTER], "1");
    let bytes = to_bytes(second.into_body(), 1_024)
        .await
        .unwrap_or_else(|_| unreachable!());
    assert!(String::from_utf8_lossy(&bytes).contains("address_rate_limited"));
}

const BODY: &str = r#"{"model":"deepseek"}"#;

fn upload(key: &str, body: Body) -> Request<Body> {
    Request::builder()
        .method("POST")
        .uri("/v1/chat/completions")
        .header(header::AUTHORIZATION, format!("Bearer {key}"))
        .header(header::CONTENT_TYPE, "application/json")
        .header(header::CONTENT_LENGTH, BODY.len())
        .body(body)
        .unwrap_or_else(|_| unreachable!())
}

/// A body that never yields a byte and reports each time it is polled.
fn stalled_body() -> (Body, tokio::sync::mpsc::UnboundedReceiver<()>) {
    let (polled, polls) = tokio::sync::mpsc::unbounded_channel();
    let body = Body::from_stream(futures_util::stream::poll_fn(move |_| {
        let _ = polled.send(());
        std::task::Poll::<Option<Result<axum::body::Bytes, std::io::Error>>>::Pending
    }));
    (body, polls)
}

#[tokio::test]
async fn a_refusal_with_no_drain_slot_closes_without_reading_the_body() {
    // Every request is refused before admission. A budget of one drain lets
    // the first refusal drain and turns the second away unread.
    let app = app(ProtectionConfig {
        maximum_uri_bytes: 1,
        global_request_concurrency: 1,
        body_timeout: Duration::from_secs(3_600),
        ..ProtectionConfig::default()
    })
    .await;
    let (body, mut polls) = stalled_body();
    let draining = tokio::spawn(app.clone().oneshot(upload("valid-a", body)));
    polls
        .recv()
        .await
        .unwrap_or_else(|| unreachable!("the first refusal drains its body"));

    let (body, mut unread) = stalled_body();
    let refused = tokio::time::timeout(
        Duration::from_secs(60),
        app.clone().oneshot(upload("valid-a", body)),
    )
    .await
    .unwrap_or_else(|_| panic!("the refusal waited for its body"))
    .unwrap_or_else(|_| unreachable!());
    assert_eq!(refused.status(), StatusCode::URI_TOO_LONG);
    assert_eq!(refused.headers()[header::CONNECTION], "close");
    assert!(unread.try_recv().is_err(), "the refusal read its body");
    // A refusal with no body to drain needs no slot and keeps the connection.
    let empty = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/chat/completions")
                .body(Body::empty())
                .unwrap_or_else(|_| unreachable!()),
        )
        .await
        .unwrap_or_else(|_| unreachable!());
    assert_eq!(empty.status(), StatusCode::URI_TOO_LONG);
    assert!(empty.headers().get(header::CONNECTION).is_none());

    draining.abort();
    let _ = draining.await;
    let drained = app
        .oneshot(upload("valid-a", Body::from(BODY)))
        .await
        .unwrap_or_else(|_| unreachable!());
    assert_eq!(drained.status(), StatusCode::URI_TOO_LONG);
    assert!(drained.headers().get(header::CONNECTION).is_none());
}

#[tokio::test]
async fn a_finished_or_timed_out_drain_frees_its_slot() {
    let app = app(ProtectionConfig {
        maximum_uri_bytes: 1,
        global_request_concurrency: 1,
        body_timeout: Duration::from_millis(200),
        ..ProtectionConfig::default()
    })
    .await;
    let (body, _polls) = stalled_body();
    let timed_out = app
        .clone()
        .oneshot(upload("valid-a", body))
        .await
        .unwrap_or_else(|_| unreachable!());
    assert_eq!(timed_out.headers()[header::CONNECTION], "close");
    // Each drain below gets the only slot, so the one before freed it.
    for _ in 0..2 {
        let drained = app
            .clone()
            .oneshot(upload("valid-a", Body::from(BODY)))
            .await
            .unwrap_or_else(|_| unreachable!());
        assert_eq!(drained.status(), StatusCode::URI_TOO_LONG);
        assert!(drained.headers().get(header::CONNECTION).is_none());
    }
}
