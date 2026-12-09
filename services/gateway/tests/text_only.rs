//! `textOnly` of the gateway settings: when enabled, non-text (multimodal)
//! request content gets 400 `unsupported_modality` before it reaches the
//! router, on every inference API.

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
    http::{Request, StatusCode, header},
    routing::post,
};
use confidential_gateway::{
    ApiKeyVerifier, AuditEvent, AuditSink, GatewayConfig,
    metrics::{GatewayMetrics, MetricsSource},
    router,
};
use serde_json::{Value, json};
use tower::ServiceExt;

struct Keys;

impl ApiKeyVerifier for Keys {
    fn verify_bearer(&self, value: &str) -> Option<String> {
        (value == "accepted").then(|| "key_record_1".to_owned())
    }
}

struct Audit;

impl AuditSink for Audit {
    fn record(&self, _: AuditEvent) {}
}

async fn spawn_upstream(hits: Arc<AtomicUsize>) -> SocketAddr {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .unwrap_or_else(|_| unreachable!());
    let address = listener.local_addr().unwrap_or_else(|_| unreachable!());
    let answer = move |Json(value): Json<Value>| {
        let hits = Arc::clone(&hits);
        async move {
            hits.fetch_add(1, Ordering::SeqCst);
            Json(json!({
                "id": "response-1",
                "object": "chat.completion",
                "model": value["model"],
                "choices": [{"index": 0, "message": {"role": "assistant", "content": "ok"}, "text": "ok", "finish_reason": "stop"}],
                "output": [],
                "status": "completed",
            }))
        }
    };
    tokio::spawn(async move {
        let _ = axum::serve(
            listener,
            Router::new()
                .route("/v1/chat/completions", post(answer.clone()))
                .route("/v1/completions", post(answer)),
        )
        .await;
    });
    address
}

struct Gateway {
    app: Router,
    hits: Arc<AtomicUsize>,
    metrics: Arc<GatewayMetrics>,
}

async fn gateway(text_only: bool) -> Gateway {
    let hits = Arc::new(AtomicUsize::new(0));
    let address = spawn_upstream(hits.clone()).await;
    let metrics = Arc::new(GatewayMetrics::new("test"));
    let app = router(
        GatewayConfig {
            catalog_model_ids: vec!["deepseek".to_owned()],
            inference_model_ids: vec!["deepseek".to_owned()],
            upstream_base_url: format!("http://{address}"),
            maximum_body_bytes: 1_024 * 1_024,
            upstream_timeout: Duration::from_secs(5),
            protection: confidential_gateway::protection::ProtectionConfig::default(),
            unsupported_parameters: Vec::new(),
            text_only,
            provider_feed: None,
        },
        Arc::new(Keys),
        Arc::new(Audit),
        metrics.clone(),
        reqwest::Client::new(),
    );
    Gateway { app, hits, metrics }
}

async fn send(gateway: &Gateway, route: &str, body: &Value) -> (StatusCode, Value) {
    let request = Request::builder()
        .method("POST")
        .uri(route)
        .header(header::AUTHORIZATION, "Bearer accepted")
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(body.to_string()))
        .unwrap_or_else(|_| unreachable!());
    let response = gateway
        .app
        .clone()
        .oneshot(request)
        .await
        .unwrap_or_else(|_| unreachable!());
    let status = response.status();
    let bytes = to_bytes(response.into_body(), 1 << 20)
        .await
        .unwrap_or_else(|_| unreachable!());
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}

#[tokio::test]
async fn non_text_inputs_get_400_before_the_router() {
    let gateway = gateway(true).await;
    let openai_cases = [
        (
            "/v1/chat/completions",
            json!({
                "model": "deepseek",
                "messages": [{
                    "role": "user",
                    "content": [
                        {"type": "text", "text": "describe"},
                        {"type": "image_url", "image_url": {"url": "data:image/png;base64,aGVsbG8="}}
                    ]
                }]
            }),
        ),
        (
            "/v1/chat/completions",
            json!({
                "model": "deepseek",
                "messages": [{
                    "role": "user",
                    "content": [{"type": "input_audio", "input_audio": {"data": "AAAA", "format": "wav"}}]
                }]
            }),
        ),
        (
            "/v1/chat/completions",
            json!({
                "model": "deepseek",
                "messages": [{"role": "user", "content": "hi"}],
                "image_data": "data:image/png;base64,aGVsbG8="
            }),
        ),
        (
            "/v1/completions",
            json!({
                "model": "deepseek",
                "prompt": "hi",
                "image_data": ["data:image/png;base64,aGVsbG8="]
            }),
        ),
        (
            "/v1/responses",
            json!({
                "model": "deepseek",
                "input": [{
                    "role": "user",
                    "content": [
                        {"type": "input_text", "text": "describe"},
                        {"type": "input_image", "image_url": "data:image/png;base64,aGVsbG8="}
                    ]
                }]
            }),
        ),
    ];

    for (route, request) in &openai_cases {
        let (status, body) = send(&gateway, route, request).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{route}: {body}");
        assert_eq!(
            body["error"]["code"], "unsupported_modality",
            "{route}: {body}"
        );
    }

    let messages_cases = [
        json!({
            "model": "deepseek",
            "max_tokens": 16,
            "messages": [{
                "role": "user",
                "content": [{
                    "type": "image",
                    "source": {"type": "base64", "media_type": "image/png", "data": "aGVsbG8="}
                }]
            }]
        }),
        json!({
            "model": "deepseek",
            "max_tokens": 16,
            "messages": [{
                "role": "user",
                "content": [{
                    "type": "tool_result",
                    "tool_use_id": "call_1",
                    "content": [{
                        "type": "image",
                        "source": {"type": "url", "url": "https://example.invalid/a.png"}
                    }]
                }]
            }]
        }),
    ];

    for request in &messages_cases {
        let (status, body) = send(&gateway, "/v1/messages", request).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "/v1/messages: {body}");
        assert_eq!(body["error"]["message"], "unsupported_modality", "{body}");
    }

    assert_eq!(gateway.hits.load(Ordering::SeqCst), 0);
    let metrics = gateway.metrics.render_prometheus();
    assert!(
        metrics
            .lines()
            .any(|line| line.contains("unsupported_modality") && !line.starts_with('#')),
        "no unsupported_modality rejection in metrics: {metrics}"
    );
}

#[tokio::test]
async fn text_inputs_remain_allowed_when_text_only_is_enabled() {
    let gateway = gateway(true).await;
    let cases = [
        (
            "/v1/chat/completions",
            json!({"model": "deepseek", "messages": [{"role": "user", "content": "hello"}]}),
        ),
        (
            "/v1/chat/completions",
            json!({
                "model": "deepseek",
                "messages": [{"role": "user", "content": [{"type": "text", "text": "hello"}]}]
            }),
        ),
        (
            "/v1/completions",
            json!({"model": "deepseek", "prompt": "hello"}),
        ),
        (
            "/v1/responses",
            json!({"model": "deepseek", "input": "hello"}),
        ),
        (
            "/v1/messages",
            json!({
                "model": "deepseek",
                "max_tokens": 16,
                "messages": [{"role": "user", "content": "hello"}]
            }),
        ),
    ];

    for (route, request) in &cases {
        let (status, body) = send(&gateway, route, request).await;
        assert_eq!(status, StatusCode::OK, "{route}: {body}");
    }
    assert_eq!(gateway.hits.load(Ordering::SeqCst), cases.len());
}

#[tokio::test]
async fn images_pass_when_text_only_is_disabled() {
    let gateway = gateway(false).await;
    let request = json!({
        "model": "deepseek",
        "messages": [{
            "role": "user",
            "content": [{"type": "image_url", "image_url": {"url": "data:image/png;base64,aGVsbG8="}}]
        }]
    });
    let (status, body) = send(&gateway, "/v1/chat/completions", &request).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(gateway.hits.load(Ordering::SeqCst), 1);
}
