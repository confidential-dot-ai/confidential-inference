#![allow(clippy::unwrap_used, clippy::too_many_lines)]

use std::{
    net::SocketAddr,
    sync::{Arc, Mutex},
    time::Duration,
};

use axum::{
    Json, Router,
    body::{Body, Bytes, to_bytes},
    http::{Request, StatusCode, header},
    response::IntoResponse,
    routing::post,
};
use confidential_gateway::routing_key::{RoutingKeys, RoutingPepper};
use confidential_gateway::{
    ApiKeyVerifier, AuditEvent, AuditSink, GatewayConfig, metrics::GatewayMetrics, router,
};
use serde_json::{Value, json};
use tokio::sync::oneshot;
use tower::ServiceExt as _;

struct Keys;

impl ApiKeyVerifier for Keys {
    fn verify_bearer(&self, value: &str) -> Option<String> {
        (value == "accepted").then(|| "key_record_1".to_owned())
    }
    fn routing_keys(&self, bearer: &str) -> RoutingKeys {
        RoutingPepper::new(b"test pepper").routing_keys(bearer)
    }
}

struct Audit;

impl AuditSink for Audit {
    fn record(&self, _: AuditEvent) {}
}

struct Harness {
    app: Router,
    received: Arc<Mutex<Vec<Value>>>,
    _shutdown: oneshot::Sender<()>,
}

async fn start_gateway() -> Harness {
    let received: Arc<Mutex<Vec<Value>>> = Arc::new(Mutex::new(Vec::new()));
    let captured = received.clone();

    let upstream = Router::new().route(
        "/v1/chat/completions",
        post(move |Json(payload): Json<Value>| {
            let captured = captured.clone();
            async move {
                captured.lock().unwrap().push(payload.clone());
                if payload["stream"] == true {
                    let body = concat!(
                        "data: {\"id\":\"chatcmpl-1\",\"object\":\"chat.completion.chunk\",\"model\":\"deepseek\",\"choices\":[{\"index\":0,\"delta\":{\"role\":\"assistant\",\"reasoning_content\":\"step 1 \"},\"finish_reason\":null}]}\n\n",
                        "data: {\"id\":\"chatcmpl-1\",\"object\":\"chat.completion.chunk\",\"model\":\"deepseek\",\"choices\":[{\"index\":0,\"delta\":{\"reasoning_content\":\"step 2\"},\"finish_reason\":null}]}\n\n",
                        "data: {\"id\":\"chatcmpl-1\",\"object\":\"chat.completion.chunk\",\"model\":\"deepseek\",\"choices\":[{\"index\":0,\"delta\":{\"content\":\"answer\"},\"finish_reason\":null}]}\n\n",
                        "data: {\"id\":\"chatcmpl-1\",\"object\":\"chat.completion.chunk\",\"model\":\"deepseek\",\"choices\":[{\"index\":0,\"delta\":{},\"finish_reason\":\"stop\"}],\"usage\":{\"prompt_tokens\":10,\"completion_tokens\":8,\"completion_tokens_details\":{\"reasoning_tokens\":5}}}\n\n",
                        "data: [DONE]\n\n"
                    );
                    (
                        StatusCode::OK,
                        [(header::CONTENT_TYPE, "text/event-stream")],
                        Body::from(body),
                    )
                        .into_response()
                } else {
                    (
                        StatusCode::OK,
                        [(header::CONTENT_TYPE, "application/json")],
                        Body::from(
                            json!({
                                "id": "chatcmpl-1",
                                "object": "chat.completion",
                                "model": "deepseek",
                                "choices": [{
                                    "index": 0,
                                    "message": {
                                        "role": "assistant",
                                        "reasoning_content": "step 1 step 2",
                                        "content": "answer"
                                    },
                                    "finish_reason": "stop"
                                }],
                                "usage": {
                                    "prompt_tokens": 10,
                                    "completion_tokens": 8,
                                    "completion_tokens_details": { "reasoning_tokens": 5 }
                                }
                            })
                            .to_string(),
                        ),
                    )
                        .into_response()
                }
            }
        }),
    );

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr: SocketAddr = listener.local_addr().unwrap();
    let (shutdown_tx, shutdown_rx) = oneshot::channel();
    tokio::spawn(async move {
        let _ = axum::serve(listener, upstream)
            .with_graceful_shutdown(async move {
                let _ = shutdown_rx.await;
            })
            .await;
    });

    let app = router(
        GatewayConfig {
            catalog_model_ids: vec!["deepseek".to_owned()],
            inference_model_ids: vec!["deepseek".to_owned()],
            upstream_base_url: format!("http://{addr}"),
            maximum_body_bytes: 1_024 * 1_024,
            upstream_timeout: Duration::from_secs(5),
            protection: confidential_gateway::protection::ProtectionConfig::default(),
            supported_parameters: Vec::new(),
            provider_feed: None,
        },
        Arc::new(Keys),
        Arc::new(Audit),
        Arc::new(GatewayMetrics::new("test")),
        reqwest::Client::new(),
    );
    Harness {
        app,
        received,
        _shutdown: shutdown_tx,
    }
}

async fn post_json(
    app: &Router,
    path: &str,
    body: &Value,
    auth: (&str, &str),
) -> (StatusCode, Bytes) {
    let request = Request::builder()
        .method("POST")
        .uri(path)
        .header(header::CONTENT_TYPE, "application/json")
        .header(auth.0, auth.1)
        .body(Body::from(body.to_string()))
        .unwrap();
    let response = app.clone().oneshot(request).await.unwrap();
    let status = response.status();
    let bytes = to_bytes(response.into_body(), 1024 * 1024).await.unwrap();
    (status, bytes)
}

#[tokio::test]
async fn chat_completions_normalizes_openrouter_reasoning_and_thinking_params() {
    let h = start_gateway().await;

    // OpenRouter reasoning.effort -> flat reasoning_effort
    let (status, _) = post_json(
        &h.app,
        "/v1/chat/completions",
        &json!({
            "model": "deepseek",
            "messages": [{"role": "user", "content": "hi"}],
            "reasoning": { "effort": "high" }
        }),
        ("authorization", "Bearer accepted"),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let sent = h.received.lock().unwrap().pop().unwrap();
    assert_eq!(sent["reasoning_effort"], "high");
    assert!(sent.get("reasoning").is_none());

    // OpenRouter reasoning.enabled: true -> chat_template_kwargs.thinking: true
    let (status, _) = post_json(
        &h.app,
        "/v1/chat/completions",
        &json!({
            "model": "deepseek",
            "messages": [{"role": "user", "content": "hi"}],
            "reasoning": { "enabled": true }
        }),
        ("authorization", "Bearer accepted"),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let sent = h.received.lock().unwrap().pop().unwrap();
    assert_eq!(sent["chat_template_kwargs"]["thinking"], true);
    assert!(sent.get("reasoning").is_none());

    // OpenRouter reasoning.enabled: false -> reasoning_effort: "none"
    let (status, _) = post_json(
        &h.app,
        "/v1/chat/completions",
        &json!({
            "model": "deepseek",
            "messages": [{"role": "user", "content": "hi"}],
            "reasoning": { "enabled": false }
        }),
        ("authorization", "Bearer accepted"),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let sent = h.received.lock().unwrap().pop().unwrap();
    assert_eq!(sent["reasoning_effort"], "none");

    // Anthropic/DeepSeek thinking object -> reasoning_effort or chat_template_kwargs
    let (status, _) = post_json(
        &h.app,
        "/v1/chat/completions",
        &json!({
            "model": "deepseek",
            "messages": [{"role": "user", "content": "hi"}],
            "thinking": { "type": "enabled", "effort": "max" }
        }),
        ("authorization", "Bearer accepted"),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let sent = h.received.lock().unwrap().pop().unwrap();
    assert_eq!(sent["reasoning_effort"], "max");
    assert!(sent.get("thinking").is_none());

    // Numeric reasoning_effort -> stringified for sgl-model-gateway
    let (status, _) = post_json(
        &h.app,
        "/v1/chat/completions",
        &json!({
            "model": "deepseek",
            "messages": [{"role": "user", "content": "hi"}],
            "reasoning_effort": 30
        }),
        ("authorization", "Bearer accepted"),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let sent = h.received.lock().unwrap().pop().unwrap();
    assert_eq!(sent["reasoning_effort"], "30");

    // Conflicting reasoning + reasoning_effort -> 400
    let (status, _) = post_json(
        &h.app,
        "/v1/chat/completions",
        &json!({
            "model": "deepseek",
            "messages": [{"role": "user", "content": "hi"}],
            "reasoning": { "effort": "high" },
            "reasoning_effort": "low"
        }),
        ("authorization", "Bearer accepted"),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn chat_completions_exclude_reasoning_strips_reasoning_content() {
    let h = start_gateway().await;

    // Non-streaming exclude
    let (status, bytes) = post_json(
        &h.app,
        "/v1/chat/completions",
        &json!({
            "model": "deepseek",
            "messages": [{"role": "user", "content": "hi"}],
            "reasoning": { "effort": "high", "exclude": true }
        }),
        ("authorization", "Bearer accepted"),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let body: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(body["choices"][0]["message"]["content"], "answer");
    assert!(
        body["choices"][0]["message"]
            .get("reasoning_content")
            .is_none()
    );

    // Streaming exclude
    let (status, bytes) = post_json(
        &h.app,
        "/v1/chat/completions",
        &json!({
            "model": "deepseek",
            "stream": true,
            "messages": [{"role": "user", "content": "hi"}],
            "reasoning": { "effort": "high", "exclude": true }
        }),
        ("authorization", "Bearer accepted"),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let text = String::from_utf8(bytes.to_vec()).unwrap();
    assert!(!text.contains("reasoning_content"));
    assert!(text.contains("\"content\":\"answer\""));
}

#[tokio::test]
async fn messages_api_supports_thinking_output_config_history_and_streaming() {
    let h = start_gateway().await;

    // Non-streaming with thinking + output_config + multi-turn thinking history
    let (status, bytes) = post_json(
        &h.app,
        "/v1/messages",
        &json!({
            "model": "deepseek",
            "max_tokens": 128,
            "thinking": { "type": "adaptive" },
            "output_config": { "effort": "high" },
            "messages": [
                { "role": "user", "content": "hi" },
                {
                    "role": "assistant",
                    "content": [
                        { "type": "thinking", "thinking": "prior thought", "signature": "" },
                        { "type": "redacted_thinking", "data": "opaque" },
                        { "type": "text", "text": "hello" }
                    ]
                },
                { "role": "user", "content": "follow up" }
            ]
        }),
        ("x-api-key", "accepted"),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let sent = h.received.lock().unwrap().pop().unwrap();
    assert_eq!(sent["reasoning_effort"], "high");
    assert_eq!(sent["messages"][1]["reasoning_content"], "prior thought");

    let body: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(body["content"][0]["type"], "thinking");
    assert_eq!(body["content"][0]["thinking"], "step 1 step 2");
    assert_eq!(body["content"][1]["type"], "text");
    assert_eq!(body["content"][1]["text"], "answer");

    // Streaming thinking -> text transition
    let (status, bytes) = post_json(
        &h.app,
        "/v1/messages",
        &json!({
            "model": "deepseek",
            "max_tokens": 128,
            "stream": true,
            "thinking": { "type": "enabled", "budget_tokens": 2048 },
            "messages": [{ "role": "user", "content": "hi" }]
        }),
        ("x-api-key", "accepted"),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let sent = h.received.lock().unwrap().pop().unwrap();
    assert_eq!(sent["chat_template_kwargs"]["thinking"], true);

    let sse = String::from_utf8(bytes.to_vec()).unwrap();
    let events: Vec<Value> = sse
        .lines()
        .filter_map(|line| line.strip_prefix("data: "))
        .map(|data| serde_json::from_str(data).unwrap())
        .collect();
    assert!(events.iter().any(|e| {
        e["type"] == "content_block_start"
            && e["index"] == 0
            && e["content_block"]["type"] == "thinking"
            && e["content_block"]["thinking"] == ""
    }));
    assert!(events.iter().any(|e| {
        e["type"] == "content_block_delta"
            && e["index"] == 0
            && e["delta"]["type"] == "thinking_delta"
            && e["delta"]["thinking"] == "step 1 "
    }));
    assert!(events.iter().any(|e| {
        e["type"] == "content_block_delta"
            && e["index"] == 0
            && e["delta"]["type"] == "thinking_delta"
            && e["delta"]["thinking"] == "step 2"
    }));
    assert!(events.iter().any(|e| {
        e["type"] == "content_block_delta"
            && e["index"] == 0
            && e["delta"]["type"] == "signature_delta"
            && e["delta"]["signature"] == ""
    }));
    assert!(events.iter().any(|e| {
        e["type"] == "content_block_start"
            && e["index"] == 1
            && e["content_block"]["type"] == "text"
    }));
    assert!(events.iter().any(|e| {
        e["type"] == "content_block_delta"
            && e["index"] == 1
            && e["delta"]["type"] == "text_delta"
            && e["delta"]["text"] == "answer"
    }));
    // Ensure each content block is stopped exactly once.
    assert_eq!(
        events
            .iter()
            .filter(|e| e["type"] == "content_block_stop" && e["index"] == 0)
            .count(),
        1
    );
    assert_eq!(
        events
            .iter()
            .filter(|e| e["type"] == "content_block_stop" && e["index"] == 1)
            .count(),
        1
    );
}
