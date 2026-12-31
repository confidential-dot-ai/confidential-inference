//! Minimal end-to-end gateway contract tests covering the full request and
//! response shape of `/v1/chat/completions`, `/v1/responses`, and `/v1/messages`,
//! with special focus on thinking/reasoning, streaming, tools, and images.
#![allow(clippy::unwrap_used)]

use std::{
    collections::BTreeMap,
    fmt::Write as _,
    sync::{Arc, Mutex},
    time::Duration,
};

use axum::{
    Json, Router,
    body::Body,
    http::{Request, StatusCode, header},
    response::IntoResponse,
    routing::post,
};
use confidential_gateway::routing_key::{RoutingKeys, RoutingPepper};
use confidential_gateway::{
    ApiKeyVerifier, AuditEvent, AuditSink, GatewayConfig,
    metrics::GatewayMetrics,
    protection::ProtectionConfig,
    router_with_usage,
    usage::{MAX_PENDING_EVENTS, Model, Recorder},
};
use serde_json::{Value, json};
use tower::ServiceExt;

const PUBLIC_MODEL: &str = "public-model";
const BACKEND_MODEL: &str = "backend-model";

struct Keys;
impl ApiKeyVerifier for Keys {
    fn verify_bearer(&self, key: &str) -> Option<String> {
        (key == "accepted").then(|| "key-1".into())
    }
    fn routing_keys(&self, bearer: &str) -> RoutingKeys {
        RoutingPepper::new(b"test pepper").routing_keys(bearer)
    }
}

#[derive(Default)]
struct NoopAudit;
impl AuditSink for NoopAudit {
    fn record(&self, _: AuditEvent) {}
}

struct Harness {
    app: Router,
    received: Arc<Mutex<Vec<Value>>>,
}

fn mock_chat_json() -> Value {
    json!({
        "id": "chatcmpl-shape",
        "object": "chat.completion",
        "model": BACKEND_MODEL,
        "choices": [{
            "index": 0,
            "message": {
                "role": "assistant",
                "reasoning_content": "step-by-step",
                "content": "final-answer",
                "tool_calls": [{
                    "id": "call_1",
                    "type": "function",
                    "function": {"name": "get_time", "arguments": "{\"tz\":\"UTC\"}"}
                }]
            },
            "finish_reason": "tool_calls"
        }],
        "usage": {
            "prompt_tokens": 20,
            "prompt_tokens_details": {"cached_tokens": 5},
            "completion_tokens": 12,
            "completion_tokens_details": {"reasoning_tokens": 7},
            "total_tokens": 32
        }
    })
}

fn mock_chat_stream() -> String {
    let chunks = [
        json!({"model": BACKEND_MODEL, "choices": [{"index": 0, "delta": {"role": "assistant", "reasoning_content": "step-1"}, "finish_reason": null}]}),
        json!({"model": BACKEND_MODEL, "choices": [{"index": 0, "delta": {"content": "final-answer"}, "finish_reason": null}]}),
        json!({"model": BACKEND_MODEL, "choices": [{"index": 0, "delta": {"tool_calls": [{"index": 0, "id": "call_1", "function": {"name": "get_time", "arguments": "{\"tz\":\"UTC\"}"}}]}, "finish_reason": "tool_calls"}]}),
        json!({"model": BACKEND_MODEL, "choices": [], "usage": mock_chat_json()["usage"]}),
    ];
    let mut out = String::new();
    for chunk in chunks {
        let _ = write!(out, "data: {chunk}\n\n");
    }
    out.push_str("data: [DONE]\n\n");
    out
}

async fn harness() -> Harness {
    let received = Arc::new(Mutex::new(Vec::new()));
    let captured = Arc::clone(&received);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let app = Router::new().route(
            "/v1/chat/completions",
            post(move |Json(body): Json<Value>| {
                let captured = Arc::clone(&captured);
                async move {
                    let streaming = body["stream"] == true;
                    captured.lock().unwrap().push(body);
                    if streaming {
                        (
                            [(header::CONTENT_TYPE, "text/event-stream")],
                            Body::from(mock_chat_stream()),
                        )
                            .into_response()
                    } else {
                        Json(mock_chat_json()).into_response()
                    }
                }
            }),
        );
        let _ = axum::serve(listener, app).await;
    });

    let metrics = Arc::new(GatewayMetrics::new("test"));
    let models = BTreeMap::from([(
        PUBLIC_MODEL.to_owned(),
        Model {
            served_model: BACKEND_MODEL.into(),
            served_models: Vec::new(),
            model_revision: "rev-1".into(),
        },
    )]);
    let recorder = Recorder::new("gw-test", models, MAX_PENDING_EVENTS, metrics.clone());
    let app = router_with_usage(
        GatewayConfig {
            catalog_model_ids: vec![PUBLIC_MODEL.into()],
            inference_model_ids: vec![PUBLIC_MODEL.into()],
            upstream_base_url: format!("http://{address}"),
            maximum_body_bytes: 1 << 20,
            upstream_timeout: Duration::from_secs(5),
            protection: ProtectionConfig::default(),
            supported_parameters: Vec::new(),
            provider_feed: None,
        },
        Arc::new(Keys),
        Arc::new(NoopAudit),
        metrics,
        reqwest::Client::new(),
        Some(recorder),
    );
    Harness { app, received }
}

async fn post_json(h: &Harness, route: &str, body: &Value) -> (StatusCode, Vec<u8>) {
    let req = Request::builder()
        .method("POST")
        .uri(route)
        .header(header::CONTENT_TYPE, "application/json")
        .header(header::AUTHORIZATION, "Bearer accepted")
        .body(Body::from(body.to_string()))
        .unwrap();
    let resp = h.app.clone().oneshot(req).await.unwrap();
    let status = resp.status();
    let bytes = axum::body::to_bytes(resp.into_body(), 1 << 20)
        .await
        .unwrap()
        .to_vec();
    (status, bytes)
}

#[tokio::test]
async fn chat_completions_standardizes_all_reasoning_shapes() {
    let h = harness().await;
    let base = json!({"model": PUBLIC_MODEL, "messages": [{"role": "user", "content": "hi"}]});

    // 1. Default: no thinking kwargs injected.
    let (status, _) = post_json(&h, "/v1/chat/completions", &base).await;
    assert_eq!(status, StatusCode::OK);
    // 2. reasoning_effort string tier.
    let mut b = base.clone();
    b["reasoning_effort"] = json!("low");
    assert_eq!(
        post_json(&h, "/v1/chat/completions", &b).await.0,
        StatusCode::OK
    );
    // 3. reasoning_effort numeric budget -> moved into chat_template_kwargs.
    let mut b = base.clone();
    b["reasoning_effort"] = json!(30);
    assert_eq!(
        post_json(&h, "/v1/chat/completions", &b).await.0,
        StatusCode::OK
    );
    // 4. thinking object -> normalized & stripped from top level.
    let mut b = base.clone();
    b["thinking"] = json!({"type": "enabled", "effort": "high"});
    assert_eq!(
        post_json(&h, "/v1/chat/completions", &b).await.0,
        StatusCode::OK
    );
    // 5. reasoning object -> normalized & stripped from top level.
    let mut b = base.clone();
    b["reasoning"] = json!({"effort": "max"});
    assert_eq!(
        post_json(&h, "/v1/chat/completions", &b).await.0,
        StatusCode::OK
    );
    // 6. reasoning_effort "none" -> thinking false.
    let mut b = base.clone();
    b["reasoning_effort"] = json!("none");
    assert_eq!(
        post_json(&h, "/v1/chat/completions", &b).await.0,
        StatusCode::OK
    );
    // 7. Invalid boolean reasoning_effort -> 400.
    let mut bad = base.clone();
    bad["reasoning_effort"] = json!(true);
    let (status, bytes) = post_json(&h, "/v1/chat/completions", &bad).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let err: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(err["error"]["code"], "invalid_reasoning_parameter");

    let sent = h.received.lock().unwrap();
    assert_eq!(sent.len(), 6);
    assert!(sent[0].get("chat_template_kwargs").is_none());
    assert_eq!(sent[1]["reasoning_effort"], "low");
    assert_eq!(sent[1]["chat_template_kwargs"]["thinking"], true);
    assert_eq!(sent[2]["reasoning_effort"], "30");
    assert_eq!(sent[2]["chat_template_kwargs"]["reasoning_effort"], 30);
    assert_eq!(sent[2]["chat_template_kwargs"]["thinking"], true);
    assert!(sent[3].get("thinking").is_none());
    assert_eq!(sent[3]["reasoning_effort"], "high");
    assert_eq!(sent[3]["chat_template_kwargs"]["thinking"], true);
    assert!(sent[4].get("reasoning").is_none());
    assert_eq!(sent[4]["reasoning_effort"], "max");
    assert_eq!(sent[5]["reasoning_effort"], "none");
    assert_eq!(sent[5]["chat_template_kwargs"]["thinking"], false);
}

#[tokio::test]
async fn responses_full_shape_json_stream_images_tools_and_reasoning() {
    let h = harness().await;
    let body = json!({
        "model": PUBLIC_MODEL,
        "instructions": "Be brief.",
        "reasoning": {"effort": "xhigh", "summary": "concise"},
        "max_output_tokens": 256,
        "text": {"format": {"type": "json_object"}},
        "tools": [{"type": "function", "name": "get_time", "parameters": {"type": "object"}}],
        "tool_choice": {"type": "function", "name": "get_time"},
        "input": [
            {"type": "message", "role": "user", "content": [
                {"type": "input_text", "text": "describe"}
            ]},
            {"type": "reasoning", "content": [{"type": "reasoning_text", "text": "prior-thought"}]},
            {"type": "function_call", "call_id": "call_0", "name": "get_time", "arguments": "{}"},
            {"type": "function_call_output", "call_id": "call_0", "output": "12:00"}
        ]
    });
    let (status, bytes) = post_json(&h, "/v1/responses", &body).await;
    assert_eq!(status, StatusCode::OK);
    let resp: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(resp["object"], "response");
    assert_eq!(resp["model"], PUBLIC_MODEL);
    assert_eq!(resp["output"][0]["type"], "reasoning");
    assert_eq!(resp["output"][0]["content"][0]["text"], "step-by-step");
    assert_eq!(resp["output"][1]["type"], "message");
    assert_eq!(resp["output"][1]["content"][0]["text"], "final-answer");
    assert_eq!(resp["output"][2]["type"], "function_call");
    assert_eq!(resp["output"][2]["name"], "get_time");
    assert_eq!(
        resp["usage"]["output_tokens_details"]["reasoning_tokens"],
        7
    );

    // Streaming Responses.
    let mut stream_body = body.clone();
    stream_body["stream"] = json!(true);
    let (status, bytes) = post_json(&h, "/v1/responses", &stream_body).await;
    assert_eq!(status, StatusCode::OK);
    let sse = String::from_utf8(bytes).unwrap();
    assert!(sse.contains("event: response.created\n"));
    assert!(sse.contains("event: response.reasoning_text.delta\n"));
    assert!(sse.contains("event: response.output_text.delta\n"));
    assert!(sse.contains("event: response.function_call_arguments.delta\n"));
    assert!(sse.contains("event: response.completed\n"));
    assert!(!sse.contains("[DONE]"));

    let sent = h.received.lock().unwrap();
    assert_eq!(sent[0]["messages"][0]["role"], "system");
    assert_eq!(sent[0]["messages"][1]["content"][0]["text"], "describe");
    assert_eq!(sent[0]["messages"][2]["reasoning_content"], "prior-thought");
    assert_eq!(sent[0]["messages"][3]["role"], "tool");
    assert_eq!(sent[0]["reasoning_effort"], "xhigh");
    assert_eq!(sent[0]["response_format"]["type"], "json_object");
}

#[tokio::test]
async fn messages_full_shape_json_stream_tools_and_thinking() {
    let h = harness().await;
    let body = json!({
        "model": PUBLIC_MODEL,
        "max_tokens": 2048,
        "system": "Be brief.",
        "thinking": {"type": "enabled", "budget_tokens": 1024},
        "output_config": {"effort": "high"},
        "tools": [{"name": "get_time", "input_schema": {"type": "object"}}],
        "tool_choice": {"type": "tool", "name": "get_time"},
        "messages": [
            {"role": "user", "content": [
                {"type": "text", "text": "describe"}
            ]},
            {"role": "assistant", "content": [
                {"type": "thinking", "thinking": "prior-thought", "signature": ""},
                {"type": "text", "text": "ok"}
            ]},
            {"role": "user", "content": "now call tool"}
        ]
    });
    let (status, bytes) = post_json(&h, "/v1/messages", &body).await;
    assert_eq!(status, StatusCode::OK);
    let resp: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(resp["type"], "message");
    assert_eq!(resp["model"], PUBLIC_MODEL);
    assert_eq!(resp["content"][0]["type"], "thinking");
    assert_eq!(resp["content"][0]["thinking"], "step-by-step");
    assert_eq!(resp["content"][1]["type"], "text");
    assert_eq!(resp["content"][1]["text"], "final-answer");
    assert_eq!(resp["content"][2]["type"], "tool_use");
    assert_eq!(resp["content"][2]["name"], "get_time");

    // Streaming Messages.
    let mut stream_body = body.clone();
    stream_body["thinking"] = json!({"type": "adaptive"});
    stream_body["stream"] = json!(true);
    let (status, bytes) = post_json(&h, "/v1/messages", &stream_body).await;
    assert_eq!(status, StatusCode::OK);
    let sse = String::from_utf8(bytes).unwrap();
    assert!(sse.contains("event: message_start\n"));
    assert!(sse.contains("\"thinking_delta\""));
    assert!(sse.contains("\"text_delta\""));
    assert!(sse.contains("\"input_json_delta\""));
    assert!(sse.contains("event: message_delta\n"));
    assert!(sse.contains("event: message_stop\n"));

    let sent = h.received.lock().unwrap();
    assert_eq!(sent[0]["messages"][0]["role"], "system");
    assert_eq!(sent[0]["messages"][1]["content"][0]["text"], "describe");
    assert_eq!(sent[0]["messages"][2]["reasoning_content"], "prior-thought");
    assert_eq!(sent[0]["reasoning_effort"], "high");
    assert_eq!(
        sent[0]["chat_template_kwargs"],
        json!({"thinking": true, "enable_thinking": true})
    );
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn non_text_modalities_are_rejected_across_all_apis() {
    let h = harness().await;

    // Chat Completions: base64 image_url, https image_url, input_audio, file, video_url, non-text/empty modalities, audio output.
    for body in [
        json!({
            "model": PUBLIC_MODEL,
            "messages": [{"role": "user", "content": [
                {"type": "text", "text": "describe"},
                {"type": "image_url", "image_url": {"url": "data:image/png;base64,aGVsbG8="}}
            ]}]
        }),
        json!({
            "model": PUBLIC_MODEL,
            "messages": [{"role": "user", "content": [
                {"type": "image_url", "image_url": {"url": "https://example.com/a.png"}}
            ]}]
        }),
        json!({
            "model": PUBLIC_MODEL,
            "messages": [{"role": "user", "content": [
                {"type": "input_audio", "input_audio": {"data": "AAAA", "format": "wav"}}
            ]}]
        }),
        json!({
            "model": PUBLIC_MODEL,
            "messages": [{"role": "user", "content": [
                {"type": "file", "file": {"filename": "a.pdf", "file_data": "data:application/pdf;base64,AAAA"}}
            ]}]
        }),
        json!({
            "model": PUBLIC_MODEL,
            "messages": [{"role": "user", "content": [
                {"type": "video_url", "video_url": {"url": "https://example.com/v.mp4"}}
            ]}]
        }),
        json!({
            "model": PUBLIC_MODEL,
            "messages": [{"role": "user", "content": "hi"}],
            "modalities": ["text", "audio"]
        }),
        json!({
            "model": PUBLIC_MODEL,
            "messages": [{"role": "user", "content": "hi"}],
            "modalities": []
        }),
        json!({
            "model": PUBLIC_MODEL,
            "messages": [{"role": "user", "content": "hi"}],
            "modalities": "audio"
        }),
        json!({
            "model": PUBLIC_MODEL,
            "messages": [{"role": "user", "content": "hi"}],
            "audio": {"voice": "alloy", "format": "wav"}
        }),
    ] {
        let (status, bytes) = post_json(&h, "/v1/chat/completions", &body).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        let resp: Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(resp["error"]["code"], "unsupported_modality");
    }

    // Malformed content parts return invalid_chat_content rather than unsupported_modality.
    for body in [
        json!({
            "model": PUBLIC_MODEL,
            "messages": [{"role": "user", "content": {"type": "image_url"}}]
        }),
        json!({
            "model": PUBLIC_MODEL,
            "messages": [{"role": "user", "content": [{}]}]
        }),
    ] {
        let (status, bytes) = post_json(&h, "/v1/chat/completions", &body).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        let resp: Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(resp["error"]["code"], "invalid_chat_content");
    }

    // Messages API: image block (top-level and inside tool_result).
    for body in [
        json!({
            "model": PUBLIC_MODEL,
            "max_tokens": 64,
            "messages": [{"role": "user", "content": [
                {"type": "image", "source": {"type": "base64", "media_type": "image/png", "data": "aGVsbG8="}}
            ]}]
        }),
        json!({
            "model": PUBLIC_MODEL,
            "max_tokens": 64,
            "messages": [
                {"role": "assistant", "content": [{"type": "tool_use", "id": "call-1", "name": "f", "input": {}}]},
                {"role": "user", "content": [{"type": "tool_result", "tool_use_id": "call-1", "content": [
                    {"type": "image", "source": {"type": "base64", "media_type": "image/png", "data": "aGVsbG8="}}
                ]}]}
            ]
        }),
    ] {
        let (status, bytes) = post_json(&h, "/v1/messages", &body).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        let resp: Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(resp["type"], "error");
        assert_eq!(resp["error"]["type"], "invalid_request_error");
        assert_eq!(resp["error"]["message"], "unsupported_modality");
    }

    // Responses API: input_image (top-level and inside function_call_output), input_audio, input_file.
    for body in [
        json!({
            "model": PUBLIC_MODEL,
            "input": [{"role": "user", "content": [
                {"type": "input_text", "text": "describe"},
                {"type": "input_image", "image_url": "data:image/png;base64,aGVsbG8="}
            ]}]
        }),
        json!({
            "model": PUBLIC_MODEL,
            "input": [
                {"type": "function_call", "call_id": "call_0", "name": "f", "arguments": "{}"},
                {"type": "function_call_output", "call_id": "call_0", "output": [
                    {"type": "input_image", "image_url": "data:image/png;base64,aGVsbG8="}
                ]}
            ]
        }),
        json!({
            "model": PUBLIC_MODEL,
            "input": [{"role": "user", "content": [
                {"type": "input_audio", "input_audio": {"data": "AAAA", "format": "wav"}}
            ]}]
        }),
        json!({
            "model": PUBLIC_MODEL,
            "input": [{"role": "user", "content": [
                {"type": "input_file", "filename": "a.pdf", "file_data": "AAAA"}
            ]}]
        }),
    ] {
        let (status, bytes) = post_json(&h, "/v1/responses", &body).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        let resp: Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(resp["error"]["code"], "unsupported_modality");
    }

    // Nothing reached the inference upstream.
    assert!(h.received.lock().unwrap().is_empty());

    // Text-only Chat Completions with array content, modalities: ["text"], and assistant refusal history passes.
    let (status, _) = post_json(
        &h,
        "/v1/chat/completions",
        &json!({
            "model": PUBLIC_MODEL,
            "modalities": ["text"],
            "messages": [
                {"role": "user", "content": [{"type": "text", "text": "hello"}]},
                {"role": "assistant", "content": [{"type": "refusal", "refusal": "cannot comply"}]},
                {"role": "user", "content": "ok then"}
            ]
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let sent = h.received.lock().unwrap();
    assert_eq!(sent.len(), 1);
    assert_eq!(
        sent[0]["messages"][1]["content"][0],
        json!({"type": "text", "text": "cannot comply"})
    );
}
