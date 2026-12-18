//! Lightweight mock `SGLang` server for gateway-level harness CI tests.
//!
//! Speaks both cleartext HTTP/2 (h2c prior knowledge, as used by
//! `confidential_gateway::inference_client`) and HTTP/1.1 via `axum-server`.
//!
//! Serves `/health`, `/v1/chat/completions`, and `/v1/completions` (both
//! `stream: true` SSE and `stream: false` JSON, returning `"PONG"` by default)
//! while enforcing real `SGLang` / Qwen / `DeepSeek` request constraints so
//! gateway regressions fail fast.

use std::{
    net::SocketAddr,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
};

use async_stream::stream;
use axum::{
    Json, Router,
    body::Body,
    extract::State,
    http::{HeaderValue, Response, StatusCode, header},
    response::IntoResponse,
    routing::{get, post},
};
use bytes::Bytes;
use clap::Parser;
use serde_json::{Map, Value, json};

/// Allowed top-level parameters on `/v1/chat/completions`.
///
/// Intentionally excludes dangerous engine parameters (`chat_template`,
/// `lora_path`, `custom_logit_processor`, `sampling_params`, etc.) and
/// OpenAI/Anthropic client-only fields (`store`, `metadata`, `service_tier`,
/// `context_management`, `previous_response_id`, `prompt_cache_key`, etc.)
/// that the gateway must either reject or strip before forwarding upstream.
const ALLOWED_CHAT_PARAMS: &[&str] = &[
    "cache_salt",
    "chat_template_kwargs",
    "frequency_penalty",
    "logit_bias",
    "logprobs",
    "max_completion_tokens",
    "max_tokens",
    "messages",
    "min_p",
    "modalities",
    "model",
    "n",
    "parallel_tool_calls",
    "presence_penalty",
    "reasoning_effort",
    "repetition_penalty",
    "response_format",
    "seed",
    "stop",
    "stream",
    "stream_options",
    "temperature",
    "tool_choice",
    "tools",
    "top_k",
    "top_logprobs",
    "top_p",
    "user",
];

/// Allowed top-level parameters on `/v1/completions`.
const ALLOWED_COMPLETION_PARAMS: &[&str] = &[
    "best_of",
    "cache_salt",
    "echo",
    "frequency_penalty",
    "logit_bias",
    "logprobs",
    "max_tokens",
    "min_p",
    "model",
    "n",
    "presence_penalty",
    "prompt",
    "repetition_penalty",
    "seed",
    "stop",
    "stream",
    "stream_options",
    "suffix",
    "temperature",
    "top_k",
    "top_p",
    "user",
];

/// Roles accepted by `SGLang` / Qwen / `DeepSeek` chat templates.
/// Notably excludes `"developer"`, which the gateway must normalize to `"system"`.
const ALLOWED_ROLES: &[&str] = &["system", "user", "assistant", "tool"];

/// Keys permitted inside `chat_template_kwargs`.
const ALLOWED_CHAT_TEMPLATE_KWARGS: &[&str] = &[
    "thinking",
    "enable_thinking",
    "clear_thinking",
    "reasoning_effort",
];

#[derive(Parser, Debug)]
#[command(name = "mock_sglang")]
struct Args {
    #[arg(long, default_value = "127.0.0.1:30001")]
    listen: SocketAddr,
    #[arg(long, default_value = "mock-model")]
    model: String,
    #[arg(long, default_value = "PONG")]
    reply: String,
}

#[derive(Clone)]
struct MockState {
    default_model: Arc<str>,
    reply: Arc<str>,
    counter: Arc<AtomicU64>,
}

impl MockState {
    fn new(default_model: impl Into<Arc<str>>, reply: impl Into<Arc<str>>) -> Self {
        Self {
            default_model: default_model.into(),
            reply: reply.into(),
            counter: Arc::new(AtomicU64::new(1)),
        }
    }

    fn next_id(&self, prefix: &str) -> String {
        let n = self.counter.fetch_add(1, Ordering::Relaxed);
        format!("{prefix}-mock-{n}")
    }
}

fn bad_request(message: impl Into<String>) -> Response<Body> {
    let msg = message.into();
    eprintln!("mock_sglang: rejected request (400): {msg}");
    (
        StatusCode::BAD_REQUEST,
        Json(json!({
            "error": {
                "message": msg,
                "type": "invalid_request_error",
                "code": "invalid_request_error"
            }
        })),
    )
        .into_response()
}

fn validate_allowed_params(object: &Map<String, Value>, allowed: &[&str]) -> Result<(), String> {
    for key in object.keys() {
        if !allowed.contains(&key.as_str()) {
            return Err(format!(
                "unsupported or disallowed upstream parameter: `{key}`"
            ));
        }
    }
    Ok(())
}

fn validate_chat_request(object: &Map<String, Value>) -> Result<(), String> {
    validate_allowed_params(object, ALLOWED_CHAT_PARAMS)?;

    let Some(messages) = object.get("messages").and_then(Value::as_array) else {
        return Err("`messages` must be a non-empty array".to_owned());
    };
    if messages.is_empty() {
        return Err("`messages` must not be empty".to_owned());
    }
    for (idx, msg) in messages.iter().enumerate() {
        let Some(msg_obj) = msg.as_object() else {
            return Err(format!("messages[{idx}] must be an object"));
        };
        let Some(role) = msg_obj.get("role").and_then(Value::as_str) else {
            return Err(format!("messages[{idx}].role must be a string"));
        };
        if !ALLOWED_ROLES.contains(&role) {
            return Err(format!(
                "messages[{idx}].role `{role}` is not supported by SGLang chat templates"
            ));
        }
        if let Some(Value::Array(parts)) = msg_obj.get("content") {
            for (part_idx, part) in parts.iter().enumerate() {
                let kind = part.get("type").and_then(Value::as_str);
                if kind != Some("text") {
                    return Err(format!(
                        "messages[{idx}].content[{part_idx}] has unsupported part type `{}`",
                        kind.unwrap_or("<missing>")
                    ));
                }
            }
        }
    }

    if object.get("tool_choice").is_some_and(|v| !v.is_null()) {
        let has_tools = object
            .get("tools")
            .and_then(Value::as_array)
            .is_some_and(|tools| !tools.is_empty());
        if !has_tools {
            return Err("`tool_choice` cannot be set when `tools` is absent or empty".to_owned());
        }
    }

    if let Some(ctk) = object.get("chat_template_kwargs").filter(|v| !v.is_null()) {
        let Some(ctk_obj) = ctk.as_object() else {
            return Err("`chat_template_kwargs` must be a JSON object".to_owned());
        };
        for key in ctk_obj.keys() {
            if !ALLOWED_CHAT_TEMPLATE_KWARGS.contains(&key.as_str()) {
                return Err(format!(
                    "disallowed key `{key}` inside `chat_template_kwargs`"
                ));
            }
        }
    }

    Ok(())
}

fn validate_completion_request(object: &Map<String, Value>) -> Result<(), String> {
    validate_allowed_params(object, ALLOWED_COMPLETION_PARAMS)?;
    if object.get("prompt").is_none_or(Value::is_null) {
        return Err("`prompt` is required".to_owned());
    }
    Ok(())
}

fn stream_option(object: &Map<String, Value>, name: &str) -> bool {
    object
        .get("stream_options")
        .and_then(Value::as_object)
        .and_then(|opts| opts.get(name))
        .and_then(Value::as_bool)
        .unwrap_or(false)
}

fn include_usage(object: &Map<String, Value>) -> bool {
    stream_option(object, "include_usage")
}

/// `stream_options.continuous_usage_stats`: as the worker, the usage so far
/// in each content chunk, the final aggregate still at the end.
fn continuous_usage(object: &Map<String, Value>) -> Option<Value> {
    stream_option(object, "continuous_usage_stats").then(|| {
        json!({
            "prompt_tokens": 16,
            "completion_tokens": 1,
            "total_tokens": 17
        })
    })
}

fn sse_response(chunks: Vec<String>) -> Response<Body> {
    let body = Body::from_stream(stream! {
        for chunk in chunks {
            yield Ok::<Bytes, std::io::Error>(Bytes::from(chunk));
        }
    });
    let mut response = Response::new(body);
    response.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/event-stream"),
    );
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-cache"));
    response
}

async fn health() -> impl IntoResponse {
    (StatusCode::OK, Json(json!({ "status": "ok" })))
}

fn chat_sse_response(
    id: &str,
    model: &str,
    reply: &str,
    with_usage: bool,
    continuous: Option<Value>,
) -> Response<Body> {
    let mut content = json!({
        "id": id,
        "object": "chat.completion.chunk",
        "created": 1_700_000_000_u64,
        "model": model,
        "choices": [{
            "index": 0,
            "delta": { "content": reply },
            "finish_reason": null
        }]
    });
    // A chat chunk has a `usage` member only with continuous usage.
    if let Some(usage) = continuous {
        content["usage"] = usage;
    }
    let mut chunks = vec![
        format!(
            "data: {}\n\n",
            json!({
                "id": id,
                "object": "chat.completion.chunk",
                "created": 1_700_000_000_u64,
                "model": model,
                "choices": [{
                    "index": 0,
                    "delta": { "role": "assistant", "content": "" },
                    "finish_reason": null
                }]
            })
        ),
        format!("data: {content}\n\n"),
        format!(
            "data: {}\n\n",
            json!({
                "id": id,
                "object": "chat.completion.chunk",
                "created": 1_700_000_000_u64,
                "model": model,
                "choices": [{
                    "index": 0,
                    "delta": {},
                    "finish_reason": "stop"
                }]
            })
        ),
    ];
    if with_usage {
        chunks.push(format!(
            "data: {}\n\n",
            json!({
                "id": id,
                "object": "chat.completion.chunk",
                "created": 1_700_000_000_u64,
                "model": model,
                "choices": [],
                "usage": {
                    "prompt_tokens": 16,
                    "completion_tokens": 1,
                    "total_tokens": 17
                }
            })
        ));
    }
    chunks.push("data: [DONE]\n\n".to_owned());
    sse_response(chunks)
}

async fn chat_completions(
    State(state): State<MockState>,
    Json(payload): Json<Value>,
) -> Response<Body> {
    let Some(object) = payload.as_object() else {
        return bad_request("request body must be a JSON object");
    };
    if let Err(err) = validate_chat_request(object) {
        return bad_request(err);
    }

    let model = object
        .get("model")
        .and_then(Value::as_str)
        .unwrap_or(state.default_model.as_ref());
    let id = state.next_id("chatcmpl");
    let reply = state.reply.as_ref();
    let streaming = object
        .get("stream")
        .and_then(Value::as_bool)
        .unwrap_or(false);

    if streaming {
        return chat_sse_response(
            &id,
            model,
            reply,
            include_usage(object),
            continuous_usage(object),
        );
    }

    (
        StatusCode::OK,
        Json(json!({
            "id": id,
            "object": "chat.completion",
            "created": 1_700_000_000_u64,
            "model": model,
            "choices": [{
                "index": 0,
                "message": {
                    "role": "assistant",
                    "content": reply
                },
                "finish_reason": "stop"
            }],
            "usage": {
                "prompt_tokens": 16,
                "completion_tokens": 1,
                "total_tokens": 17
            }
        })),
    )
        .into_response()
}

async fn completions(State(state): State<MockState>, Json(payload): Json<Value>) -> Response<Body> {
    let Some(object) = payload.as_object() else {
        return bad_request("request body must be a JSON object");
    };
    if let Err(err) = validate_completion_request(object) {
        return bad_request(err);
    }

    let model = object
        .get("model")
        .and_then(Value::as_str)
        .unwrap_or(state.default_model.as_ref())
        .to_owned();
    let id = state.next_id("cmpl");
    let reply = state.reply.as_ref().to_owned();
    let streaming = object
        .get("stream")
        .and_then(Value::as_bool)
        .unwrap_or(false);

    if streaming {
        // A text completion chunk always has `usage`: null without
        // continuous usage.
        let usage = continuous_usage(object).unwrap_or(Value::Null);
        let mut chunks = vec![
            format!(
                "data: {}\n\n",
                json!({
                    "id": id,
                    "object": "text_completion",
                    "created": 1_700_000_000_u64,
                    "model": model,
                    "choices": [{
                        "index": 0,
                        "text": reply,
                        "finish_reason": null
                    }],
                    "usage": usage
                })
            ),
            format!(
                "data: {}\n\n",
                json!({
                    "id": id,
                    "object": "text_completion",
                    "created": 1_700_000_000_u64,
                    "model": model,
                    "choices": [{
                        "index": 0,
                        "text": "",
                        "finish_reason": "stop"
                    }],
                    "usage": usage
                })
            ),
        ];
        if include_usage(object) {
            chunks.push(format!(
                "data: {}\n\n",
                json!({
                    "id": id,
                    "object": "text_completion",
                    "created": 1_700_000_000_u64,
                    "model": model,
                    "choices": [],
                    "usage": {
                        "prompt_tokens": 16,
                        "completion_tokens": 1,
                        "total_tokens": 17
                    }
                })
            ));
        }
        chunks.push("data: [DONE]\n\n".to_owned());
        return sse_response(chunks);
    }

    (
        StatusCode::OK,
        Json(json!({
            "id": id,
            "object": "text_completion",
            "created": 1_700_000_000_u64,
            "model": model,
            "choices": [{
                "index": 0,
                "text": reply,
                "finish_reason": "stop"
            }],
            "usage": {
                "prompt_tokens": 16,
                "completion_tokens": 1,
                "total_tokens": 17
            }
        })),
    )
        .into_response()
}

fn app(state: MockState) -> Router {
    Router::new()
        .route("/health", get(health))
        .route("/v1/chat/completions", post(chat_completions))
        .route("/v1/completions", post(completions))
        .with_state(state)
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let args = Args::parse();
    let state = MockState::new(args.model, args.reply);
    eprintln!("mock_sglang: listening on http://{}", args.listen);
    axum_server::bind(args.listen)
        .serve(app(state).into_make_service())
        .await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{body::to_bytes, http::Request};
    use tower::ServiceExt;

    async fn send_post(route: &str, body: &Value) -> (StatusCode, String) {
        let router = app(MockState::new("mock-model", "PONG"));
        let Ok(request) = Request::builder()
            .method("POST")
            .uri(route)
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(body.to_string()))
        else {
            unreachable!("request builder failed");
        };
        let Ok(response) = router.oneshot(request).await;
        let status = response.status();
        let Ok(bytes) = to_bytes(response.into_body(), 1 << 20).await else {
            unreachable!("read body failed");
        };
        (status, String::from_utf8_lossy(&bytes).into_owned())
    }

    #[tokio::test]
    async fn chat_completions_json_and_sse_return_pong() {
        let (status, body) = send_post(
            "/v1/chat/completions",
            &json!({
                "model": "test-model",
                "messages": [
                    {"role": "system", "content": "Be brief."},
                    {"role": "user", "content": "ping"}
                ],
                "stream": false
            }),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        let parsed: Value = serde_json::from_str(&body).unwrap_or(Value::Null);
        assert_eq!(parsed["choices"][0]["message"]["content"], "PONG");
        assert_eq!(parsed["model"], "test-model");

        let (status, sse) = send_post(
            "/v1/chat/completions",
            &json!({
                "model": "test-model",
                "messages": [{"role": "user", "content": "ping"}],
                "stream": true,
                "stream_options": {"include_usage": true}
            }),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert!(sse.contains("\"content\":\"PONG\""));
        assert!(sse.contains("\"total_tokens\":17"));
        assert!(sse.contains("data: [DONE]"));
    }

    #[tokio::test]
    async fn completions_json_and_sse_return_pong() {
        let (status, body) = send_post(
            "/v1/completions",
            &json!({
                "model": "test-model",
                "prompt": "ping",
                "stream": false
            }),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        let parsed: Value = serde_json::from_str(&body).unwrap_or(Value::Null);
        assert_eq!(parsed["choices"][0]["text"], "PONG");

        let (status, sse) = send_post(
            "/v1/completions",
            &json!({
                "model": "test-model",
                "prompt": "ping",
                "stream": true
            }),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert!(sse.contains("\"text\":\"PONG\""));
        assert!(sse.contains("data: [DONE]"));
    }

    /// The `data:` payloads of an SSE body, without `[DONE]`.
    fn frames(sse: &str) -> Vec<Value> {
        sse.lines()
            .filter_map(|line| line.strip_prefix("data: "))
            .filter(|data| *data != "[DONE]")
            .map(|data| serde_json::from_str(data).unwrap_or(Value::Null))
            .collect()
    }

    #[tokio::test]
    async fn continuous_usage_stats_put_usage_in_each_content_chunk() {
        for (route, input) in [
            ("/v1/chat/completions", "messages"),
            ("/v1/completions", "prompt"),
        ] {
            let mut body = json!({"model": "test-model", "stream": true});
            body[input] = if input == "prompt" {
                json!("ping")
            } else {
                json!([{"role": "user", "content": "ping"}])
            };
            let (_, sse) = send_post(route, &body).await;
            for frame in frames(&sse) {
                assert!(frame["usage"].is_null(), "{route}: {frame}");
            }

            body["stream_options"] = json!({"include_usage": true, "continuous_usage_stats": true});
            let (status, sse) = send_post(route, &body).await;
            assert_eq!(status, StatusCode::OK);
            let frames = frames(&sse);
            let content = frames
                .iter()
                .find(|frame| {
                    let choice = &frame["choices"][0];
                    choice["delta"]["content"] == "PONG" || choice["text"] == "PONG"
                })
                .unwrap_or_else(|| panic!("{route}: no content chunk: {sse}"));
            assert_eq!(content["usage"]["completion_tokens"], 1, "{route}");
            let last = frames.last().unwrap_or_else(|| unreachable!());
            assert_eq!(last["choices"], json!([]), "{route}");
            assert_eq!(last["usage"]["total_tokens"], 17, "{route}");
        }
    }

    #[tokio::test]
    async fn rejects_developer_role() {
        let (status, body) = send_post(
            "/v1/chat/completions",
            &json!({
                "model": "test-model",
                "messages": [
                    {"role": "developer", "content": "system prompt"},
                    {"role": "user", "content": "ping"}
                ]
            }),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert!(body.contains("developer"));
    }

    #[tokio::test]
    async fn rejects_tool_choice_without_tools() {
        let (status, body) = send_post(
            "/v1/chat/completions",
            &json!({
                "model": "test-model",
                "messages": [{"role": "user", "content": "ping"}],
                "tool_choice": "auto"
            }),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert!(body.contains("tool_choice"));

        let (status, _) = send_post(
            "/v1/chat/completions",
            &json!({
                "model": "test-model",
                "messages": [{"role": "user", "content": "ping"}],
                "tools": [],
                "tool_choice": "auto"
            }),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);

        let (status, _) = send_post(
            "/v1/chat/completions",
            &json!({
                "model": "test-model",
                "messages": [{"role": "user", "content": "ping"}],
                "tools": [{"type": "function", "function": {"name": "noop"}}],
                "tool_choice": "auto"
            }),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
    }

    #[tokio::test]
    async fn rejects_dangerous_and_unlisted_parameters() {
        for (key, value) in [
            ("chat_template", json!("{{ evil }}")),
            ("lora_path", json!("/tmp/lora")),
            ("store", json!(true)),
            ("metadata", json!({"user": "x"})),
            ("service_tier", json!("default")),
            ("context_management", json!({"edits": []})),
        ] {
            let mut payload = json!({
                "model": "test-model",
                "messages": [{"role": "user", "content": "ping"}]
            });
            payload[key] = value;
            let (status, body) = send_post("/v1/chat/completions", &payload).await;
            assert_eq!(
                status,
                StatusCode::BAD_REQUEST,
                "expected 400 for `{key}`, got {status}: {body}"
            );
            assert!(body.contains(key));
        }
    }

    #[tokio::test]
    async fn rejects_disallowed_chat_template_kwargs_and_non_text_parts() {
        let (status, _) = send_post(
            "/v1/chat/completions",
            &json!({
                "model": "test-model",
                "messages": [{"role": "user", "content": "ping"}],
                "chat_template_kwargs": {"chat_template": "evil"}
            }),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);

        let (status, _) = send_post(
            "/v1/chat/completions",
            &json!({
                "model": "test-model",
                "messages": [{
                    "role": "user",
                    "content": [{"type": "image_url", "image_url": {"url": "https://example.invalid/a.png"}}]
                }]
            }),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
    }
}
