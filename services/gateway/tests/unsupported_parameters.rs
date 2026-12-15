//! `supportedParameters` of the gateway settings: a request that sets an
//! unlisted parameter, a disallowed value, or a disallowed `chat_template_kwargs`
//! key gets 400 `unsupported_parameter` before it reaches the router, on every
//! inference API.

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
    settings::{SupportedParameter, default_supported_parameters},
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

/// The parameters of recipe deepseek-v41-flash-262k-4xb200: the standard
/// `OpenAI` allowlist with constrained values for `n`, `best_of`, `min_p`,
/// `logprobs`, and `top_logprobs`.
fn parameters() -> Vec<SupportedParameter> {
    let constraints: &[(&str, Value)] = &[
        ("n", json!([1])),
        ("best_of", json!([1])),
        ("min_p", json!([0])),
        ("logprobs", json!([false])),
        ("top_logprobs", json!([0])),
    ];
    default_supported_parameters()
        .into_iter()
        .map(|mut param| {
            if let Some((_, allowed)) = constraints.iter().find(|(name, _)| *name == param.name) {
                param.allowed =
                    serde_json::from_value(allowed.clone()).unwrap_or_else(|_| unreachable!());
            }
            param
        })
        .collect()
}

async fn spawn_upstream(
    hits: Arc<AtomicUsize>,
    forwarded: Arc<std::sync::Mutex<Vec<Value>>>,
) -> SocketAddr {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .unwrap_or_else(|_| unreachable!());
    let address = listener.local_addr().unwrap_or_else(|_| unreachable!());
    let answer = move |Json(value): Json<Value>| {
        let hits = Arc::clone(&hits);
        let forwarded = Arc::clone(&forwarded);
        async move {
            hits.fetch_add(1, Ordering::SeqCst);
            if let Ok(mut guard) = forwarded.lock() {
                guard.push(value.clone());
            }
            Json(json!({
                "id":"response-1","object":"chat.completion","model":value["model"],
                "choices":[{"index":0,"message":{"role":"assistant","content":"ok"},"text":"ok","finish_reason":"stop"}],
                "output":[],"status":"completed",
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
    forwarded: Arc<std::sync::Mutex<Vec<Value>>>,
    metrics: Arc<GatewayMetrics>,
}

async fn gateway() -> Gateway {
    gateway_with(parameters()).await
}

async fn gateway_with(supported_parameters: Vec<SupportedParameter>) -> Gateway {
    let hits = Arc::new(AtomicUsize::new(0));
    let forwarded = Arc::new(std::sync::Mutex::new(Vec::new()));
    let address = spawn_upstream(hits.clone(), forwarded.clone()).await;
    let metrics = Arc::new(GatewayMetrics::new("test"));
    let app = router(
        GatewayConfig {
            catalog_model_ids: vec!["deepseek".to_owned()],
            inference_model_ids: vec!["deepseek".to_owned()],
            upstream_base_url: format!("http://{address}"),
            maximum_body_bytes: 1_024 * 1_024,
            upstream_timeout: Duration::from_secs(5),
            protection: confidential_gateway::protection::ProtectionConfig::default(),
            supported_parameters,
            provider_feed: None,
        },
        Arc::new(Keys),
        Arc::new(Audit),
        metrics.clone(),
        reqwest::Client::new(),
    );
    Gateway {
        app,
        hits,
        forwarded,
        metrics,
    }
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

fn with(base: &Value, extra: &Value) -> Value {
    let mut body = base.clone();
    for (key, value) in extra.as_object().unwrap_or_else(|| unreachable!()) {
        body[key] = value.clone();
    }
    body
}

fn chat() -> Value {
    json!({"model":"deepseek","messages":[{"role":"user","content":"PRIVATE_PROMPT"}]})
}

fn completions() -> Value {
    json!({"model":"deepseek","prompt":"PRIVATE_PROMPT"})
}

fn responses() -> Value {
    json!({"model":"deepseek","input":"PRIVATE_PROMPT"})
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn refused_values_get_400_before_the_router() {
    let gateway = gateway().await;
    let cases = [
        ("/v1/chat/completions", chat(), json!({"n":2}), "n"),
        (
            "/v1/chat/completions",
            chat(),
            json!({"min_p":0.05}),
            "min_p",
        ),
        (
            "/v1/chat/completions",
            chat(),
            json!({"logprobs":true}),
            "logprobs",
        ),
        (
            "/v1/chat/completions",
            chat(),
            json!({"top_logprobs":5}),
            "top_logprobs",
        ),
        ("/v1/completions", completions(), json!({"n":4}), "n"),
        (
            "/v1/completions",
            completions(),
            json!({"best_of":2}),
            "best_of",
        ),
        // A completions `logprobs` is a count; 0 still returns logprobs.
        (
            "/v1/completions",
            completions(),
            json!({"logprobs":0}),
            "logprobs",
        ),
        (
            "/v1/completions",
            completions(),
            json!({"min_p":"0.1"}),
            "min_p",
        ),
        (
            "/v1/responses",
            responses(),
            json!({"top_logprobs":3}),
            "top_logprobs",
        ),
        ("/v1/responses", responses(), json!({"min_p":0.2}), "min_p"),
        (
            "/v1/responses",
            responses(),
            json!({"include":["message.output_text.logprobs"]}),
            "logprobs",
        ),
        // Template-engine and arbitrary unlisted parameters are refused fail-closed.
        (
            "/v1/chat/completions",
            chat(),
            json!({"chat_template":"{{ 7 * 7 }}"}),
            "chat_template",
        ),
        (
            "/v1/chat/completions",
            chat(),
            json!({"chat_template_kwargs":{"evil":"{{ 7 * 7 }}"}}),
            "chat_template_kwargs",
        ),
        (
            "/v1/chat/completions",
            chat(),
            json!({"chat_template_kwargs":"not-an-object"}),
            "chat_template_kwargs",
        ),
        (
            "/v1/chat/completions",
            chat(),
            json!({"lora_path":"/etc/passwd"}),
            "lora_path",
        ),
        (
            "/v1/chat/completions",
            chat(),
            json!({"custom_logit_processor":"evil"}),
            "custom_logit_processor",
        ),
        (
            "/v1/chat/completions",
            chat(),
            json!({"sampling_params":{"temperature":0.1}}),
            "sampling_params",
        ),
        (
            "/v1/completions",
            completions(),
            json!({"chat_template":"{{ 7 * 7 }}"}),
            "chat_template",
        ),
    ];
    for (route, base, extra, name) in &cases {
        let (status, body) = send(&gateway, route, &with(base, extra)).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{route} {extra}");
        assert_eq!(
            body["error"]["code"], "unsupported_parameter",
            "{route} {extra}"
        );
        let message = body["error"]["message"].as_str().unwrap_or_default();
        assert!(
            message.contains(&format!("`{name}`")),
            "{route} {extra}: {message}"
        );
        // The answer names the parameter, never the request's content.
        assert!(!body.to_string().contains("PRIVATE_PROMPT"));
    }
    assert_eq!(gateway.hits.load(Ordering::SeqCst), 0);
    let metrics = gateway.metrics.render_prometheus();
    let line = metrics
        .lines()
        .find(|line| line.contains("unsupported_parameter") && !line.starts_with('#'))
        .unwrap_or_else(|| unreachable!("no unsupported_parameter rejection: {metrics}"));
    assert!(line.ends_with(&format!(" {}", cases.len())), "{line}");
}

#[tokio::test]
async fn the_built_in_default_refuses_log_probabilities_and_more_choices() {
    let gateway = gateway_with(Vec::new()).await;
    let refused = [
        (
            "/v1/chat/completions",
            chat(),
            json!({"logprobs":true}),
            "logprobs",
        ),
        (
            "/v1/chat/completions",
            chat(),
            json!({"top_logprobs":5}),
            "top_logprobs",
        ),
        ("/v1/chat/completions", chat(), json!({"n":2}), "n"),
        (
            "/v1/completions",
            completions(),
            json!({"logprobs":0}),
            "logprobs",
        ),
        (
            "/v1/completions",
            completions(),
            json!({"best_of":2}),
            "best_of",
        ),
        (
            "/v1/responses",
            responses(),
            json!({"include":["message.output_text.logprobs"]}),
            "logprobs",
        ),
    ];
    for (route, base, extra, name) in &refused {
        let (status, body) = send(&gateway, route, &with(base, extra)).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{route} {extra}");
        assert_eq!(
            body["error"]["code"], "unsupported_parameter",
            "{route} {extra}"
        );
        let message = body["error"]["message"].as_str().unwrap_or_default();
        assert!(
            message.contains(&format!("`{name}`")),
            "{route} {extra}: {message}"
        );
    }
    assert_eq!(gateway.hits.load(Ordering::SeqCst), 0);
    let allowed = [
        (
            "/v1/chat/completions",
            chat(),
            json!({"n":1,"logprobs":false,"top_logprobs":0,"min_p":0.05}),
        ),
        (
            "/v1/completions",
            completions(),
            json!({"n":1.0,"best_of":1,"logprobs":null}),
        ),
    ];
    for (route, base, extra) in &allowed {
        let (status, body) = send(&gateway, route, &with(base, extra)).await;
        assert_eq!(status, StatusCode::OK, "{route} {extra}: {body}");
    }
    assert_eq!(gateway.hits.load(Ordering::SeqCst), allowed.len());
}

#[tokio::test]
async fn absent_null_and_allowed_values_pass() {
    let gateway = gateway().await;
    let cases = [
        ("/v1/chat/completions", chat(), json!({})),
        (
            "/v1/chat/completions",
            chat(),
            json!({"n":1,"min_p":0,"logprobs":false,"top_logprobs":0}),
        ),
        (
            "/v1/chat/completions",
            chat(),
            json!({"n":1.0,"min_p":0.0,"logprobs":null,"top_logprobs":null}),
        ),
        (
            "/v1/completions",
            completions(),
            json!({"n":1,"best_of":1,"logprobs":null}),
        ),
        (
            "/v1/responses",
            responses(),
            json!({"top_logprobs":0,"include":["reasoning.encrypted_content"]}),
        ),
    ];
    for (route, base, extra) in &cases {
        let (status, body) = send(&gateway, route, &with(base, extra)).await;
        assert_eq!(status, StatusCode::OK, "{route} {extra}: {body}");
    }
    assert_eq!(gateway.hits.load(Ordering::SeqCst), cases.len());
}

#[tokio::test]
async fn messages_never_forward_a_listed_parameter() {
    // The Messages API builds a fresh upstream payload from known fields only,
    // so unrecognized fields (including Chat parameters like `n`) are stripped
    // and never reach the upstream worker.
    let gateway = gateway().await;
    let base =
        json!({"model":"deepseek","max_tokens":16,"messages":[{"role":"user","content":"hi"}]});
    let (status, _) = send(&gateway, "/v1/messages", &with(&base, &json!({"n":2}))).await;
    assert_eq!(status, StatusCode::OK);
    {
        let forwarded = gateway.forwarded.lock().unwrap_or_else(|_| unreachable!());
        assert_eq!(forwarded.len(), 1);
        assert!(forwarded[0].get("n").is_none());
    }
    let (status, _) = send(&gateway, "/v1/messages", &base).await;
    assert_eq!(status, StatusCode::OK);
}

#[tokio::test]
async fn responses_strips_builtin_tools_for_codex_compat() {
    let gateway = gateway().await;
    let (status, body) = send(
        &gateway,
        "/v1/responses",
        &with(
            &responses(),
            &json!({
                "tools": [
                    {"type": "web_search"},
                    {"type": "function", "name": "shell", "parameters": {"type": "object"}}
                ]
            }),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let forwarded = gateway.forwarded.lock().unwrap_or_else(|_| unreachable!());
    assert_eq!(forwarded.len(), 1);
    let tools = forwarded[0]["tools"]
        .as_array()
        .unwrap_or_else(|| unreachable!());
    assert_eq!(tools.len(), 1);
    assert_eq!(tools[0]["function"]["name"], "shell");
}

#[tokio::test]
async fn benign_unlisted_openai_sdk_parameters_are_stripped_and_pass() {
    let gateway = gateway().await;
    let (status, body) = send(
        &gateway,
        "/v1/chat/completions",
        &with(
            &chat(),
            &json!({
                "store": false,
                "metadata": {"source": "pi"},
                "prompt_cache_key": "abc",
                "safety_identifier": "user-1",
                "SECRET_KEY_NAME": 1,
                "unknown_null": null,
                "lora_path": null
            }),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");

    let (status, body) = send(
        &gateway,
        "/v1/completions",
        &with(
            &completions(),
            &json!({"store": false, "unknown_null": null}),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(gateway.hits.load(Ordering::SeqCst), 2);

    let forwarded = gateway.forwarded.lock().unwrap_or_else(|_| unreachable!());
    assert_eq!(forwarded.len(), 2);
    for key in [
        "store",
        "metadata",
        "prompt_cache_key",
        "safety_identifier",
        "SECRET_KEY_NAME",
        "unknown_null",
        "lora_path",
    ] {
        assert!(
            forwarded[0].get(key).is_none(),
            "chat upstream must not receive stripped key `{key}`: {}",
            forwarded[0]
        );
    }
    for key in ["store", "unknown_null"] {
        assert!(
            forwarded[1].get(key).is_none(),
            "completions upstream must not receive stripped key `{key}`: {}",
            forwarded[1]
        );
    }
}

#[tokio::test]
async fn allowed_chat_template_kwargs_pass() {
    let gateway = gateway().await;
    let (status, body) = send(
        &gateway,
        "/v1/chat/completions",
        &with(
            &chat(),
            &json!({"chat_template_kwargs":{"thinking":true,"enable_thinking":true,"reasoning_effort":"high"}}),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(gateway.hits.load(Ordering::SeqCst), 1);
}
