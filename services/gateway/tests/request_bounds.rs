//! The gateway's own bounds on request parameters. A refused request gets 400
//! before the router, on every inference API.

use std::{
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
};
use confidential_gateway::{
    ApiKeyVerifier, AuditEvent, AuditSink, GatewayConfig,
    metrics::GatewayMetrics,
    protection::ProtectionConfig,
    router,
    settings::{DEFAULT_SUPPORTED_PARAMETER_NAMES, SupportedParameter},
};
use serde_json::{Value, json};
use tower::ServiceExt;

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

const CHAT: &str = "/v1/chat/completions";
const COMPLETIONS: &str = "/v1/completions";
const RESPONSES: &str = "/v1/responses";
const MESSAGES: &str = "/v1/messages";

struct Keys;
impl ApiKeyVerifier for Keys {
    fn verify_bearer(&self, _: &str) -> Option<String> {
        Some("key_record_1".to_owned())
    }
}

struct Audit;
impl AuditSink for Audit {
    fn record(&self, _: AuditEvent) {}
}

struct Gateway {
    app: Router,
    hits: Arc<AtomicUsize>,
}

async fn gateway(supported_parameters: Vec<SupportedParameter>) -> TestResult<Gateway> {
    let hits = Arc::new(AtomicUsize::new(0));
    let counter = hits.clone();
    let upstream = Router::new().fallback(move || {
        counter.fetch_add(1, Ordering::SeqCst);
        async {
            Json(json!({
                "id":"response-1","object":"chat.completion","model":"model-a",
                "choices":[{"index":0,"message":{"role":"assistant","content":"ok"},"text":"ok","finish_reason":"stop"}],
            }))
        }
    });
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let address = listener.local_addr()?;
    tokio::spawn(async move { axum::serve(listener, upstream).await });
    let app = router(
        GatewayConfig {
            catalog_model_ids: vec!["model-a".to_owned()],
            inference_model_ids: vec!["model-a".to_owned()],
            upstream_base_url: format!("http://{address}"),
            maximum_body_bytes: 1_024 * 1_024,
            upstream_timeout: Duration::from_secs(5),
            protection: ProtectionConfig::default(),
            supported_parameters,
            provider_feed: None,
        },
        Arc::new(Keys),
        Arc::new(Audit),
        Arc::new(GatewayMetrics::new("test")),
        reqwest::Client::new(),
    );
    Ok(Gateway { app, hits })
}

/// An allowlist that accepts any value of every default parameter.
fn any_value() -> Vec<SupportedParameter> {
    DEFAULT_SUPPORTED_PARAMETER_NAMES
        .iter()
        .map(|name| SupportedParameter {
            name: (*name).to_owned(),
            allowed: Vec::new(),
        })
        .collect()
}

/// Send a small valid request for `route` with the members of `extra`.
async fn send(gateway: &Gateway, route: &str, extra: &Value) -> TestResult<(StatusCode, Value)> {
    let mut body = match route {
        COMPLETIONS => json!({"model":"model-a","prompt":"hi"}),
        RESPONSES => json!({"model":"model-a","input":"hi"}),
        MESSAGES => {
            json!({"model":"model-a","max_tokens":16,"messages":[{"role":"user","content":"hi"}]})
        }
        _ => json!({"model":"model-a","messages":[{"role":"user","content":"hi"}]}),
    };
    for (key, value) in extra.as_object().into_iter().flatten() {
        body[key] = value.clone();
    }
    let request = Request::post(route)
        .header(header::AUTHORIZATION, "Bearer accepted")
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(body.to_string()))?;
    let response = gateway.app.clone().oneshot(request).await?;
    let status = response.status();
    let bytes = to_bytes(response.into_body(), 1 << 20).await?;
    Ok((status, serde_json::from_slice(&bytes)?))
}

async fn assert_accepted(gateway: &Gateway, cases: &[(&str, Value)]) -> TestResult {
    for (route, extra) in cases {
        let (status, body) = send(gateway, route, extra).await?;
        assert_eq!(status, StatusCode::OK, "{route} {extra}: {body}");
    }
    assert_eq!(gateway.hits.load(Ordering::SeqCst), cases.len());
    Ok(())
}

/// Each case names the parameter that the `unsupported_parameter` error names.
async fn assert_unsupported(gateway: &Gateway, cases: &[(&str, Value, &str)]) -> TestResult {
    for (route, extra, name) in cases {
        let (status, body) = send(gateway, route, extra).await?;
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
    Ok(())
}

#[tokio::test]
async fn completions_accept_at_most_16_prompts() -> TestResult {
    let accepted = gateway(Vec::new()).await?;
    assert_accepted(
        &accepted,
        &[
            (COMPLETIONS, json!({"prompt": vec!["a"; 16]})),
            (COMPLETIONS, json!({"prompt": vec![[1, 2]; 16]})),
            // One prompt of 17 token IDs.
            (COMPLETIONS, json!({"prompt": vec![1; 17]})),
        ],
    )
    .await?;

    let refused = gateway(any_value()).await?;
    let mut mixed = vec![json!(1); 16];
    mixed.push(json!("a"));
    for prompt in [json!(vec!["a"; 17]), json!(vec![[1, 2]; 17]), json!(mixed)] {
        let (status, body) = send(&refused, COMPLETIONS, &json!({"prompt": prompt})).await?;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{prompt}");
        assert_eq!(body["error"]["code"], "too_many_prompts", "{prompt}");
    }
    assert_eq!(refused.hits.load(Ordering::SeqCst), 0);
    Ok(())
}

#[tokio::test]
async fn the_default_allowlist_accepts_one_choice() -> TestResult {
    let several = [
        (CHAT, json!({"n": 2}), "n"),
        (COMPLETIONS, json!({"n": 2}), "n"),
        (COMPLETIONS, json!({"best_of": 2}), "best_of"),
    ];
    assert_unsupported(&gateway(Vec::new()).await?, &several).await?;
    assert_unsupported(
        &gateway(confidential_gateway::settings::default_supported_parameters()).await?,
        &several,
    )
    .await?;
    // A configured entry can accept more.
    let widened = several.map(|(route, extra, _)| (route, extra));
    assert_accepted(&gateway(any_value()).await?, &widened).await
}

#[tokio::test]
async fn logprobs_counts_are_bounded_whatever_the_allowlist() -> TestResult {
    let gateway = gateway(any_value()).await?;
    assert_unsupported(
        &gateway,
        &[
            (COMPLETIONS, json!({"logprobs": 6}), "logprobs"),
            (COMPLETIONS, json!({"logprobs": "6"}), "logprobs"),
            (
                COMPLETIONS,
                json!({"logprobs": 0, "echo": true}),
                "logprobs",
            ),
            (COMPLETIONS, json!({"top_logprobs": 21}), "top_logprobs"),
            (
                CHAT,
                json!({"logprobs": true, "top_logprobs": 21}),
                "top_logprobs",
            ),
            (RESPONSES, json!({"top_logprobs": 21}), "top_logprobs"),
        ],
    )
    .await
}

#[tokio::test]
async fn chat_tool_choice_is_a_mode_or_one_named_function() -> TestResult {
    let gateway = gateway(any_value()).await?;
    let refused = [
        json!("any"),
        json!(true),
        json!({}),
        json!([]),
        json!({"type": "function"}),
        json!({"type": "function", "name": "get_time"}),
        json!({"type": "function", "function": {"name": ""}}),
        json!({"type": "function", "function": {"name": ["get_time"]}}),
        json!({"type": "custom", "function": {"name": "get_time"}}),
        json!({"type": "allowed_tools", "allowed_tools": {"mode": "auto", "tools": []}}),
    ]
    .map(|choice| (CHAT, json!({"tool_choice": choice}), "tool_choice"));
    assert_unsupported(&gateway, &refused).await
}

#[tokio::test]
async fn at_most_8192_messages_reach_the_router() -> TestResult {
    let turns = |count: usize| json!(vec![json!({"role":"user","content":"a"}); count]);
    let accepted = gateway(Vec::new()).await?;
    assert_accepted(
        &accepted,
        &[
            (CHAT, json!({"messages": turns(8192)})),
            (RESPONSES, json!({"input": turns(8192)})),
            (MESSAGES, json!({"messages": turns(8192)})),
        ],
    )
    .await?;

    let refused = gateway(any_value()).await?;
    // One Messages turn becomes one chat message for each tool result.
    let result = json!({"type":"tool_result","tool_use_id":"t","content":""});
    let results = json!([{"role":"user","content":vec![result; 8193]}]);
    for (route, extra) in [
        (CHAT, json!({"messages": turns(8193)})),
        (RESPONSES, json!({"input": turns(8193)})),
        (MESSAGES, json!({"messages": turns(8193)})),
        (MESSAGES, json!({"messages": results})),
    ] {
        let (status, body) = send(&refused, route, &extra).await?;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{route}");
        // The Messages API error carries the code as its message.
        let error = &body["error"];
        let code = if route == MESSAGES { "message" } else { "code" };
        assert_eq!(error[code], "too_many_messages", "{route}: {error}");
    }
    assert_eq!(refused.hits.load(Ordering::SeqCst), 0);
    Ok(())
}

#[tokio::test]
async fn stop_accepts_4_sequences_of_256_bytes() -> TestResult {
    let longest = "a".repeat(256);
    let accepted = [
        json!(longest),
        json!(vec![longest.as_str(); 4]),
        json!([]),
        Value::Null,
    ];
    let mut cases = Vec::new();
    for route in [CHAT, COMPLETIONS, RESPONSES] {
        cases.extend(accepted.iter().map(|stop| (route, json!({"stop": stop}))));
    }
    cases.push((MESSAGES, json!({"stop_sequences": vec![longest; 4]})));
    assert_accepted(&gateway(Vec::new()).await?, &cases).await?;

    let refused = gateway(any_value()).await?;
    // 86 characters, 258 bytes.
    let multibyte = "\u{20ac}".repeat(86);
    let lists = [
        json!(["a", "b", "c", "d", "e"]),
        json!(["a", "a".repeat(257)]),
        json!([multibyte]),
    ];
    let mut cases = Vec::new();
    for route in [CHAT, COMPLETIONS, RESPONSES] {
        cases.push((route, json!({"stop": "a".repeat(257)}), "stop"));
        cases.extend(
            lists
                .iter()
                .map(|stop| (route, json!({"stop": stop}), "stop")),
        );
    }
    assert_unsupported(&refused, &cases).await?;
    for stop in lists {
        let (status, body) = send(&refused, MESSAGES, &json!({"stop_sequences": stop})).await?;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{stop}");
        assert_eq!(body["error"]["message"], "unsupported_parameter", "{stop}");
    }
    assert_eq!(refused.hits.load(Ordering::SeqCst), 0);
    Ok(())
}

#[tokio::test]
async fn common_client_requests_pass() -> TestResult {
    let tools = json!([{"type":"function","function":{"name":"get_time","parameters":{}}}]);
    let nulls = json!({
        "n": null, "best_of": null, "logprobs": null, "top_logprobs": null,
        "echo": null, "tool_choice": null,
    });
    let cases = [
        (CHAT, json!({})),
        (CHAT, nulls.clone()),
        (CHAT, json!({"n": 1, "logprobs": false})),
        (
            CHAT,
            json!({"n": 1.0, "logprobs": true, "top_logprobs": 20}),
        ),
        (CHAT, json!({"tools": tools, "tool_choice": "auto"})),
        (CHAT, json!({"tools": tools, "tool_choice": "none"})),
        (CHAT, json!({"tools": tools, "tool_choice": "required"})),
        (
            CHAT,
            json!({"tools": tools, "tool_choice": {"type":"function","function":{"name":"get_time"}}}),
        ),
        (COMPLETIONS, json!({})),
        (COMPLETIONS, nulls),
        (
            COMPLETIONS,
            json!({"n": 1, "best_of": 1, "echo": false, "logprobs": 5}),
        ),
        (COMPLETIONS, json!({"echo": true, "logprobs": null})),
        (
            RESPONSES,
            json!({"top_logprobs": 20, "tool_choice": "auto"}),
        ),
        (MESSAGES, json!({"tool_choice": {"type": "auto"}})),
    ];
    assert_accepted(&gateway(Vec::new()).await?, &cases).await
}
