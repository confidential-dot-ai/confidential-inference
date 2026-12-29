//! The limits a 1M-token request meets in the gateway: a first chunk after a
//! long prefill, a stream that stops, and the memory budget of request
//! bodies.

use std::{sync::Arc, time::Duration};

use axum::{
    Router,
    body::{Body, Bytes, to_bytes},
    extract::DefaultBodyLimit,
    http::{Request, StatusCode, header},
    response::Response,
    routing::post,
};
use confidential_gateway::routing_key::{RoutingKeys, RoutingPepper};
use confidential_gateway::{
    ApiKeyVerifier, AuditEvent, AuditSink, GatewayConfig,
    metrics::{GatewayMetrics, MetricsSource},
    protection::ProtectionConfig,
    request_body, router, router_with_usage,
    usage::{MAX_PENDING_EVENTS, Model, Outcome, Recorder},
};
use tower::ServiceExt as _;

struct Keys;

impl ApiKeyVerifier for Keys {
    fn verify_bearer(&self, bearer: &str) -> Option<String> {
        bearer
            .strip_prefix("valid-")
            .map(|key| format!("key-{key}"))
    }
    fn routing_keys(&self, bearer: &str) -> RoutingKeys {
        RoutingPepper::new(b"test pepper").routing_keys(bearer)
    }
}

struct Audit;

impl AuditSink for Audit {
    fn record(&self, _: AuditEvent) {}
}

/// A router stand-in: it sends the stream headers at once, the first chunk
/// after `first`, and a second chunk `then` later.
async fn start_upstream(first: Duration, then: Duration) -> String {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .unwrap_or_else(|_| unreachable!());
    let address = listener.local_addr().unwrap_or_else(|_| unreachable!());
    let stream = move |_: Bytes| async move {
        let chunks = async_stream::stream! {
            tokio::time::sleep(first).await;
            yield Ok::<_, std::io::Error>(Bytes::from_static(b"data: {\"choices\":[]}\n\n"));
            tokio::time::sleep(then).await;
            yield Ok(Bytes::from_static(b"data: [DONE]\n\n"));
        };
        Response::builder()
            .header(header::CONTENT_TYPE, "text/event-stream")
            .body(Body::from_stream(chunks))
            .unwrap_or_else(|_| unreachable!())
    };
    tokio::spawn(async move {
        axum::serve(
            listener,
            Router::new()
                .route("/v1/chat/completions", post(stream))
                .layer(DefaultBodyLimit::disable()),
        )
        .await
        .unwrap_or_else(|_| unreachable!());
    });
    format!("http://{address}")
}

fn app(upstream: String, protection: ProtectionConfig, maximum_body_bytes: usize) -> Router {
    app_with_metrics(
        upstream,
        protection,
        maximum_body_bytes,
        Arc::new(GatewayMetrics::new("test")),
    )
}

fn app_with_metrics(
    upstream: String,
    protection: ProtectionConfig,
    maximum_body_bytes: usize,
    metrics: Arc<GatewayMetrics>,
) -> Router {
    router(
        GatewayConfig {
            catalog_model_ids: vec!["deepseek".to_owned()],
            inference_model_ids: vec!["deepseek".to_owned()],
            upstream_base_url: upstream,
            maximum_body_bytes,
            upstream_timeout: Duration::from_secs(30),
            protection: ProtectionConfig {
                requests_per_address_per_second: 10_000,
                ..protection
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

fn request(key: &str, body: impl Into<Body>, length: Option<usize>) -> Request<Body> {
    let mut builder = Request::builder()
        .method("POST")
        .uri("/v1/chat/completions")
        .header(header::AUTHORIZATION, format!("Bearer valid-{key}"))
        .header(header::CONTENT_TYPE, "application/json");
    if let Some(length) = length {
        builder = builder.header(header::CONTENT_LENGTH, length);
    }
    builder.body(body.into()).unwrap_or_else(|_| unreachable!())
}

const CHAT: &str =
    r#"{"model":"deepseek","stream":true,"messages":[{"role":"user","content":"hi"}]}"#;

/// The status, and the whole body or the error that ended it.
async fn finish(app: Router, request: Request<Body>) -> (StatusCode, Result<String, String>) {
    let response = app
        .oneshot(request)
        .await
        .unwrap_or_else(|_| unreachable!());
    let status = response.status();
    let body = to_bytes(response.into_body(), 1 << 20)
        .await
        .map(|bytes| String::from_utf8_lossy(&bytes).into_owned())
        .map_err(|error| error.to_string());
    (status, body)
}

#[tokio::test]
async fn a_long_prefill_waits_for_the_first_token_timeout_not_the_idle_timeout() {
    let upstream = start_upstream(Duration::from_millis(1_500), Duration::ZERO).await;
    let app = app(
        upstream,
        ProtectionConfig {
            first_token_timeout: Duration::from_secs(5),
            stream_idle_timeout: Duration::from_secs(1),
            ..ProtectionConfig::default()
        },
        1_024,
    );
    let (status, body) = finish(app, request("a", CHAT, None)).await;
    assert_eq!(status, StatusCode::OK);
    assert!(body.is_ok_and(|text| text.contains("[DONE]")));
}

#[tokio::test]
async fn the_first_token_timeout_ends_a_stream_without_a_first_chunk() {
    let upstream = start_upstream(Duration::from_secs(10), Duration::ZERO).await;
    let app = app(
        upstream,
        ProtectionConfig {
            first_token_timeout: Duration::from_secs(1),
            stream_idle_timeout: Duration::from_secs(5),
            ..ProtectionConfig::default()
        },
        1_024,
    );
    let started = std::time::Instant::now();
    let (status, body) = finish(app, request("a", CHAT, None)).await;
    assert_eq!(status, StatusCode::OK);
    assert!(
        body.is_ok_and(|text| text.ends_with("\"type\":\"server_error\"}}\n\n")
            && text.contains("upstream_timeout"))
    );
    assert!(started.elapsed() < Duration::from_secs(4));
}

#[tokio::test]
async fn after_the_first_chunk_the_idle_timeout_applies() {
    let upstream = start_upstream(Duration::ZERO, Duration::from_secs(10)).await;
    let app = app(
        upstream,
        ProtectionConfig {
            first_token_timeout: Duration::from_secs(30),
            stream_idle_timeout: Duration::from_secs(1),
            ..ProtectionConfig::default()
        },
        1_024,
    );
    let started = std::time::Instant::now();
    let (_, body) = finish(app, request("a", CHAT, None)).await;
    assert!(
        body.is_ok_and(|text| text.ends_with("\"type\":\"server_error\"}}\n\n")
            && text.contains("upstream_timeout"))
    );
    assert!(started.elapsed() < Duration::from_secs(4));
}

#[tokio::test]
async fn a_silent_stream_gets_keep_alive_comments_between_whole_events() {
    let upstream = start_upstream(Duration::from_millis(2_500), Duration::from_millis(1_500)).await;
    let app = app(
        upstream,
        ProtectionConfig {
            first_token_timeout: Duration::from_secs(5),
            stream_idle_timeout: Duration::from_secs(5),
            stream_keep_alive: Duration::from_secs(1),
            ..ProtectionConfig::default()
        },
        1_024,
    );
    let (status, body) = finish(app, request("a", CHAT, None)).await;
    assert_eq!(status, StatusCode::OK);
    let text = body.unwrap_or_default();
    let (prefill, rest) = text.split_once("data: {").unwrap_or_default();
    assert_eq!(prefill, ": keep-alive\n\n: keep-alive\n\n");
    assert!(
        rest.contains("}\n\n: keep-alive\n\ndata: [DONE]\n\n"),
        "{rest}"
    );
}

#[tokio::test]
async fn keep_alive_comments_do_not_extend_the_first_token_timeout() {
    let upstream = start_upstream(Duration::from_secs(10), Duration::ZERO).await;
    let app = app(
        upstream,
        ProtectionConfig {
            first_token_timeout: Duration::from_secs(2),
            stream_keep_alive: Duration::from_millis(500),
            ..ProtectionConfig::default()
        },
        1_024,
    );
    let started = std::time::Instant::now();
    let (_, body) = finish(app, request("a", CHAT, None)).await;
    assert!(
        body.is_ok_and(|text| text.ends_with("\"type\":\"server_error\"}}\n\n")
            && text.contains("upstream_timeout"))
    );
    assert!(started.elapsed() < Duration::from_secs(4));
}

/// A router stand-in that answers a non-streaming request after `delay`.
async fn start_json_upstream(delay: Duration) -> String {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .unwrap_or_else(|_| unreachable!());
    let address = listener.local_addr().unwrap_or_else(|_| unreachable!());
    let answer = move |_: Bytes| async move {
        tokio::time::sleep(delay).await;
        Response::builder()
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(r#"{"choices":[]}"#))
            .unwrap_or_else(|_| unreachable!())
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

#[tokio::test]
async fn a_non_streaming_request_ends_at_its_own_timeout_with_504() {
    let upstream = start_json_upstream(Duration::from_secs(10)).await;
    let app = app(
        upstream,
        ProtectionConfig {
            non_stream_timeout: Duration::from_secs(1),
            ..ProtectionConfig::default()
        },
        1_024,
    );
    let chat = r#"{"model":"deepseek","messages":[{"role":"user","content":"hi"}]}"#;
    let started = std::time::Instant::now();
    let (status, body) = finish(app, request("a", chat, None)).await;
    assert_eq!(status, StatusCode::GATEWAY_TIMEOUT);
    assert!(body.is_ok_and(|text| text.contains("upstream_timeout")));
    assert!(started.elapsed() < Duration::from_secs(4));
}

#[tokio::test]
async fn a_stream_is_not_bound_by_the_non_streaming_timeout() {
    let upstream = start_upstream(Duration::from_millis(1_500), Duration::ZERO).await;
    let app = app(
        upstream,
        ProtectionConfig {
            first_token_timeout: Duration::from_secs(5),
            non_stream_timeout: Duration::from_secs(1),
            ..ProtectionConfig::default()
        },
        1_024,
    );
    let (status, body) = finish(app, request("a", CHAT, None)).await;
    assert_eq!(status, StatusCode::OK);
    assert!(body.is_ok_and(|text| text.contains("[DONE]")));
}

/// How a router stand-in ends a stream after its first chunk, as a router
/// that stops mid-stream does.
#[derive(Clone, Copy, Debug)]
enum Cut {
    /// The body fails.
    Abort,
    /// The body ends cleanly, with no `[DONE]`.
    End,
    /// An error object, then the end of the body.
    ErrorData,
    /// An error object and `[DONE]`.
    ErrorDone,
    /// No content: a keep-alive, a request error with private text, a usage
    /// chunk and `[DONE]`, as the engine sends an over-context prompt.
    ErrorFirst,
    /// The same after one content chunk.
    ErrorAfterChunk,
}

async fn start_cut_upstream(cut: Cut) -> String {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .unwrap_or_else(|_| unreachable!());
    let address = listener.local_addr().unwrap_or_else(|_| unreachable!());
    let stream = move |_: Bytes| async move {
        let chunks = async_stream::stream! {
            if !matches!(cut, Cut::ErrorFirst) {
                yield Ok::<_, std::io::Error>(Bytes::from_static(
                    b"data: {\"id\":\"chatcmpl-1\",\"object\":\"chat.completion.chunk\",\"created\":0,\"model\":\"backend\",\"choices\":[{\"index\":0,\"delta\":{\"role\":\"assistant\",\"content\":\"hi\"},\"finish_reason\":null}]}\n\n",
                ));
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
            match cut {
                Cut::ErrorFirst | Cut::ErrorAfterChunk => yield Ok(Bytes::from_static(
                    b": keep-alive\n\ndata: {\"error\":{\"object\":\"error\",\"message\":\"PRIVATE_UPSTREAM_TEXT\",\"type\":\"BadRequestError\",\"param\":null,\"code\":400}}\n\ndata: {\"choices\":[],\"usage\":{\"prompt_tokens\":9,\"completion_tokens\":0}}\n\ndata: [DONE]\n\n",
                )),
                Cut::Abort => yield Err(std::io::Error::other("cut")),
                Cut::End => {}
                Cut::ErrorData => yield Ok(Bytes::from_static(b"data: {\"error\":{\"message\":\"x\",\"code\":503}}\n\n")),
                Cut::ErrorDone => yield Ok(Bytes::from_static(b"data: {\"error\":{\"message\":\"x\",\"code\":503}}\n\ndata: [DONE]\n\n")),
            }
        };
        Response::builder()
            .header(header::CONTENT_TYPE, "text/event-stream")
            .body(Body::from_stream(chunks))
            .unwrap_or_else(|_| unreachable!())
    };
    tokio::spawn(async move {
        axum::serve(
            listener,
            Router::new().route("/v1/chat/completions", post(stream)),
        )
        .await
        .unwrap_or_else(|_| unreachable!());
    });
    format!("http://{address}")
}

#[tokio::test]
async fn a_cut_upstream_stream_ends_with_the_error_event_of_each_api() {
    let mut failures = Vec::new();
    for cut in [Cut::Abort, Cut::End, Cut::ErrorData, Cut::ErrorDone] {
        for (path, body, event) in [
            ("/v1/chat/completions", CHAT, "\"error\""),
            (
                "/v1/responses",
                r#"{"model":"deepseek","stream":true,"input":"hi"}"#,
                "event: response.failed",
            ),
            (
                "/v1/messages",
                r#"{"model":"deepseek","stream":true,"max_tokens":16,"messages":[{"role":"user","content":"hi"}]}"#,
                "event: error",
            ),
        ] {
            let app = app(
                start_cut_upstream(cut).await,
                ProtectionConfig::default(),
                1_024,
            );
            let mut request = request("a", body, None);
            *request.uri_mut() = path.parse().unwrap_or_else(|_| unreachable!());
            let (status, text) = finish(app, request).await;
            let text = text.unwrap_or_else(|error| format!("body error: {error}"));
            if status != StatusCode::OK || !text.contains(event) {
                failures.push(format!("{cut:?} {path} {status}: {text}"));
            }
        }
    }
    assert!(failures.is_empty(), "{failures:#?}");
}

#[tokio::test]
async fn an_upstream_request_error_becomes_the_api_error_event_without_its_text() {
    for cut in [Cut::ErrorFirst, Cut::ErrorAfterChunk] {
        for (path, body, event) in [
            (
                "/v1/chat/completions",
                CHAT,
                "\"code\":\"invalid_request\",\"message\":\"The inference response failed before it was complete.\",\"type\":\"invalid_request_error\"",
            ),
            (
                "/v1/responses",
                r#"{"model":"deepseek","stream":true,"input":"hi"}"#,
                "\"code\":\"invalid_request\"",
            ),
            (
                "/v1/messages",
                r#"{"model":"deepseek","stream":true,"max_tokens":16,"messages":[{"role":"user","content":"hi"}]}"#,
                "invalid_request_error",
            ),
        ] {
            let app = app(
                start_cut_upstream(cut).await,
                ProtectionConfig::default(),
                1_024,
            );
            let mut request = request("a", body, None);
            *request.uri_mut() = path.parse().unwrap_or_else(|_| unreachable!());
            let (status, text) = finish(app, request).await;
            assert_eq!(status, StatusCode::OK, "{cut:?} {path}");
            let text = text.unwrap_or_else(|error| format!("body error: {error}"));
            assert!(text.contains(event), "{cut:?} {path}: {text}");
            assert!(
                !text.contains("PRIVATE_UPSTREAM_TEXT"),
                "{cut:?} {path}: {text}"
            );
            assert!(!text.contains("prompt_tokens"), "{cut:?} {path}: {text}");
            assert!(!text.contains("[DONE]"), "{cut:?} {path}: {text}");
            // The error is its own event, not joined to the one before it.
            let start = text
                .find("event: error")
                .or_else(|| text.find("event: response.failed"))
                .or_else(|| text.find("data: {\"error\""));
            assert!(
                start.is_some_and(|at| at == 0 || text[..at].ends_with("\n\n")),
                "{cut:?} {path}: {text}"
            );
        }
    }
}

/// A router stand-in that answers after `delay`: a stream with one chunk, or
/// the refusal `status`.
async fn start_slow_upstream(delay: Duration, status: StatusCode) -> String {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .unwrap_or_else(|_| unreachable!());
    let address = listener.local_addr().unwrap_or_else(|_| unreachable!());
    let answer = move |_: Bytes| async move {
        tokio::time::sleep(delay).await;
        if status != StatusCode::OK {
            return Response::builder()
                .status(status)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    r#"{"error":{"message":"PRIVATE_UPSTREAM_TEXT","code":400}}"#,
                ))
                .unwrap_or_else(|_| unreachable!());
        }
        Response::builder()
            .header(header::CONTENT_TYPE, "text/event-stream")
            .body(Body::from(
                "data: {\"id\":\"chatcmpl-1\",\"object\":\"chat.completion.chunk\",\"created\":0,\"model\":\"backend\",\"choices\":[{\"index\":0,\"delta\":{\"role\":\"assistant\",\"content\":\"hi\"},\"finish_reason\":\"stop\"}]}\n\ndata: [DONE]\n\n",
            ))
            .unwrap_or_else(|_| unreachable!())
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

const API_STREAMS: [(&str, &str); 3] = [
    ("/v1/chat/completions", CHAT),
    (
        "/v1/responses",
        r#"{"model":"deepseek","stream":true,"input":"hi"}"#,
    ),
    (
        "/v1/messages",
        r#"{"model":"deepseek","stream":true,"max_tokens":16,"messages":[{"role":"user","content":"hi"}]}"#,
    ),
];

async fn send_stream(upstream: String, path: &str, body: &'static str) -> (StatusCode, String) {
    let app = app(
        upstream,
        ProtectionConfig {
            stream_header_wait: Duration::from_millis(200),
            stream_keep_alive: Duration::from_millis(300),
            ..ProtectionConfig::default()
        },
        1_024,
    );
    let mut request = request("a", body, None);
    *request.uri_mut() = path.parse().unwrap_or_else(|_| unreachable!());
    let (status, text) = finish(app, request).await;
    (
        status,
        text.unwrap_or_else(|error| format!("body error: {error}")),
    )
}

#[tokio::test]
async fn a_fast_refusal_keeps_its_status() {
    for (path, body) in API_STREAMS {
        let upstream = start_slow_upstream(Duration::ZERO, StatusCode::BAD_REQUEST).await;
        let (status, text) = send_stream(upstream, path, body).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{path}: {text}");
        assert!(!text.contains("PRIVATE_UPSTREAM_TEXT"), "{path}: {text}");
    }
}

#[tokio::test]
async fn a_slow_router_gets_an_early_200_with_keep_alives_then_the_stream() {
    for ((path, body), end) in API_STREAMS.into_iter().zip([
        "data: [DONE]",
        "event: response.completed",
        "event: message_stop",
    ]) {
        let upstream = start_slow_upstream(Duration::from_millis(900), StatusCode::OK).await;
        let (status, text) = send_stream(upstream, path, body).await;
        assert_eq!(status, StatusCode::OK, "{path}: {text}");
        assert!(
            text.starts_with(": keep-alive\n\n: keep-alive\n\n"),
            "{path}: {text}"
        );
        assert!(text.contains(end), "{path}: {text}");
    }
}

#[tokio::test]
async fn a_slow_refusal_after_the_early_200_is_the_api_error_event() {
    for ((path, body), event) in API_STREAMS.into_iter().zip([
        "\"code\":\"invalid_request\"",
        "\"code\":\"invalid_request\"",
        "invalid_request_error",
    ]) {
        let upstream =
            start_slow_upstream(Duration::from_millis(600), StatusCode::BAD_REQUEST).await;
        let (status, text) = send_stream(upstream, path, body).await;
        assert_eq!(status, StatusCode::OK, "{path}: {text}");
        assert!(text.starts_with(": keep-alive\n\n"), "{path}: {text}");
        assert!(text.contains(event), "{path}: {text}");
        assert!(!text.contains("PRIVATE_UPSTREAM_TEXT"), "{path}: {text}");
    }
}

#[tokio::test]
async fn a_slow_refusal_after_the_early_200_is_not_billed() {
    let upstream = start_slow_upstream(Duration::from_millis(600), StatusCode::BAD_REQUEST).await;
    let metrics = Arc::new(GatewayMetrics::new("test"));
    let model = Model {
        served_model: "backend".into(),
        served_models: Vec::new(),
        model_revision: "revision".into(),
    };
    let recorder = Recorder::new(
        "gateway-test",
        std::collections::BTreeMap::from([("deepseek".into(), model)]),
        MAX_PENDING_EVENTS,
        metrics.clone(),
    );
    let app = router_with_usage(
        GatewayConfig {
            catalog_model_ids: vec!["deepseek".to_owned()],
            inference_model_ids: vec!["deepseek".to_owned()],
            upstream_base_url: upstream,
            maximum_body_bytes: 1_024,
            upstream_timeout: Duration::from_secs(30),
            protection: ProtectionConfig {
                requests_per_address_per_second: 10_000,
                stream_header_wait: Duration::from_millis(200),
                ..ProtectionConfig::default()
            },
            supported_parameters: Vec::new(),
            provider_feed: None,
        },
        Arc::new(Keys),
        Arc::new(Audit),
        metrics,
        reqwest::Client::new(),
        Some(recorder.clone()),
    );
    let (status, text) = finish(app, request("a", CHAT, None)).await;
    assert_eq!(status, StatusCode::OK);
    assert!(text.is_ok_and(|text| text.contains("invalid_request")));
    let (_, events) = recorder
        .batch(MAX_PENDING_EVENTS)
        .unwrap_or_else(|| unreachable!());
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].outcome, Outcome::Failed);
    assert_eq!(events[0].input_tokens, None);
    assert_eq!(events[0].output_tokens, None);
}

#[tokio::test]
async fn gateway_stream_errors_counts_a_post_200_failure_but_not_a_clean_stream() {
    let metrics = Arc::new(GatewayMetrics::new("test"));
    // A refusal after the early 200 fails the stream and is counted.
    let refusal = app_with_metrics(
        start_slow_upstream(Duration::from_millis(600), StatusCode::BAD_REQUEST).await,
        ProtectionConfig {
            stream_header_wait: Duration::from_millis(200),
            ..ProtectionConfig::default()
        },
        1_024,
        metrics.clone(),
    );
    let (status, text) = finish(refusal, request("a", CHAT, None)).await;
    assert_eq!(status, StatusCode::OK);
    assert!(text.is_ok_and(|text| text.contains("invalid_request")));
    let rendered = metrics.render_prometheus();
    assert!(
        rendered.contains(
            "gateway_stream_errors{api=\"chat_completions\",reason=\"upstream_refused\",env=\"test\"} 1\n"
        ),
        "{rendered}"
    );
    // A clean stream through the same registry does not add any count.
    let clean = app_with_metrics(
        start_slow_upstream(Duration::ZERO, StatusCode::OK).await,
        ProtectionConfig::default(),
        1_024,
        metrics.clone(),
    );
    let (status, text) = finish(clean, request("a", CHAT, None)).await;
    assert_eq!(status, StatusCode::OK);
    assert!(text.is_ok_and(|text| text.contains("[DONE]")));
    let rendered = metrics.render_prometheus();
    // The clean stream adds no count: the refusal's series is still exactly 1
    // (a reused reason would bump it to 2), and no other series appeared.
    assert!(
        rendered.contains(
            "gateway_stream_errors{api=\"chat_completions\",reason=\"upstream_refused\",env=\"test\"} 1\n"
        ),
        "{rendered}"
    );
    assert_eq!(
        rendered.matches("gateway_stream_errors{").count(),
        1,
        "{rendered}"
    );
}

/// A chat body of `size` bytes, mostly one string.
fn chat_body(size: usize) -> Vec<u8> {
    let prefix = br#"{"model":"deepseek","stream":true,"messages":[{"role":"user","content":""#;
    let suffix = br#""}]}"#;
    let mut body = Vec::with_capacity(size);
    body.extend_from_slice(prefix);
    body.resize(size - suffix.len(), b'x');
    body.extend_from_slice(suffix);
    body
}

#[tokio::test]
async fn bodies_wait_for_the_memory_budget_then_get_429() {
    const LIMIT: usize = 1 << 20;
    // Each body of the limit reserves `read_cost` before its read: the
    // minimum budget holds one of them, not two.
    let protection = ProtectionConfig {
        body_memory_bytes: request_body::minimum_budget(LIMIT),
        queue_timeout: Duration::from_millis(500),
        ..ProtectionConfig::default()
    };
    let app = app(
        start_upstream(Duration::ZERO, Duration::ZERO).await,
        protection,
        LIMIT,
    );
    // A body that never ends keeps its share of the budget.
    let (sender, receiver) = tokio::sync::mpsc::channel::<Result<Bytes, std::io::Error>>(1);
    let body = Body::from_stream(tokio_stream(receiver));
    let stalled = tokio::spawn(app.clone().oneshot(request("a", body, Some(LIMIT))));
    tokio::time::sleep(Duration::from_millis(100)).await;
    let (status, body) = finish(app.clone(), request("c", chat_body(LIMIT), Some(LIMIT))).await;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
    assert!(body.is_ok_and(|text| text.contains("body_memory_capacity")));
    // The stalled body returns its share when it fails.
    drop(sender);
    let _ = stalled.await;
    let (status, _) = finish(app, request("c", chat_body(LIMIT), Some(LIMIT))).await;
    assert_eq!(status, StatusCode::OK);
}

#[tokio::test]
async fn a_body_of_many_small_items_pays_for_its_parsed_value() {
    const LIMIT: usize = 1 << 20;
    let protection = ProtectionConfig {
        body_memory_bytes: request_body::minimum_budget(LIMIT),
        ..ProtectionConfig::default()
    };
    let app = app(
        start_upstream(Duration::ZERO, Duration::ZERO).await,
        protection,
        LIMIT,
    );
    // 1 MiB of `0,` parses to more than 16 MiB of values: more than the
    // whole budget.
    let mut body =
        br#"{"model":"deepseek","stream":true,"messages":[{"role":"user","content":"hi"}],"x":["#
            .to_vec();
    while body.len() < LIMIT - 8 {
        body.extend_from_slice(b"0,");
    }
    body.extend_from_slice(b"0]}");
    let length = body.len();
    let (status, body) = finish(app.clone(), request("a", body, Some(length))).await;
    assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE);
    assert!(body.is_ok_and(|text| text.contains("request_too_large")));
    // A text body of the same size passes.
    let (status, _) = finish(app, request("a", chat_body(LIMIT), Some(LIMIT))).await;
    assert_eq!(status, StatusCode::OK);
}

#[tokio::test]
async fn a_declared_length_above_the_limit_is_413_before_the_read() {
    let app = app(
        start_upstream(Duration::ZERO, Duration::ZERO).await,
        ProtectionConfig::default(),
        1_024,
    );
    let (status, _) = finish(app, request("a", Body::empty(), Some(1_025))).await;
    assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE);
}

fn tokio_stream(
    mut receiver: tokio::sync::mpsc::Receiver<Result<Bytes, std::io::Error>>,
) -> impl futures_util::Stream<Item = Result<Bytes, std::io::Error>> {
    async_stream::stream! {
        while let Some(item) = receiver.recv().await {
            yield item;
        }
    }
}

#[tokio::test]
async fn a_late_upstream_429_streams_a_retryable_rate_limit_error_and_counts_it() {
    let metrics = Arc::new(GatewayMetrics::new("test"));
    let refusal = app_with_metrics(
        start_slow_upstream(Duration::from_millis(600), StatusCode::TOO_MANY_REQUESTS).await,
        ProtectionConfig {
            stream_header_wait: Duration::from_millis(200),
            ..ProtectionConfig::default()
        },
        1_024,
        metrics.clone(),
    );
    let (status, body) = finish(refusal, request("a", CHAT, None)).await;
    assert_eq!(status, StatusCode::OK);
    let text = match body {
        Ok(text) => text,
        Err(error) => panic!("stream body was not readable: {error}"),
    };
    assert!(text.contains("\"code\":\"rate_limited\""), "{text}");
    assert!(text.contains("\"type\":\"rate_limit_error\""), "{text}");
    assert!(!text.contains("[DONE]"), "{text}");
    let rendered = metrics.render_prometheus();
    assert!(
        rendered.contains(
            "gateway_stream_errors{api=\"chat_completions\",reason=\"upstream_refused\",env=\"test\"} 1\n"
        ),
        "{rendered}"
    );
}
