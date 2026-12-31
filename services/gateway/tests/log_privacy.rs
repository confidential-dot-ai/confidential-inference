//! Request content, client addresses and raw key record IDs never reach the
//! gateway logs, and an upstream error text never reaches the caller.
//!
//! Each test captures every log line that the production log layer
//! (`log_privacy::stdout_layer`) writes, with `RUST_LOG=trace` for all other
//! targets, so the HTTP libraries' debug output is in scope too. Every
//! captured line must be a JSON object whose message the node log agent and
//! the collector keep: a listed fixed message or the audit record.

use std::{
    collections::BTreeMap,
    io::Write,
    net::SocketAddr,
    sync::{Arc, Mutex},
    time::Duration,
};

use axum::{
    Router,
    body::{Body, Bytes, to_bytes},
    http::{HeaderMap, Request, StatusCode, header},
    response::IntoResponse,
    routing::post,
};
use confidential_gateway::{
    ApiKeyVerifier, GatewayConfig, TracingAuditSink, log_privacy,
    metrics::{GatewayMetrics, MetricsSource},
    provider_feed::LiveProviderFeed,
    router, router_with_usage,
    routing_key::{RoutingKeys, RoutingPepper},
    usage,
};
use serde_json::Value;
use tower::ServiceExt;
use tracing_subscriber::layer::SubscriberExt;

const CANARY: &str = "CANARY_7f3a91_PRIVATE_PROMPT_TEXT";
const CLIENT_ADDRESS: &str = "198.51.100.77";
const KEY_RECORD: &str = "key_record_privacy_1";
const PEPPER: [u8; 32] = [42; 32];
// From `routing_key_vectors.py`: the routing key of the canary conversation,
// the routing pepper, and the routing secret of `accepted`, under `PEPPER`.
const ROUTING_KEY: &str = "38bf7c871bc952d3d969b045ea568592";
const ROUTING_PEPPER: &str = "e77278d0d7bb5ebd37709ae1afde4749f89ad16d49db4bb89b66c98443f07c09";
const ROUTING_SECRET: &str = "9021b490b79b669e24df2fa9d6581c65dc2a417f9f7593a903df56ff664194bc";
/// The audit record pattern of the node log agent and the collector. Keep it
/// equal to the chart's pattern.
const AUDIT_RECORD: &str = r#"^[{]"event":"gateway_request_completed","key_ref":("kp_[0-9a-f]{24}"|null),"request_id":"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}","route":"/v1/(models|provider/models|chat/completions|completions|responses|messages)","status":[1-5][0-9][0-9][}]$"#;
/// The chart files that can hold the gateway message list, relative to this
/// crate. A file that does not exist is skipped.
const MESSAGE_LIST_FILES: &[&str] = &[
    "../../helm/confidential-inference/templates/_log-policy.tpl",
    "../../helm/confidential-inference/templates/telemetry-collector.yaml",
];

struct Keys;

impl ApiKeyVerifier for Keys {
    fn verify_bearer(&self, value: &str) -> Option<String> {
        (value == "accepted").then(|| KEY_RECORD.to_owned())
    }

    fn routing_keys(&self, bearer: &str) -> RoutingKeys {
        RoutingPepper::new(&PEPPER).routing_keys(bearer)
    }
}

#[derive(Clone, Default)]
struct Captured(Arc<Mutex<Vec<u8>>>);

impl Captured {
    fn text(&self) -> String {
        String::from_utf8_lossy(&self.0.lock().unwrap_or_else(|_| unreachable!())).into_owned()
    }
}

impl Write for Captured {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0
            .lock()
            .unwrap_or_else(|_| unreachable!())
            .extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// The gateway's log setup with `RUST_LOG=trace`: every line the production
/// log layer writes goes into `captured`.
fn capture() -> (Captured, tracing::subscriber::DefaultGuard) {
    let captured = Captured::default();
    let writer = captured.clone();
    let subscriber = tracing_subscriber::registry()
        .with(tracing_subscriber::EnvFilter::new("trace"))
        .with(log_privacy::stdout_layer(move || writer.clone()));
    (captured, tracing::subscriber::set_default(subscriber))
}

/// The text of the chart files that list the gateway messages. A listed
/// message appears in them as a double-quoted string, `"text"`.
fn message_list() -> String {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let text: String = MESSAGE_LIST_FILES
        .iter()
        .filter_map(|file| std::fs::read_to_string(root.join(file)).ok())
        .collect::<Vec<_>>()
        .join("\n");
    assert!(
        !text.is_empty(),
        "no chart file with the gateway message list"
    );
    text
}

fn is_listed(list: &str, message: &str) -> bool {
    !message.contains('"') && list.contains(&format!("\"{message}\""))
}

/// Every line is one JSON object, and its message is a listed fixed message
/// or the audit record, so the node log agent keeps it.
fn assert_reviewed(logs: &str) {
    let list = message_list();
    let audit = regex::Regex::new(AUDIT_RECORD).unwrap_or_else(|_| unreachable!());
    for line in logs.lines() {
        let value: Value = serde_json::from_str(line)
            .unwrap_or_else(|error| panic!("a log line is not JSON ({error}): {line}"));
        let object = value
            .as_object()
            .unwrap_or_else(|| panic!("a log line is not a JSON object: {line}"));
        let message = object
            .get("message")
            .and_then(Value::as_str)
            .unwrap_or_else(|| panic!("a log line has no message: {line}"));
        assert!(
            object.get("level").and_then(Value::as_str).is_some(),
            "a log line has no level: {line}"
        );
        assert!(
            is_listed(&list, message) || audit.is_match(message),
            "the node log agent would drop this message: {line}"
        );
    }
}

/// An inference server that answers every request with `status` and an
/// error body that quotes the request, like a validation error does.
async fn spawn_failing_upstream(
    status: StatusCode,
    retry_after: Option<&'static str>,
) -> SocketAddr {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .unwrap_or_else(|_| unreachable!());
    let address = listener.local_addr().unwrap_or_else(|_| unreachable!());
    let handler = move |body: Bytes| async move {
        let echoed = String::from_utf8_lossy(&body).into_owned();
        let mut response = (
            status,
            [(header::CONTENT_TYPE, "application/json")],
            serde_json::json!({
                "object": "error",
                "message": format!("invalid request {CANARY}: {echoed}"),
                "detail": [{"type": "value_error", "input": echoed}],
            })
            .to_string(),
        )
            .into_response();
        if let Some(value) = retry_after {
            response
                .headers_mut()
                .insert(header::RETRY_AFTER, header::HeaderValue::from_static(value));
        }
        response
    };
    tokio::spawn(async move {
        let _ = axum::serve(
            listener,
            Router::new()
                .route("/v1/chat/completions", post(handler))
                .route("/v1/completions", post(handler)),
        )
        .await;
    });
    address
}

fn gateway(address: SocketAddr) -> Router {
    router(
        GatewayConfig {
            catalog_model_ids: vec!["deepseek".to_owned()],
            inference_model_ids: vec!["deepseek".to_owned()],
            upstream_base_url: format!("http://{address}"),
            maximum_body_bytes: 64 * 1_024,
            upstream_timeout: Duration::from_secs(5),
            protection: confidential_gateway::protection::ProtectionConfig {
                trusted_proxy_cidrs: vec!["10.0.0.0/8".parse().unwrap_or_else(|_| unreachable!())],
                ..confidential_gateway::protection::ProtectionConfig::default()
            },
            supported_parameters: Vec::new(),
            provider_feed: None,
        },
        Arc::new(Keys),
        Arc::new(TracingAuditSink::new(
            log_privacy::KeyPseudonyms::from_pepper(&PEPPER),
        )),
        Arc::new(GatewayMetrics::new("test")),
        reqwest::Client::new(),
    )
}

/// One inference request through a trusted proxy, so the gateway takes the
/// client address from `x-forwarded-for` and uses it for its rate limits.
fn inference(route: &str, body: impl Into<Body>) -> Request<Body> {
    let mut request = Request::builder()
        .method("POST")
        .uri(route)
        .header(header::AUTHORIZATION, "Bearer accepted")
        .header(header::CONTENT_TYPE, "application/json")
        .header("x-forwarded-for", CLIENT_ADDRESS)
        .header("x-real-ip", CLIENT_ADDRESS)
        .header(header::USER_AGENT, format!("client/{CANARY}"))
        .body(body.into())
        .unwrap_or_else(|_| unreachable!());
    request
        .extensions_mut()
        .insert(axum::extract::ConnectInfo(SocketAddr::from((
            [10, 0, 0, 9],
            40_000,
        ))));
    request
}

async fn send(app: &Router, request: Request<Body>) -> (StatusCode, header::HeaderMap, String) {
    let response = app
        .clone()
        .oneshot(request)
        .await
        .unwrap_or_else(|_| unreachable!());
    let status = response.status();
    let headers = response.headers().clone();
    let body = to_bytes(response.into_body(), 1 << 20)
        .await
        .unwrap_or_else(|_| unreachable!());
    (status, headers, String::from_utf8_lossy(&body).into_owned())
}

fn assert_private(logs: &str) {
    for secret in [CANARY, CLIENT_ADDRESS, KEY_RECORD, "Bearer accepted"] {
        assert!(!logs.contains(secret), "the logs carry {secret}:\n{logs}");
    }
    assert_reviewed(logs);
}

#[tokio::test]
async fn upstream_error_bodies_reach_neither_logs_nor_callers() {
    let (captured, _guard) = capture();
    for (status, retry_after, code) in [
        (StatusCode::BAD_REQUEST, None, "invalid_request"),
        (StatusCode::UNPROCESSABLE_ENTITY, None, "invalid_request"),
        (StatusCode::TOO_MANY_REQUESTS, Some("7"), "rate_limited"),
        (StatusCode::INTERNAL_SERVER_ERROR, None, "inference_error"),
    ] {
        let app = gateway(spawn_failing_upstream(status, retry_after).await);
        for route in ["/v1/chat/completions", "/v1/completions"] {
            let request = serde_json::json!({
                "model": "deepseek",
                "messages": [{"role": "user", "content": CANARY}],
                "prompt": CANARY,
            });
            let (answered, headers, body) = send(&app, inference(route, request.to_string())).await;
            assert_eq!(answered, status);
            assert!(
                !body.contains(CANARY),
                "the response carries the upstream text: {body}"
            );
            assert!(!body.contains("value_error"), "{body}");
            let value: Value = serde_json::from_str(&body).unwrap_or_default();
            assert_eq!(value["error"]["code"], code, "{body}");
            assert_eq!(
                headers
                    .get(header::RETRY_AFTER)
                    .and_then(|value| value.to_str().ok()),
                retry_after
            );
        }
    }
    let logs = captured.text();
    assert_private(&logs);
    // The audit record is there, with a key pseudonym instead of the key ID.
    let pseudonym = log_privacy::KeyPseudonyms::from_pepper(&PEPPER).pseudonym(KEY_RECORD);
    assert!(logs.contains("gateway_request_completed"), "{logs}");
    assert!(logs.contains(&pseudonym), "{logs}");
    assert!(
        logs.lines().any(|line| {
            let value: Value = serde_json::from_str(line).unwrap_or_default();
            value["message"]
                .as_str()
                .is_some_and(|message| message.contains(r#""status":422"#))
        }),
        "{logs}"
    );
}

#[tokio::test]
async fn malformed_requests_are_not_echoed_or_logged() {
    let (captured, _guard) = capture();
    let app = gateway(spawn_failing_upstream(StatusCode::BAD_REQUEST, None).await);
    let cases = [
        // Not JSON.
        (
            format!(r#"{{"model":"deepseek","messages":[{CANARY}"#),
            StatusCode::BAD_REQUEST,
        ),
        // JSON that a strict parser would refuse with a quote of the input.
        (
            format!(r#"{{"model":"deepseek","max_tokens":"{CANARY}""#),
            StatusCode::BAD_REQUEST,
        ),
        // Valid JSON with no model.
        (
            format!(r#"{{"messages":"{CANARY}"}}"#),
            StatusCode::BAD_REQUEST,
        ),
        // A model name that is the content.
        (format!(r#"{{"model":"{CANARY}"}}"#), StatusCode::NOT_FOUND),
        // Invalid UTF-8 around the content.
        (
            format!("{{\"model\":\"deepseek\",\"x\":\"\u{fffd}{CANARY}"),
            StatusCode::BAD_REQUEST,
        ),
    ];
    for (body, status) in cases {
        let (answered, _, response) = send(&app, inference("/v1/chat/completions", body)).await;
        assert_eq!(answered, status, "{response}");
        assert!(
            !response.contains(CANARY),
            "the response echoes the request: {response}"
        );
    }
    // A body over the limit, and forwarding headers the gateway refuses.
    let large = format!(
        r#"{{"model":"deepseek","prompt":"{}"}}"#,
        CANARY.repeat(4_096)
    );
    let (answered, _, response) = send(&app, inference("/v1/chat/completions", large)).await;
    assert_eq!(answered, StatusCode::PAYLOAD_TOO_LARGE);
    assert!(!response.contains(CANARY));
    let mut forwarded = inference("/v1/chat/completions", r#"{"model":"deepseek"}"#);
    forwarded.headers_mut().insert(
        "x-forwarded-for",
        header::HeaderValue::from_static("198.51.100.77, 10.0.0.1"),
    );
    let (answered, _, response) = send(&app, forwarded).await;
    assert_eq!(answered, StatusCode::BAD_REQUEST);
    assert!(!response.contains(CLIENT_ADDRESS));
    assert_private(&captured.text());
}

#[tokio::test]
async fn a_successful_exchange_logs_no_content() {
    async fn backend(body: Bytes) -> impl IntoResponse {
        let request: Value = serde_json::from_slice(&body).unwrap_or_default();
        axum::Json(serde_json::json!({
            "model": request["model"],
            "choices": [{"message": {"content": format!("answer {CANARY}")}, "finish_reason": "stop"}],
            "usage": {"prompt_tokens": 3, "completion_tokens": 2},
        }))
    }
    let (captured, _guard) = capture();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .unwrap_or_else(|_| unreachable!());
    let address = listener.local_addr().unwrap_or_else(|_| unreachable!());
    tokio::spawn(async move {
        let _ = axum::serve(
            listener,
            Router::new().route("/v1/chat/completions", post(backend)),
        )
        .await;
    });
    let request =
        serde_json::json!({"model": "deepseek", "messages": [{"role": "user", "content": CANARY}]});
    let (status, _, body) = send(
        &gateway(address),
        inference("/v1/chat/completions", request.to_string()),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    // The answer itself goes to the caller, as it must.
    assert!(body.contains(CANARY));
    assert_private(&captured.text());
}

/// The log messages of one source file: the last string literal of each
/// `tracing` macro call. Comments are not parsed; the sources have no
/// `tracing::` call inside a comment.
fn messages(source: &str) -> Vec<String> {
    let mut found = Vec::new();
    for level in ["trace", "debug", "info", "warn", "error"] {
        let marker = format!("tracing::{level}!(");
        let mut rest = source;
        while let Some(start) = rest.find(&marker) {
            rest = &rest[start + marker.len()..];
            let (mut depth, mut literal, mut last, mut current) =
                (1_i32, false, None, String::new());
            let mut characters = rest.chars();
            while let Some(character) = characters.next() {
                if literal {
                    match character {
                        '\\' => {
                            current.push(character);
                            current.extend(characters.next());
                        }
                        '"' => {
                            literal = false;
                            last = Some(std::mem::take(&mut current));
                        }
                        _ => current.push(character),
                    }
                    continue;
                }
                match character {
                    '"' => literal = true,
                    '(' => depth += 1,
                    ')' => {
                        depth -= 1;
                        if depth == 0 {
                            break;
                        }
                    }
                    _ => {}
                }
            }
            found.extend(last);
        }
    }
    found
}

/// The node log agent and the collector keep a gateway log message only when
/// it is one of the messages the chart lists, or the audit record. Every
/// message in the gateway source must be on that list, or they drop it.
#[test]
fn every_gateway_log_message_is_on_the_collector_list() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let list = message_list();
    let mut count = 0;
    for entry in std::fs::read_dir(root.join("src")).unwrap_or_else(|_| unreachable!()) {
        let path = entry.unwrap_or_else(|_| unreachable!()).path();
        let source = std::fs::read_to_string(&path).unwrap_or_else(|_| unreachable!());
        // Test modules may log freely; they never run in a deployment.
        let source = source.split("#[cfg(test)]").next().unwrap_or_default();
        for message in messages(source) {
            count += 1;
            if message == "{record}" {
                continue;
            }
            assert!(
                !message.contains('{'),
                "{}: a log message must be fixed text: {message}",
                path.display()
            );
            assert!(
                is_listed(&list, &message),
                "{}: add \"{message}\" to the chart's gateway message list",
                path.display()
            );
        }
    }
    assert!(count >= 10, "the message scan found only {count} messages");
}

/// The node log agent and the collector keep an audit record only in this
/// exact shape (the chart's audit pattern, [`AUDIT_RECORD`]).
#[test]
fn the_audit_record_has_the_shape_the_collector_keeps() {
    use confidential_gateway::{AuditEvent, AuditSink};
    let (captured, _guard) = capture();
    let sink = TracingAuditSink::new(log_privacy::KeyPseudonyms::from_pepper(&PEPPER));
    sink.record(AuditEvent {
        request_id: "c0ffee00-cafe-4000-8000-deadbeef0002".to_owned(),
        route: "/v1/chat/completions",
        status: 400,
        key_id: Some(KEY_RECORD.to_owned()),
    });
    sink.record(AuditEvent {
        request_id: "c0ffee00-cafe-4000-8000-deadbeef0003".to_owned(),
        route: "/v1/models",
        status: 200,
        key_id: None,
    });
    let pseudonym = log_privacy::KeyPseudonyms::from_pepper(&PEPPER).pseudonym(KEY_RECORD);
    let logs = captured.text();
    assert_reviewed(&logs);
    let messages: Vec<String> = logs
        .lines()
        .map(|line| {
            let value: Value = serde_json::from_str(line).unwrap_or_default();
            assert_eq!(value["level"], "INFO", "{line}");
            assert!(value["timestamp"].is_string(), "{line}");
            value["message"].as_str().unwrap_or_default().to_owned()
        })
        .collect();
    assert_eq!(messages.len(), 2, "{logs}");
    assert_eq!(
        messages[0],
        format!(
            r#"{{"event":"gateway_request_completed","key_ref":"{pseudonym}","request_id":"c0ffee00-cafe-4000-8000-deadbeef0002","route":"/v1/chat/completions","status":400}}"#
        ),
        "{logs}"
    );
    assert_eq!(
        messages[1],
        r#"{"event":"gateway_request_completed","key_ref":null,"request_id":"c0ffee00-cafe-4000-8000-deadbeef0003","route":"/v1/models","status":200}"#,
        "{logs}"
    );
}

/// Extract every `tracing::(trace|debug|info|warn|error)!(...)` argument list
/// from non-test source text.
fn tracing_calls(source: &str) -> Vec<String> {
    let mut found = Vec::new();
    for level in ["trace", "debug", "info", "warn", "error"] {
        let marker = format!("tracing::{level}!(");
        let mut rest = source;
        while let Some(start) = rest.find(&marker) {
            rest = &rest[start + marker.len()..];
            let (mut depth, mut literal, mut body) = (1_i32, false, String::new());
            let mut characters = rest.chars();
            while let Some(character) = characters.next() {
                if literal {
                    body.push(character);
                    match character {
                        '\\' => {
                            if let Some(next) = characters.next() {
                                body.push(next);
                            }
                        }
                        '"' => literal = false,
                        _ => {}
                    }
                    continue;
                }
                match character {
                    '"' => {
                        literal = true;
                        body.push(character);
                    }
                    '(' => {
                        depth += 1;
                        body.push(character);
                    }
                    ')' => {
                        depth -= 1;
                        if depth == 0 {
                            break;
                        }
                        body.push(character);
                    }
                    _ => body.push(character),
                }
            }
            found.push(body);
        }
    }
    found
}

/// Guard against logging request URIs, headers, bodies, or debug-formatted
/// structs from gateway source files.
#[test]
fn tracing_calls_never_log_request_data() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let forbidden = regex::Regex::new(r"\b(uri|headers|request|body)\b|\{:\?\}|\?error\b")
        .unwrap_or_else(|_| unreachable!());
    for entry in std::fs::read_dir(root.join("src")).unwrap_or_else(|_| unreachable!()) {
        let path = entry.unwrap_or_else(|_| unreachable!()).path();
        if path.extension().and_then(|ext| ext.to_str()) != Some("rs") {
            continue;
        }
        let source = std::fs::read_to_string(&path).unwrap_or_else(|_| unreachable!());
        let source = source.split("#[cfg(test)]").next().unwrap_or_default();
        for call in tracing_calls(source) {
            assert!(
                !forbidden.is_match(&call),
                "{}: tracing call must not reference request data or debug formatting: {call}",
                path.display()
            );
        }
    }
}

/// Every route the gateway audits (every `Api::route` plus `/v1/models` and
/// `/v1/provider/models`) must match both `auditRecord` and `auditFields.route`
/// in `_log-policy.tpl`.
#[test]
fn every_audited_route_matches_log_policy() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let policy = std::fs::read_to_string(
        root.join("../../helm/confidential-inference/templates/_log-policy.tpl"),
    )
    .unwrap_or_else(|_| unreachable!());
    let audit_record_pattern = policy
        .lines()
        .find_map(|line| {
            line.trim()
                .strip_prefix("auditRecord: '")
                .and_then(|rest| rest.strip_suffix('\''))
        })
        .unwrap_or_else(|| panic!("missing auditRecord in _log-policy.tpl"));
    let route_field_pattern = policy
        .lines()
        .find_map(|line| {
            line.trim()
                .strip_prefix("route: {string: '")
                .and_then(|rest| rest.strip_suffix("'}"))
        })
        .unwrap_or_else(|| panic!("missing auditFields.route in _log-policy.tpl"));
    assert_eq!(audit_record_pattern, AUDIT_RECORD);
    let audit_record = regex::Regex::new(audit_record_pattern).unwrap_or_else(|_| unreachable!());
    let route_field = regex::Regex::new(route_field_pattern).unwrap_or_else(|_| unreachable!());

    // Extract every `/v1/...` literal from `Api::route` in `src/inference_api.rs`
    // and combine with the catalog/provider model routes.
    let inference_api = std::fs::read_to_string(root.join("src/inference_api.rs"))
        .unwrap_or_else(|_| unreachable!());
    let route_fn = inference_api
        .split("pub(crate) fn route(")
        .nth(1)
        .and_then(|rest| rest.split('}').next())
        .unwrap_or_else(|| panic!("missing Api::route in src/inference_api.rs"));
    let literal = regex::Regex::new(r#""(/v1/[^"]+)""#).unwrap_or_else(|_| unreachable!());
    let mut routes: Vec<String> = literal
        .captures_iter(route_fn)
        .map(|cap| cap[1].to_owned())
        .collect();
    assert!(
        routes.len() >= 4,
        "expected at least 4 Api::route values, found {routes:?}"
    );
    routes.push("/v1/models".to_owned());
    routes.push("/v1/provider/models".to_owned());

    for route in routes {
        assert!(
            route_field.is_match(&route),
            "route {route} does not match auditFields.route ({route_field_pattern})"
        );
        let record = format!(
            r#"{{"event":"gateway_request_completed","key_ref":null,"request_id":"c0ffee00-cafe-4000-8000-deadbeef0001","route":"{route}","status":200}}"#
        );
        assert!(
            audit_record.is_match(&record),
            "audit record for {route} does not match auditRecord ({audit_record_pattern})"
        );
    }
}

/// Canaries placed in query strings, unknown paths, request headers (including
/// `x-request-id`), the `model` field, and request bodies across all gateway
/// routes must never appear in captured logs, Prometheus metrics, or serialized
/// usage events; raw key record IDs must never appear in logs or metrics.
#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn canaries_across_all_routes_leave_nowhere() {
    fn chat_backend(body: &Bytes) -> axum::Json<Value> {
        let request: Value = serde_json::from_slice(body).unwrap_or_default();
        axum::Json(serde_json::json!({
            "id": "chatcmpl-1",
            "model": request["model"],
            "choices": [{
                "index": 0,
                "message": {"role": "assistant", "content": format!("answer {CANARY}")},
                "finish_reason": "stop"
            }],
            "usage": {
                "prompt_tokens": 5,
                "completion_tokens": 3,
                "prompt_tokens_details": {"cached_tokens": 1}
            },
        }))
    }
    async fn completions_backend(body: Bytes) -> impl IntoResponse {
        let request: Value = serde_json::from_slice(&body).unwrap_or_default();
        axum::Json(serde_json::json!({
            "id": "cmpl-1",
            "model": request["model"],
            "choices": [{
                "index": 0,
                "text": format!("answer {CANARY}"),
                "finish_reason": "stop"
            }],
            "usage": {"prompt_tokens": 4, "completion_tokens": 2},
        }))
    }

    let (captured, _guard) = capture();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .unwrap_or_else(|_| unreachable!());
    let address = listener.local_addr().unwrap_or_else(|_| unreachable!());
    let upstream_requests = Arc::new(Mutex::new(String::new()));
    let seen = Arc::clone(&upstream_requests);
    let chat = move |headers: HeaderMap, body: Bytes| async move {
        let request = format!("{headers:?} {}", String::from_utf8_lossy(&body));
        seen.lock()
            .unwrap_or_else(|_| unreachable!())
            .push_str(&request);
        chat_backend(&body)
    };
    tokio::spawn(async move {
        let _ = axum::serve(
            listener,
            Router::new()
                .route("/v1/chat/completions", post(chat))
                .route("/v1/completions", post(completions_backend)),
        )
        .await;
    });

    let pseudonyms = log_privacy::KeyPseudonyms::from_pepper(&PEPPER);
    let metrics = Arc::new(GatewayMetrics::with_key_pseudonyms(
        "test",
        pseudonyms.clone(),
    ));
    let mut usage_models = BTreeMap::new();
    usage_models.insert(
        "deepseek".to_owned(),
        usage::Model {
            served_model: "deepseek".to_owned(),
            model_revision: "0".repeat(40),
            served_models: Vec::new(),
        },
    );
    let recorder = usage::Recorder::new("gateway-test", usage_models, 64, metrics.clone());
    let app = router_with_usage(
        GatewayConfig {
            catalog_model_ids: vec!["deepseek".to_owned()],
            inference_model_ids: vec!["deepseek".to_owned()],
            upstream_base_url: format!("http://{address}"),
            maximum_body_bytes: 64 * 1_024,
            upstream_timeout: Duration::from_secs(5),
            protection: confidential_gateway::protection::ProtectionConfig {
                trusted_proxy_cidrs: vec!["10.0.0.0/8".parse().unwrap_or_else(|_| unreachable!())],
                ..confidential_gateway::protection::ProtectionConfig::default()
            },
            supported_parameters: Vec::new(),
            provider_feed: Some(Arc::new(LiveProviderFeed::from_document(
                serde_json::json!({"data": []}),
            ))),
        },
        Arc::new(Keys),
        Arc::new(TracingAuditSink::new(pseudonyms.clone())),
        metrics.clone(),
        reqwest::Client::new(),
        Some(recorder.clone()),
    );

    let with_canary_headers = |method: &str, uri: &str, body: Body, use_x_api_key: bool| {
        let mut builder = Request::builder()
            .method(method)
            .uri(uri)
            .header(header::CONTENT_TYPE, "application/json")
            .header("x-request-id", format!("req-{CANARY}"))
            .header("x-forwarded-for", CLIENT_ADDRESS)
            .header("x-real-ip", CLIENT_ADDRESS)
            .header("x-custom-canary", CANARY)
            .header(header::USER_AGENT, format!("client/{CANARY}"));
        if use_x_api_key {
            builder = builder
                .header("x-api-key", "accepted")
                .header("anthropic-version", "2023-06-01");
        } else {
            builder = builder.header(header::AUTHORIZATION, "Bearer accepted");
        }
        let mut request = builder.body(body).unwrap_or_else(|_| unreachable!());
        request
            .extensions_mut()
            .insert(axum::extract::ConnectInfo(SocketAddr::from((
                [10, 0, 0, 9],
                40_000,
            ))));
        request
    };

    // GET routes (including health, ready, models, provider/models, and unknown path).
    for (uri, expected_status) in [
        (format!("/health?q={CANARY}"), StatusCode::OK),
        (format!("/ready?q={CANARY}"), StatusCode::OK),
        (format!("/v1/models?q={CANARY}"), StatusCode::OK),
        (format!("/v1/provider/models?q={CANARY}"), StatusCode::OK),
        (
            format!("/v1/unknown/{CANARY}?q={CANARY}"),
            StatusCode::NOT_FOUND,
        ),
    ] {
        let (status, _, _) =
            send(&app, with_canary_headers("GET", &uri, Body::empty(), false)).await;
        assert_eq!(status, expected_status, "{uri}");
    }

    // All four inference routes: valid model (succeeds, records metrics + usage)
    // and canary model (rejected 404).
    let chat_ok = serde_json::json!({
        "model": "deepseek",
        "messages": [{"role": "user", "content": CANARY}],
    });
    let comp_ok = serde_json::json!({
        "model": "deepseek",
        "prompt": CANARY,
    });
    let resp_ok = serde_json::json!({
        "model": "deepseek",
        "input": CANARY,
    });
    let msg_ok = serde_json::json!({
        "model": "deepseek",
        "max_tokens": 16,
        "messages": [{"role": "user", "content": CANARY}],
    });
    let bad_model = serde_json::json!({
        "model": CANARY,
        "max_tokens": 16,
        "messages": [{"role": "user", "content": CANARY}],
        "prompt": CANARY,
        "input": CANARY,
    });

    for (route, body, use_x_api_key, expected_status) in [
        ("/v1/chat/completions", &chat_ok, false, StatusCode::OK),
        (
            "/v1/chat/completions",
            &bad_model,
            false,
            StatusCode::NOT_FOUND,
        ),
        ("/v1/completions", &comp_ok, false, StatusCode::OK),
        ("/v1/completions", &bad_model, false, StatusCode::NOT_FOUND),
        ("/v1/responses", &resp_ok, false, StatusCode::OK),
        ("/v1/responses", &bad_model, false, StatusCode::NOT_FOUND),
        ("/v1/messages", &msg_ok, true, StatusCode::OK),
        ("/v1/messages", &bad_model, true, StatusCode::NOT_FOUND),
    ] {
        let uri = format!("{route}?q={CANARY}");
        let (status, _, response_body) = send(
            &app,
            with_canary_headers("POST", &uri, Body::from(body.to_string()), use_x_api_key),
        )
        .await;
        assert_eq!(status, expected_status, "{uri}: {response_body}");
    }

    // POST to unknown path with canary in path, query, headers, and body.
    let (status, _, _) = send(
        &app,
        with_canary_headers(
            "POST",
            &format!("/v1/unknown/{CANARY}?q={CANARY}"),
            Body::from(bad_model.to_string()),
            false,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    // 1. Logs: no canary, client address, raw key ID, or bearer; all lines reviewed.
    let logs = captured.text();
    assert_private(&logs);
    let log_messages: Vec<String> = logs
        .lines()
        .filter_map(|line| {
            serde_json::from_str::<Value>(line)
                .ok()
                .and_then(|value| value["message"].as_str().map(ToOwned::to_owned))
        })
        .collect();
    assert!(
        log_messages
            .iter()
            .any(|message| message.contains(r#""route":"/v1/messages""#)),
        "{logs}"
    );
    assert!(
        log_messages
            .iter()
            .any(|message| message.contains(r#""route":"/v1/provider/models""#)),
        "{logs}"
    );

    // 2. Prometheus metrics: no canary, client address, raw key ID, or bearer;
    //    pseudonymized key_id IS present.
    let prometheus = metrics.render_prometheus();
    let expected_pseudonym = pseudonyms.pseudonym(KEY_RECORD);
    for secret in [CANARY, CLIENT_ADDRESS, KEY_RECORD, "Bearer accepted"] {
        assert!(
            !prometheus.contains(secret),
            "metrics carry {secret}:\n{prometheus}"
        );
    }
    assert!(
        prometheus.contains(&format!("key_id=\"{expected_pseudonym}\"")),
        "expected pseudonymized key_id in metrics:\n{prometheus}"
    );

    // 3. Serialized usage events: recorded for the 4 successful inference calls
    //    and free of canary, client address, or bearer.
    let (_, events) = recorder
        .batch(64)
        .unwrap_or_else(|| panic!("expected recorded usage events"));
    assert_eq!(events.len(), 4, "{events:?}");
    let serialized = serde_json::to_string(&events).unwrap_or_else(|_| unreachable!());
    for secret in [CANARY, CLIENT_ADDRESS, "Bearer accepted"] {
        assert!(
            !serialized.contains(secret),
            "usage events carry {secret}:\n{serialized}"
        );
    }

    // 4. Only the upstream request carries the routing key; nothing carries the routing pepper or secret.
    let upstream = upstream_requests.lock().unwrap_or_else(|_| unreachable!());
    assert!(upstream.contains(ROUTING_KEY), "{upstream}");
    for secret in [ROUTING_PEPPER, ROUTING_SECRET] {
        assert!(!upstream.contains(secret), "{upstream}");
    }
    for (place, text) in [
        ("logs", &logs),
        ("metrics", &prometheus),
        ("usage", &serialized),
    ] {
        for value in [ROUTING_KEY, ROUTING_PEPPER, ROUTING_SECRET] {
            assert!(!text.contains(value), "{place} carry {value}");
        }
    }
}
