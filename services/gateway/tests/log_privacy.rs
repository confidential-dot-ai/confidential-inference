//! Request content, client addresses and raw key record IDs never reach the
//! gateway logs, and an upstream error text never reaches the caller.
//!
//! Each test captures every log line that the production log layer
//! (`log_privacy::stdout_layer`) writes, with `RUST_LOG=trace` for all other
//! targets, so the HTTP libraries' debug output is in scope too. Every
//! captured line must be a JSON object whose message the node log agent and
//! the collector keep: a listed fixed message, the audit record, or the admin
//! decision record.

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
    http::{Request, StatusCode, header},
    response::IntoResponse,
    routing::post,
};
use confidential_gateway::{
    ApiKeyVerifier, GatewayConfig, TracingAuditSink, log_privacy,
    metrics::{GatewayMetrics, MetricsSource},
    provider_feed::LiveProviderFeed,
    router, router_with_usage, usage,
};
use serde_json::Value;
use tower::ServiceExt;
use tracing_subscriber::layer::SubscriberExt;

const CANARY: &str = "CANARY_7f3a91_PRIVATE_PROMPT_TEXT";
const CLIENT_ADDRESS: &str = "198.51.100.77";
const KEY_RECORD: &str = "key_record_privacy_1";
const PEPPER: [u8; 32] = [42; 32];
/// The audit record pattern of the node log agent and the collector. Keep it
/// equal to the chart's pattern.
const AUDIT_RECORD: &str = r#"^[{]"event":"gateway_request_completed","key_ref":("kp_[0-9a-f]{24}"|null),"request_id":"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}","route":"/v1/(models|provider/models|chat/completions|completions|responses|messages)","status":[1-5][0-9][0-9][}]$"#;
/// The admin decision record pattern of the node log agent and the
/// collector. Keep it equal to the chart's pattern.
const ADMIN_RECORD: &str = r#"^[{]"decision":"(allow|refuse)","event":"gateway_admin_decision","method":"(GET|PUT|POST|DELETE|PATCH|HEAD|OPTIONS|OTHER)","reason":(null|"[a-z_]{1,64}"),"request_id":"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}","route":"(/admin/v1/[a-z0-9/-]{1,64}|unmatched)"[}]$"#;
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
    let admin = regex::Regex::new(ADMIN_RECORD).unwrap_or_else(|_| unreachable!());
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
            is_listed(&list, message) || audit.is_match(message) || admin.is_match(message),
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

const ADMIN_KEY: &str = "cia_admin_privacy";
type Headers = Vec<(String, String)>;
const SNAPSHOT_ROUTE: &str = "/admin/v1/api-keys/snapshot";

/// An admin signer and the gateway with one admin route behind the admin
/// check, reached through a trusted proxy.
struct Admin {
    signer: ring::signature::EcdsaKeyPair,
    app: Router,
}

impl Admin {
    fn new(allowed: &[&str]) -> Self {
        Self::with_body_timeout(
            allowed,
            confidential_gateway::protection::ProtectionConfig::default().body_timeout,
        )
    }

    fn with_body_timeout(allowed: &[&str], body_timeout: Duration) -> Self {
        Self::with_limits(
            allowed,
            body_timeout,
            confidential_gateway::protection::ProtectionConfig::default()
                .global_request_concurrency,
        )
    }

    fn with_limits(
        allowed: &[&str],
        body_timeout: Duration,
        global_request_concurrency: usize,
    ) -> Self {
        use confidential_gateway::admin_auth::{
            AdminRequestVerifier, require_signed_admin_request,
        };
        use sha2::Digest as _;

        let certified = rcgen::generate_simple_self_signed(vec!["admin-client".to_owned()])
            .unwrap_or_else(|_| unreachable!());
        let signer = ring::signature::EcdsaKeyPair::from_pkcs8(
            &ring::signature::ECDSA_P256_SHA256_ASN1_SIGNING,
            &certified.signing_key.serialize_der(),
            &ring::rand::SystemRandom::new(),
        )
        .unwrap_or_else(|_| unreachable!());
        let trusted: Vec<ipnet::IpNet> =
            vec!["10.0.0.0/8".parse().unwrap_or_else(|_| unreachable!())];
        let verifier = AdminRequestVerifier::from_certificate_pem(certified.cert.pem().as_bytes())
            .and_then(|verifier| {
                verifier
                    .with_api_key_hashes(hex::encode(sha2::Sha256::digest(ADMIN_KEY)).as_bytes())
            })
            .unwrap_or_else(|_| unreachable!())
            .with_body_timeout(body_timeout)
            .with_allowed_sources(
                allowed
                    .iter()
                    .map(|cidr| cidr.parse().unwrap_or_else(|_| unreachable!()))
                    .collect(),
                trusted.clone(),
            );
        let admin = Router::new()
            .route(
                SNAPSHOT_ROUTE,
                axum::routing::put(|| async { StatusCode::NO_CONTENT }),
            )
            .layer(axum::middleware::from_fn_with_state(
                verifier,
                require_signed_admin_request,
            ));
        let app = confidential_gateway::router_with_admin(
            GatewayConfig {
                catalog_model_ids: vec!["deepseek".to_owned()],
                inference_model_ids: vec!["deepseek".to_owned()],
                upstream_base_url: "http://127.0.0.1:1".to_owned(),
                maximum_body_bytes: 64 * 1_024,
                upstream_timeout: Duration::from_secs(5),
                protection: confidential_gateway::protection::ProtectionConfig {
                    trusted_proxy_cidrs: trusted,
                    requests_per_address_per_second: 100_000,
                    global_request_concurrency,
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
            None,
            admin,
        );
        Self { signer, app }
    }

    /// The v1 signature headers of `body`, signed at `timestamp`.
    fn signed(&self, timestamp: u64, nonce: &str, body: &str) -> Headers {
        use sha2::Digest as _;

        let timestamp = timestamp.to_string();
        let body_hash = hex::encode(sha2::Sha256::digest(body));
        let canonical = confidential_gateway::admin_auth::canonical_request(
            "PUT",
            SNAPSHOT_ROUTE,
            &timestamp,
            nonce,
            &body_hash,
        );
        let signature = self
            .signer
            .sign(&ring::rand::SystemRandom::new(), canonical.as_bytes())
            .unwrap_or_else(|_| unreachable!());
        [
            ("x-admin-signature-version", "v1".to_owned()),
            ("x-admin-timestamp", timestamp),
            ("x-admin-nonce", nonce.to_owned()),
            ("x-admin-body-sha256", body_hash),
            (
                "x-admin-signature",
                base64::Engine::encode(
                    &base64::engine::general_purpose::URL_SAFE_NO_PAD,
                    signature.as_ref(),
                ),
            ),
        ]
        .into_iter()
        .map(|(name, value)| (name.to_owned(), value))
        .collect()
    }
}

fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_else(|_| unreachable!())
        .as_secs()
}

/// An admin request from `peer`, which forwards for `CLIENT_ADDRESS`. With
/// no peer, the request has neither a connection address nor forwarding
/// headers.
fn admin_request(peer: Option<[u8; 4]>, headers: &[(String, String)], body: &str) -> Request<Body> {
    let mut builder = Request::builder().method("PUT").uri(SNAPSHOT_ROUTE);
    if peer.is_some() {
        builder = builder
            .header("x-forwarded-for", CLIENT_ADDRESS)
            .header("x-real-ip", CLIENT_ADDRESS);
    }
    for (name, value) in headers {
        builder = builder.header(name, value);
    }
    let mut request = builder
        .body(Body::from(body.to_owned()))
        .unwrap_or_else(|_| unreachable!());
    if let Some(peer) = peer {
        request
            .extensions_mut()
            .insert(axum::extract::ConnectInfo(SocketAddr::from((peer, 40_000))));
    }
    request
}

fn named(name: &str, value: &str) -> (String, String) {
    (name.to_owned(), value.to_owned())
}

/// Sends `request` and checks its answer and its one admin decision record:
/// the record names the outcome and carries the response's request ID.
async fn assert_decision(
    admin: &Admin,
    captured: &Captured,
    request: Request<Body>,
    status: StatusCode,
    reason: Option<&str>,
) {
    let before = captured.text().lines().count();
    let (answered, headers, body) = send(&admin.app, request).await;
    assert_eq!(answered, status, "{reason:?}: {body}");
    let request_id = headers
        .get("x-ci-request-id")
        .and_then(|value| value.to_str().ok())
        .unwrap_or_else(|| panic!("{reason:?}: no x-ci-request-id"))
        .to_owned();
    if let Some(reason) = reason {
        let value: Value = serde_json::from_str(&body).unwrap_or_default();
        let code = value.get("code").unwrap_or(&value["error"]["code"]);
        assert_eq!(code, reason, "{body}");
    }
    let logs = captured.text();
    let records: Vec<Value> = logs
        .lines()
        .skip(before)
        .filter_map(|line| serde_json::from_str::<Value>(line).ok())
        .filter_map(|line| serde_json::from_str(line["message"].as_str()?).ok())
        .filter(|record: &Value| record["event"] == "gateway_admin_decision")
        .collect();
    assert_eq!(
        records,
        vec![serde_json::json!({
            "decision": if reason.is_some() { "refuse" } else { "allow" },
            "event": "gateway_admin_decision",
            "method": "PUT",
            "reason": reason,
            "request_id": request_id,
            "route": SNAPSHOT_ROUTE,
        })],
        "{logs}"
    );
}

#[tokio::test]
async fn every_admin_decision_writes_one_record_with_the_request_id() {
    let (captured, _guard) = capture();
    let admin = Admin::new(&[]);
    let peer = Some([10, 0, 0, 9]);
    let key = |value: &str| vec![named("authorization", value)];
    let body = format!(r#"{{"canary":"{CANARY}"}}"#);
    let time = now();
    let signed = admin.signed(time, "0123456789abcdef0123456789abcdef", &body);
    let with = |name: &str, value: &str| {
        let mut headers: Headers = signed
            .iter()
            .filter(|(other, _)| other != name)
            .cloned()
            .collect();
        headers.push(named(name, value));
        headers
    };
    let mut duplicated = signed.clone();
    duplicated.push(named("x-admin-signature-version", "v1"));
    let cases: Vec<(Headers, StatusCode, Option<&str>)> = vec![
        (
            key(&format!("Bearer {ADMIN_KEY}")),
            StatusCode::NO_CONTENT,
            None,
        ),
        (signed.clone(), StatusCode::NO_CONTENT, None),
        (
            signed.clone(),
            StatusCode::UNAUTHORIZED,
            Some("replayed_signature"),
        ),
        (
            key("Bearer cia_other"),
            StatusCode::UNAUTHORIZED,
            Some("invalid_api_key"),
        ),
        (
            key(ADMIN_KEY),
            StatusCode::UNAUTHORIZED,
            Some("invalid_authorization"),
        ),
        (
            Vec::new(),
            StatusCode::UNAUTHORIZED,
            Some("missing_signature"),
        ),
        (
            duplicated,
            StatusCode::UNAUTHORIZED,
            Some("duplicate_signature_header"),
        ),
        (
            with("x-admin-signature-version", "v2"),
            StatusCode::UNAUTHORIZED,
            Some("unsupported_signature_version"),
        ),
        (
            with("x-admin-timestamp", "soon"),
            StatusCode::UNAUTHORIZED,
            Some("invalid_timestamp"),
        ),
        (
            with("x-admin-timestamp", "1"),
            StatusCode::UNAUTHORIZED,
            Some("stale_signature"),
        ),
        (
            with("x-admin-nonce", "short"),
            StatusCode::UNAUTHORIZED,
            Some("invalid_nonce"),
        ),
        (
            with("x-admin-body-sha256", &"0".repeat(64)),
            StatusCode::UNAUTHORIZED,
            Some("body_hash_mismatch"),
        ),
        (
            with("x-admin-signature", "AAAA"),
            StatusCode::UNAUTHORIZED,
            Some("invalid_signature"),
        ),
    ];
    for (headers, status, reason) in cases {
        assert_decision(
            &admin,
            &captured,
            admin_request(peer, &headers, &body),
            status,
            reason,
        )
        .await;
    }
    let logs = captured.text();
    assert_private(&logs);
    assert!(!logs.contains(ADMIN_KEY), "{logs}");
    assert!(
        message_list().contains(ADMIN_RECORD),
        "the chart's adminRecord differs from ADMIN_RECORD"
    );
}

#[tokio::test]
async fn the_admin_source_allowlist_refuses_outside_addresses_before_any_credential() {
    let (captured, _guard) = capture();
    let accepted = vec![named("authorization", &format!("Bearer {ADMIN_KEY}"))];

    // The trusted proxy forwards for CLIENT_ADDRESS, inside the list: the
    // request reaches the credential check.
    let inside = Admin::new(&["198.51.100.0/24"]);
    let peer = Some([10, 0, 0, 9]);
    assert_decision(
        &inside,
        &captured,
        admin_request(peer, &accepted, ""),
        StatusCode::NO_CONTENT,
        None,
    )
    .await;
    assert_decision(
        &inside,
        &captured,
        admin_request(peer, &[], ""),
        StatusCode::UNAUTHORIZED,
        Some("missing_signature"),
    )
    .await;

    // Outside the list, a valid key is refused.
    let outside = Admin::new(&["203.0.113.0/24"]);
    assert_decision(
        &outside,
        &captured,
        admin_request(peer, &accepted, ""),
        StatusCode::FORBIDDEN,
        Some("source_not_allowed"),
    )
    .await;
    // An untrusted peer cannot claim an allowed address, and a request whose
    // connection address is unknown is refused.
    let mut forged = admin_request(Some([192, 0, 2, 5]), &accepted, "");
    forged.headers_mut().insert(
        "x-forwarded-for",
        header::HeaderValue::from_static("203.0.113.9"),
    );
    forged.headers_mut().remove("x-real-ip");
    for request in [forged, admin_request(None, &accepted, "")] {
        assert_decision(
            &outside,
            &captured,
            request,
            StatusCode::FORBIDDEN,
            Some("source_not_allowed"),
        )
        .await;
    }
    assert_private(&captured.text());
}

fn pending_body() -> Body {
    Body::from_stream(futures_util::stream::pending::<Result<Bytes, std::io::Error>>())
}

#[tokio::test]
async fn admin_refusals_around_the_signature_check_write_a_record() {
    let (captured, _guard) = capture();
    let admin = Admin::with_body_timeout(&[], Duration::from_millis(100));
    let peer = Some([10, 0, 0, 9]);

    let mut request = admin_request(peer, &admin.signed(now(), &"a".repeat(32), ""), "");
    request.headers_mut().insert(
        "x-admin-nonce",
        header::HeaderValue::from_bytes(b"\xff").unwrap_or_else(|_| unreachable!()),
    );
    let too_large = "x".repeat((1 << 20) + 1);
    let mut stalled = admin_request(peer, &[], "");
    *stalled.body_mut() = pending_body();
    for (request, status, reason) in [
        (
            request,
            StatusCode::UNAUTHORIZED,
            "invalid_signature_header",
        ),
        (
            admin_request(peer, &[], &too_large),
            StatusCode::UNAUTHORIZED,
            "invalid_body",
        ),
        (stalled, StatusCode::REQUEST_TIMEOUT, "request_body_timeout"),
    ] {
        assert_decision(&admin, &captured, request, status, Some(reason)).await;
    }

    // Every signed body read is busy.
    let mut reads = Vec::new();
    for _ in 0..8 {
        let mut request = admin_request(peer, &[], "");
        *request.body_mut() = pending_body();
        let mut read = Box::pin(admin.app.clone().oneshot(request));
        assert!(futures_util::poll!(&mut read).is_pending());
        reads.push(read);
    }
    assert_decision(
        &admin,
        &captured,
        admin_request(peer, &[], ""),
        StatusCode::TOO_MANY_REQUESTS,
        Some("admin_body_capacity"),
    )
    .await;
    for read in reads {
        let status = read.await.map(|response| response.status());
        assert_eq!(status.ok(), Some(StatusCode::REQUEST_TIMEOUT));
    }

    // Every nonce slot holds a live nonce.
    let time = now();
    for index in 0..4_096_u32 {
        let headers = admin.signed(time, &format!("{index:032x}"), "");
        let (status, _, body) = send(&admin.app, admin_request(peer, &headers, "")).await;
        assert_eq!(status, StatusCode::NO_CONTENT, "{index}: {body}");
    }
    let headers = admin.signed(time, &"f".repeat(32), "");
    assert_decision(
        &admin,
        &captured,
        admin_request(peer, &headers, ""),
        StatusCode::UNAUTHORIZED,
        Some("nonce_store_full"),
    )
    .await;
    assert_private(&captured.text());
}

#[tokio::test]
async fn an_unknown_path_is_not_an_admin_request() {
    let (captured, _guard) = capture();
    let admin = Admin::new(&["203.0.113.0/24"]);
    let peer = Some([10, 0, 0, 9]);
    for path in ["/favicon.ico", "/v1/embeddings", "/admin/v1/unknown"] {
        let mut request = admin_request(peer, &[], "");
        *request.uri_mut() = path.parse().unwrap_or_else(|_| unreachable!());
        let (status, _, body) = send(&admin.app, request).await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{path}: {body}");
    }
    assert!(
        !captured.text().contains("gateway_admin_decision"),
        "{}",
        captured.text()
    );
    assert_decision(
        &admin,
        &captured,
        admin_request(peer, &[], ""),
        StatusCode::FORBIDDEN,
        Some("source_not_allowed"),
    )
    .await;
}

/// A source refusal frees its request capacity before it drains the body, so a
/// stalled upload from outside the allowlist does not hold a global slot.
#[tokio::test]
async fn a_source_refusal_releases_capacity_before_draining() {
    let (captured, _guard) = capture();
    let admin = Admin::with_limits(
        &["203.0.113.0/24"],
        confidential_gateway::protection::ProtectionConfig::default().body_timeout,
        1,
    );
    let peer = Some([10, 0, 0, 9]);
    let (drain_started, mut drain_started_rx) = tokio::sync::mpsc::unbounded_channel();
    let mut stalled = admin_request(peer, &[], "");
    *stalled.body_mut() = Body::from_stream(futures_util::stream::poll_fn(move |_| {
        let _ = drain_started.send(());
        std::task::Poll::<Option<Result<Bytes, std::io::Error>>>::Pending
    }));
    let refused = tokio::spawn(admin.app.clone().oneshot(stalled));
    drain_started_rx
        .recv()
        .await
        .unwrap_or_else(|| unreachable!("the source refusal began draining the body"));
    assert_decision(
        &admin,
        &captured,
        admin_request(peer, &[], ""),
        StatusCode::FORBIDDEN,
        Some("source_not_allowed"),
    )
    .await;
    refused.abort();
}

/// A client outside the allowlist that is still uploading gets the 403 on a
/// connection that is not reset, so the front door relays it.
/// Uploads a body in two halves twice on one connection, and returns whether
/// each upload was written whole and the answer, read until it holds `end`.
async fn split_uploads(
    app: axum::Router,
    method: &str,
    path: &str,
    end: &str,
) -> Vec<(bool, String)> {
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .unwrap_or_else(|_| unreachable!());
    let address = listener.local_addr().unwrap_or_else(|_| unreachable!());
    tokio::spawn(async move {
        let _ = axum::serve(
            listener,
            app.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .await;
    });
    let mut stream = tokio::net::TcpStream::connect(address)
        .await
        .unwrap_or_else(|_| unreachable!());
    let body = vec![b'x'; 64 * 1_024];
    let mut uploads = Vec::new();
    for _ in 0..2 {
        let head = format!(
            "{method} {path} HTTP/1.1\r\nHost: gateway\r\nContent-Length: {}\r\n\r\n",
            body.len()
        );
        let (first, rest) = body.split_at(body.len() / 2);
        let mut written = stream.write_all(head.as_bytes()).await.is_ok()
            && stream.write_all(first).await.is_ok();
        tokio::time::sleep(Duration::from_millis(100)).await;
        written = written && stream.write_all(rest).await.is_ok();
        let mut answer = Vec::new();
        let mut buffer = [0u8; 4_096];
        while !String::from_utf8_lossy(&answer).contains(end) {
            match tokio::time::timeout(Duration::from_secs(5), stream.read(&mut buffer)).await {
                Ok(Ok(read)) if read > 0 => answer.extend_from_slice(&buffer[..read]),
                _ => break,
            }
        }
        uploads.push((written, String::from_utf8_lossy(&answer).into_owned()));
    }
    uploads
}

#[tokio::test]
async fn a_source_refusal_reaches_a_client_that_is_still_uploading() {
    let (_captured, _guard) = capture();
    let admin = Admin::new(&["203.0.113.0/24"]);
    for (written, answer) in split_uploads(
        admin.app.clone(),
        "PUT",
        SNAPSHOT_ROUTE,
        "source_not_allowed",
    )
    .await
    {
        assert!(written, "the upload was cut off: {answer:?}");
        assert!(answer.starts_with("HTTP/1.1 403"), "{answer:?}");
        assert!(answer.contains("source_not_allowed"), "{answer:?}");
    }
}

#[tokio::test]
async fn an_unknown_path_reaches_a_client_that_is_still_uploading() {
    let (_captured, _guard) = capture();
    let admin = Admin::new(&[]);
    for (written, answer) in
        split_uploads(admin.app.clone(), "POST", "/v1/embeddings", "\r\n\r\n").await
    {
        assert!(written, "the upload was cut off: {answer:?}");
        assert!(answer.starts_with("HTTP/1.1 404"), "{answer:?}");
    }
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
    async fn chat_backend(body: Bytes) -> impl IntoResponse {
        let request: Value = serde_json::from_slice(&body).unwrap_or_default();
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
    tokio::spawn(async move {
        let _ = axum::serve(
            listener,
            Router::new()
                .route("/v1/chat/completions", post(chat_backend))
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
}
