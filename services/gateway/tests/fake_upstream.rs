use std::{
    collections::{BTreeMap, BTreeSet},
    net::SocketAddr,
    sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};

use axum::{
    Json, Router,
    body::{Body, Bytes},
    http::{HeaderMap, Request, StatusCode, header},
    routing::post,
};
use confidential_gateway::{
    ApiKeyVerifier, AuditEvent, AuditSink, GatewayConfig, api_keys::KeyStore,
    live_catalog::LiveModelCatalog, metrics::GatewayMetrics, router, router_with_admin_and_catalog,
    routing_key::RoutingKeys,
};
use serde_json::{Value, json};
use tokio::sync::oneshot;
use tower::ServiceExt;

const PEPPER: &[u8; 32] = b"fake-upstream-api-key-pepper-001";
const OTHER_PEPPER: &[u8; 32] = b"fake-upstream-api-key-pepper-002";
const CHAT: &str = "/v1/chat/completions";
/// A chat opening with its keys out of order. `routing_key_vectors.py` holds
/// the same text.
const CHAT_OPENING: &str = r#"{"model":"deepseek","messages":[{"role":"system","content":"Réponds en une ligne.\n\"brief\"\u2028\u0007"},{"role":"assistant"},{"role":"user","content":[{"type":"text","text":"Grüße, 世界","cache_control":{"type":"ephemeral","ttl":1.0}},{"type":"text","text":"second part"}]},{"role":"assistant","content":"later"}]}"#;
// The output of `python3 routing_key_vectors.py`.
const CHAT_KEY: &str = "3c3ac72ae1ae10561c9bbc231353ca27";
const RESPONSES_KEY: &str = "b8887cffa9879b93f7c86b816f230e6e";
const MESSAGES_KEY: &str = "b73844fbf86dd85bc68e875a8e531287";
const SECOND_BEARER_KEY: &str = "76d69b33225d76191b3f4874a57dc4af";
const OTHER_PEPPER_KEY: &str = "a4c79c236af207355d9b9c92efae387b";
const ACCEPTED_SALT: &str = "7e842c1d3a0f00326cd612fea1561bce369c156cdca4fb5050004026c62dea51";
const SECOND_BEARER_SALT: &str = "b73f992bc9bc688ed6ccd027850cc85520aae7ccfd8a9168ecd766062cf65299";
const PARTITIONED_SALT: &str = "90c7c228ab4589942ed7a193db1fac1813de58b68946f86f27db1e2e2933be8a";

/// Fixed bearers, and the routing keys of a key store.
struct Keys(KeyStore);

impl ApiKeyVerifier for Keys {
    fn verify_bearer(&self, value: &str) -> Option<String> {
        match value {
            "accepted" => Some("key_record_1".to_owned()),
            value if value == second_bearer() => Some("key_record_1".to_owned()),
            "accepted-2" => Some("key_record_2".to_owned()),
            _ => None,
        }
    }

    fn routing_keys(&self, bearer: &str) -> RoutingKeys {
        self.0.routing_keys(bearer)
    }
}

fn keys(pepper: &[u8; 32]) -> Arc<Keys> {
    Arc::new(Keys(
        KeyStore::new(pepper.to_vec(), "").unwrap_or_else(|_| unreachable!()),
    ))
}

/// A second bearer of `key_record_1`, at the 256-byte limit.
fn second_bearer() -> String {
    "0123456789abcdef".repeat(16)
}

struct Audit;

impl AuditSink for Audit {
    fn record(&self, _: AuditEvent) {}
}

#[derive(Default)]
struct CapturedAudit(Mutex<Vec<AuditEvent>>);

impl AuditSink for CapturedAudit {
    fn record(&self, event: AuditEvent) {
        self.0.lock().unwrap_or_else(|_| unreachable!()).push(event);
    }
}

async fn spawn_upstream() -> (SocketAddr, oneshot::Sender<()>) {
    async fn completion(Json(value): Json<Value>) -> Json<Value> {
        Json(json!({
            "id": "response-1",
            "object": "chat.completion",
            "model": value["model"],
            "choices": [{"index":0,"message":{"role":"assistant","content":"ok"},"finish_reason":"stop"}]
        }))
    }
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .unwrap_or_else(|_| unreachable!());
    let address = listener.local_addr().unwrap_or_else(|_| unreachable!());
    let (stop_tx, stop_rx) = oneshot::channel();
    tokio::spawn(async move {
        let _ = axum::serve(
            listener,
            Router::new()
                .route("/v1/chat/completions", post(completion))
                .into_make_service(),
        )
        .with_graceful_shutdown(async {
            let _ = stop_rx.await;
        })
        .await;
    });
    (address, stop_tx)
}

async fn spawn_unavailable_upstream() -> (SocketAddr, oneshot::Sender<()>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .unwrap_or_else(|_| unreachable!());
    let address = listener.local_addr().unwrap_or_else(|_| unreachable!());
    let (stop_tx, stop_rx) = oneshot::channel();
    tokio::spawn(async move {
        let _ = axum::serve(
            listener,
            Router::new().route(
                "/v1/chat/completions",
                post(|| async { StatusCode::SERVICE_UNAVAILABLE }),
            ),
        )
        .with_graceful_shutdown(async {
            let _ = stop_rx.await;
        })
        .await;
    });
    (address, stop_tx)
}

async fn spawn_redirect_upstream(
    status: StatusCode,
    location: String,
) -> (SocketAddr, oneshot::Sender<()>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .unwrap_or_else(|_| unreachable!());
    let address = listener.local_addr().unwrap_or_else(|_| unreachable!());
    let (stop_tx, stop_rx) = oneshot::channel();
    tokio::spawn(async move {
        let _ = axum::serve(
            listener,
            Router::new().route(
                "/v1/chat/completions",
                post(move || {
                    let location = location.clone();
                    async move { (status, [(header::LOCATION, location)]) }
                }),
            ),
        )
        .with_graceful_shutdown(async {
            let _ = stop_rx.await;
        })
        .await;
    });
    (address, stop_tx)
}

async fn spawn_capture() -> (SocketAddr, Arc<AtomicUsize>, oneshot::Sender<()>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .unwrap_or_else(|_| unreachable!());
    let address = listener.local_addr().unwrap_or_else(|_| unreachable!());
    let body_length = Arc::new(AtomicUsize::new(0));
    let observed_body_length = Arc::clone(&body_length);
    let (stop_tx, stop_rx) = oneshot::channel();
    tokio::spawn(async move {
        let _ = axum::serve(
            listener,
            Router::new().route(
                "/capture",
                post(move |body: Bytes| {
                    let observed_body_length = Arc::clone(&observed_body_length);
                    async move {
                        observed_body_length.store(body.len(), Ordering::SeqCst);
                        StatusCode::NO_CONTENT
                    }
                }),
            ),
        )
        .with_graceful_shutdown(async {
            let _ = stop_rx.await;
        })
        .await;
    });
    (address, body_length, stop_tx)
}

fn no_redirect_client() -> reqwest::Client {
    reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap_or_else(|_| unreachable!())
}

fn app_with_client(address: SocketAddr, client: reqwest::Client) -> Router {
    app_with_audit(address, client, Arc::new(Audit), PEPPER)
}

fn config(address: SocketAddr) -> GatewayConfig {
    GatewayConfig {
        catalog_model_ids: vec!["deepseek".to_owned()],
        inference_model_ids: vec!["deepseek".to_owned()],
        upstream_base_url: format!("http://{address}"),
        maximum_body_bytes: 1_024 * 1_024,
        upstream_timeout: Duration::from_secs(5),
        protection: confidential_gateway::protection::ProtectionConfig::default(),
        supported_parameters: Vec::new(),
        provider_feed: None,
    }
}

fn app_with_audit(
    address: SocketAddr,
    client: reqwest::Client,
    audit: Arc<dyn AuditSink>,
    pepper: &[u8; 32],
) -> Router {
    router(
        config(address),
        keys(pepper),
        audit,
        Arc::new(GatewayMetrics::new("test")),
        client,
    )
}

fn app(address: SocketAddr) -> Router {
    app_with_client(address, no_redirect_client())
}

#[tokio::test]
async fn caller_ids_cannot_enter_audit_records_or_upstream_headers() {
    let observed = Arc::new(Mutex::new(Vec::<String>::new()));
    let captured = Arc::clone(&observed);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .unwrap_or_else(|_| unreachable!());
    let address = listener.local_addr().unwrap_or_else(|_| unreachable!());
    let server = tokio::spawn(async move {
        let _ = axum::serve(
            listener,
            Router::new().route(
                "/v1/chat/completions",
                post(move |headers: HeaderMap| {
                    let captured = Arc::clone(&captured);
                    async move {
                        captured.lock().unwrap_or_else(|_| unreachable!()).push(
                            headers["x-request-id"]
                                .to_str()
                                .unwrap_or_default()
                                .to_owned(),
                        );
                        Json(json!({"model":"deepseek","choices":[]}))
                    }
                }),
            ),
        )
        .await;
    });
    let audit = Arc::new(CapturedAudit::default());
    let gateway = app_with_audit(address, no_redirect_client(), audit.clone(), PEPPER);
    let private = "PRIVATE_PROMPT_RESPONSE_CREDENTIAL_IN_CLIENT_ID";
    let mut public_ids = Vec::new();
    for (route, caller_id) in [
        ("/v1/models", private),
        ("/v1/chat/completions", private),
        (
            "/v1/chat/completions",
            "c0ffee00-cafe-4000-8000-deadbeef0001",
        ),
    ] {
        let mut request = Request::builder()
            .uri(route)
            .header("x-request-id", caller_id)
            .header("x-ci-request-id", caller_id)
            .header(header::ORIGIN, "https://example.test");
        let body = if route == "/v1/models" {
            Body::empty()
        } else {
            request = request
                .method("POST")
                .header(header::AUTHORIZATION, "Bearer accepted")
                .header(header::CONTENT_TYPE, "application/json");
            Body::from(r#"{"model":"deepseek","messages":[]}"#)
        };
        let response = gateway
            .clone()
            .oneshot(request.body(body).unwrap_or_else(|_| unreachable!()))
            .await
            .unwrap_or_else(|_| unreachable!());
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(response.headers()["x-request-id"], caller_id);
        assert_ne!(response.headers()["x-ci-request-id"], caller_id);
        public_ids.push(
            response.headers()["x-ci-request-id"]
                .to_str()
                .unwrap_or_default()
                .to_owned(),
        );
        assert!(
            response.headers()["access-control-expose-headers"]
                .to_str()
                .unwrap_or_default()
                .contains("x-ci-request-id")
        );
    }
    let events = audit.0.lock().unwrap_or_else(|_| unreachable!());
    assert_eq!(events.len(), 3);
    assert_eq!(
        public_ids,
        events
            .iter()
            .map(|event| event.request_id.clone())
            .collect::<Vec<_>>()
    );
    let serialized = serde_json::to_string(&*events).unwrap_or_default();
    assert!(!serialized.contains(private));
    assert!(!serialized.contains("c0ffee00-cafe-4000-8000-deadbeef0001"));
    assert!(
        events
            .iter()
            .all(|event| uuid::Uuid::parse_str(&event.request_id).is_ok())
    );
    assert_ne!(events[0].request_id, events[1].request_id);
    assert_ne!(events[1].request_id, events[2].request_id);
    assert_eq!(events[1].key_id.as_deref(), Some("key_record_1"));
    assert_eq!(
        *observed.lock().unwrap_or_else(|_| unreachable!()),
        vec![events[1].request_id.clone(), events[2].request_id.clone()]
    );
    server.abort();
}

#[tokio::test]
async fn gateway_forwards_to_the_internal_router_without_the_caller_key() {
    let (address, stop) = spawn_upstream().await;
    let response = app(address)
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/chat/completions")
                .header("authorization", "Bearer accepted")
                .header("content-type", "application/json")
                .body(Body::from(
                    json!({"model":"deepseek","messages":[{"role":"user","content":"hello"}]})
                        .to_string(),
                ))
                .unwrap_or_else(|_| unreachable!()),
        )
        .await
        .unwrap_or_else(|_| unreachable!());
    assert_eq!(response.status(), 200);
    let _ = stop.send(());
}

#[tokio::test]
async fn gateway_does_not_authorize_an_unknown_model_for_forwarding() {
    let (address, stop) = spawn_upstream().await;
    let response = app(address)
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/chat/completions")
                .header("authorization", "Bearer accepted")
                .header("content-type", "application/json")
                .body(Body::from(json!({"model":"unknown"}).to_string()))
                .unwrap_or_else(|_| unreachable!()),
        )
        .await
        .unwrap_or_else(|_| unreachable!());
    assert_eq!(response.status(), 404);
    let body = axum::body::to_bytes(response.into_body(), 1_024)
        .await
        .unwrap_or_else(|_| unreachable!());
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&body).unwrap_or_default()["error"]["code"],
        "model_not_found"
    );
    let _ = stop.send(());
}

#[tokio::test]
async fn gateway_normalizes_an_unavailable_inference_router() {
    let (address, stop) = spawn_unavailable_upstream().await;
    let response = app(address)
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/chat/completions")
                .header("authorization", "Bearer accepted")
                .header("content-type", "application/json")
                .body(Body::from(json!({"model":"deepseek"}).to_string()))
                .unwrap_or_else(|_| unreachable!()),
        )
        .await
        .unwrap_or_else(|_| unreachable!());
    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(response.headers()[header::RETRY_AFTER], "2");
    let body = axum::body::to_bytes(response.into_body(), 1_024)
        .await
        .unwrap_or_else(|_| unreachable!());
    assert_eq!(
        serde_json::from_slice::<Value>(&body).unwrap_or_default()["error"]["code"],
        "inference_unavailable"
    );
    let _ = stop.send(());
}

#[tokio::test]
async fn gateway_does_not_forward_request_bodies_on_upstream_redirects() {
    for status in [
        StatusCode::TEMPORARY_REDIRECT,
        StatusCode::PERMANENT_REDIRECT,
    ] {
        let (capture_address, capture_body_length, capture_stop) = spawn_capture().await;
        let location = format!("http://{capture_address}/capture");
        let (redirect_address, redirect_stop) = spawn_redirect_upstream(status, location).await;
        let response = app(redirect_address)
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/v1/chat/completions")
                    .header("authorization", "Bearer accepted")
                    .header("content-type", "application/json")
                    .body(Body::from(
                        json!({
                            "model":"deepseek",
                            "messages":[{"role":"user","content":"secret prompt"}]
                        })
                        .to_string(),
                    ))
                    .unwrap_or_else(|_| unreachable!()),
            )
            .await
            .unwrap_or_else(|_| unreachable!());
        assert_eq!(response.status(), status);
        assert!(
            capture_body_length.load(Ordering::SeqCst) == 0,
            "the redirect forwarded the request body"
        );
        let _ = redirect_stop.send(());
        let _ = capture_stop.send(());
    }
}

#[tokio::test]
async fn gateway_preserves_public_model_for_both_completion_routes_and_streams() {
    async fn backend(Json(request): Json<Value>) -> axum::response::Response {
        use axum::response::IntoResponse;
        assert_eq!(request["model"], "deepseek");
        let result = json!({"id":"same", "model":"internal-version", "choices":[{"message":{"content":"ok"},"finish_reason":"stop"}],"usage":{"prompt_tokens":11,"completion_tokens":2,"prompt_tokens_details":{"cached_tokens":4},"cache_read_input_tokens":4}});
        if request["stream"] == true {
            let event = format!("data: {result}\n\ndata: [DONE]\n\n");
            let chunks: Vec<_> = event
                .as_bytes()
                .chunks(3)
                .map(|chunk| Ok::<_, std::io::Error>(Bytes::copy_from_slice(chunk)))
                .collect();
            (
                [(header::CONTENT_TYPE, "text/event-stream")],
                Body::from_stream(futures_util::stream::iter(chunks)),
            )
                .into_response()
        } else {
            Json(result).into_response()
        }
    }
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .unwrap_or_else(|_| unreachable!());
    let address = listener.local_addr().unwrap_or_else(|_| unreachable!());
    let server = tokio::spawn(async move {
        axum::serve(
            listener,
            Router::new()
                .route("/v1/chat/completions", post(backend))
                .route("/v1/completions", post(backend)),
        )
        .await
    });
    for route in ["/v1/chat/completions", "/v1/completions"] {
        for stream in [false, true] {
            let response = app(address)
                .oneshot(
                    Request::builder()
                        .method("POST")
                        .uri(route)
                        .header("authorization", "Bearer accepted")
                        .header("content-type", "application/json")
                        .body(Body::from(
                            json!({"model":"deepseek","stream":stream}).to_string(),
                        ))
                        .unwrap_or_else(|_| unreachable!()),
                )
                .await
                .unwrap_or_else(|_| unreachable!());
            assert_eq!(response.status(), 200);
            let bytes = axum::body::to_bytes(response.into_body(), 8192)
                .await
                .unwrap_or_else(|_| unreachable!());
            let text = std::str::from_utf8(&bytes).unwrap_or_else(|_| unreachable!());
            assert!(!text.contains("internal-version"));
            // The key's cache salt is on every request, so its cache counts
            // pass through.
            assert!(text.contains("\"cached_tokens\":4"));
            let json_bytes = if stream {
                text.lines()
                    .find_map(|line| line.strip_prefix("data: "))
                    .unwrap_or_else(|| unreachable!())
                    .as_bytes()
            } else {
                &bytes
            };
            let value: Value =
                serde_json::from_slice(json_bytes).unwrap_or_else(|_| unreachable!());
            assert_eq!(value["model"], "deepseek");
            assert_eq!(value["choices"][0]["message"]["content"], "ok");
            assert_eq!(value["usage"]["prompt_tokens"], 11);
            if stream {
                assert!(text.ends_with("data: [DONE]\n\n"));
            }
        }
    }
    server.abort();
}

type RoutingCapture = Arc<Mutex<Vec<(Option<String>, Value)>>>;

/// Record the routing header and body received by the upstream.
async fn spawn_routing_capture() -> (SocketAddr, RoutingCapture, oneshot::Sender<()>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .unwrap_or_else(|_| unreachable!());
    let address = listener.local_addr().unwrap_or_else(|_| unreachable!());
    let keys = Arc::new(Mutex::new(Vec::new()));
    let observed = Arc::clone(&keys);
    let handler = move |headers: HeaderMap, Json(payload): Json<Value>| {
        let observed = Arc::clone(&observed);
        async move {
            let key = headers
                .get("x-smg-routing-key")
                .map(|value| value.to_str().unwrap_or_default().to_owned());
            let model = payload["model"].clone();
            observed
                .lock()
                .unwrap_or_else(|_| unreachable!())
                .push((key, payload));
            Json(
                json!({"model": model, "choices": [{"message": {"content": "ok"}, "finish_reason": "stop"}]}),
            )
        }
    };
    let (stop_tx, stop_rx) = oneshot::channel();
    tokio::spawn(async move {
        let _ = axum::serve(
            listener,
            Router::new()
                .route("/v1/chat/completions", post(handler.clone()))
                .route("/v1/completions", post(handler)),
        )
        .with_graceful_shutdown(async {
            let _ = stop_rx.await;
        })
        .await;
    });
    (address, keys, stop_tx)
}

/// Send one inference request; the upstream answers 200.
async fn post_inference(
    app: &Router,
    route: &str,
    bearer: &str,
    client_key: Option<&str>,
    body: impl std::fmt::Display,
) {
    let mut request = Request::builder()
        .method("POST")
        .uri(route)
        .header("authorization", format!("Bearer {bearer}"))
        .header("content-type", "application/json");
    if let Some(value) = client_key {
        request = request.header("x-smg-routing-key", value);
    }
    let response = app
        .clone()
        .oneshot(
            request
                .body(Body::from(body.to_string()))
                .unwrap_or_else(|_| unreachable!()),
        )
        .await
        .unwrap_or_else(|_| unreachable!());
    assert_eq!(response.status(), 200);
}

#[tokio::test]
async fn gateway_keeps_a_conversation_on_one_routing_key() {
    let (address, keys, stop) = spawn_routing_capture().await;
    let app = app(address);
    let (chat, legacy) = ("/v1/chat/completions", "/v1/completions");
    let opening = json!({"model": "deepseek", "messages": [
        {"role": "system", "content": "be brief"},
        {"role": "user", "content": "hi"}
    ]});
    let next_turn = json!({"model": "deepseek", "messages": [
        {"role": "system", "content": "be brief"},
        {"role": "user", "content": "hi"},
        {"role": "assistant", "content": "hello"},
        {"role": "user", "content": "again"}
    ]});
    let other = json!({"model": "deepseek", "messages": [{"role": "user", "content": "other"}], "cache_salt": "caller"});
    let prompt = json!({"model": "deepseek", "prompt": "hi"});
    let requests = [
        // 0, 1: two turns of one conversation.
        (chat, "accepted", None, &opening),
        (chat, "accepted", None, &next_turn),
        // 2: the same conversation under another API key. 3: another one.
        (chat, "accepted-2", None, &opening),
        (chat, "accepted", None, &other),
        // 4, 5: changing the header does not change gateway routing.
        (chat, "accepted", Some("session-7"), &opening),
        (chat, "accepted", Some("session-7"), &other),
        // 6, 7: legacy completions are sent without a routing key.
        (legacy, "accepted", None, &prompt),
        (legacy, "accepted", Some("session-7"), &prompt),
    ];
    for (route, bearer, client_key, body) in requests {
        post_inference(&app, route, bearer, client_key, body).await;
    }
    let captured = routed(&keys, "cache_salt");
    assert_eq!(captured.len(), 8);
    let (keys, salts): (Vec<_>, Vec<_>) = captured.into_iter().unzip();
    for key in [&keys[0], &keys[2], &keys[3], &keys[4]] {
        let key = key.as_deref().unwrap_or_else(|| unreachable!());
        assert_eq!(key.len(), 32);
        assert!(key.bytes().all(|byte| byte.is_ascii_hexdigit()));
    }
    assert_eq!(keys[0], keys[1]);
    assert_ne!(keys[0], keys[2]);
    assert_ne!(keys[0], keys[3]);
    assert_eq!(keys[0], keys[4]);
    assert_eq!(keys[3], keys[5]);
    assert_eq!(keys[6], None);
    assert_eq!(keys[7], None);
    assert_ne!(salts[0], salts[2]);
    for (index, salt) in salts.iter().enumerate() {
        let salt = salt.as_str().unwrap_or_default();
        assert_eq!(salt.len(), 64);
        assert!(salt.bytes().all(|byte| byte.is_ascii_hexdigit()));
        if index != 2 {
            assert_eq!(salt, salts[0]);
        }
    }
    let _ = stop.send(());
}

fn routed(captured: &RoutingCapture, field: &str) -> Vec<(Option<String>, Value)> {
    let captured = captured.lock().unwrap_or_else(|_| unreachable!());
    captured
        .iter()
        .map(|(key, payload)| (key.clone(), payload[field].clone()))
        .collect()
}

fn expected(pairs: &[(&str, &str)]) -> Vec<(Option<String>, Value)> {
    pairs
        .iter()
        .map(|(key, value)| (Some((*key).to_owned()), json!(value)))
        .collect()
}

fn messages_request() -> Value {
    json!({"model": "deepseek", "max_tokens": 16,
    "system": [{"type": "text", "text": "Be "}, {"type": "text", "text": "brief."}],
    "messages": [{"role": "user", "content": [
        {"type": "text", "text": "Hi"}, {"type": "text", "text": " there"}
    ]}]})
}

fn parse(text: &str) -> Value {
    serde_json::from_str(text).unwrap_or_else(|_| unreachable!())
}

#[tokio::test]
async fn routing_keys_and_salts_match_the_derivation_vectors() {
    let (address, captured, stop) = spawn_routing_capture().await;
    let app = app(address);
    let responses =
        json!({"model": "deepseek", "instructions": "Sois bref.", "input": "Name a prime ≥ 7."});
    let mut partitioned = parse(CHAT_OPENING);
    partitioned["prompt_cache_key"] = json!("user-42");
    let second_bearer = second_bearer();
    let requests = [
        (CHAT, "accepted", CHAT_OPENING.to_owned()),
        ("/v1/responses", "accepted", responses.to_string()),
        ("/v1/messages", "accepted", messages_request().to_string()),
        (CHAT, second_bearer.as_str(), CHAT_OPENING.to_owned()),
        (CHAT, "accepted", partitioned.to_string()),
    ];
    for (route, bearer, body) in requests {
        post_inference(&app, route, bearer, None, body).await;
    }
    let vectors = expected(&[
        (CHAT_KEY, ACCEPTED_SALT),
        (RESPONSES_KEY, ACCEPTED_SALT),
        (MESSAGES_KEY, ACCEPTED_SALT),
        (SECOND_BEARER_KEY, SECOND_BEARER_SALT),
        (CHAT_KEY, PARTITIONED_SALT),
    ]);
    assert_eq!(routed(&captured, "cache_salt"), vectors);
    let _ = stop.send(());
}

#[tokio::test]
async fn gateways_with_one_pepper_give_a_conversation_one_routing_key() {
    let (address, captured, stop) = spawn_routing_capture().await;
    let mut next_turn = parse(CHAT_OPENING);
    if let Some(messages) = next_turn["messages"].as_array_mut() {
        messages.push(json!({"role": "user", "content": "again"}));
    }
    let first_gateway = app(address);
    let second_gateway = app(address);
    post_inference(&first_gateway, CHAT, "accepted", None, CHAT_OPENING).await;
    post_inference(&second_gateway, CHAT, "accepted", None, &next_turn).await;
    let vectors = expected(&[(CHAT_KEY, ACCEPTED_SALT), (CHAT_KEY, ACCEPTED_SALT)]);
    assert_eq!(routed(&captured, "cache_salt"), vectors);
    let _ = stop.send(());
}

#[tokio::test]
async fn another_pepper_gives_another_routing_key() {
    let (address, captured, stop) = spawn_routing_capture().await;
    let app = app_with_audit(address, no_redirect_client(), Arc::new(Audit), OTHER_PEPPER);
    post_inference(&app, CHAT, "accepted", None, CHAT_OPENING).await;
    let vectors = expected(&[(OTHER_PEPPER_KEY, ACCEPTED_SALT)]);
    assert_eq!(routed(&captured, "cache_salt"), vectors);
    let _ = stop.send(());
}

/// Two active deployments of `deepseek` at 50% each.
fn two_deployments() -> Arc<LiveModelCatalog> {
    let models = vec!["deepseek".to_owned()];
    let catalog = LiveModelCatalog::with_routes_and_canary_keys(
        models.clone(),
        models,
        BTreeMap::new(),
        BTreeSet::new(),
        true,
        false,
        None,
    );
    catalog.apply_upstream_models(BTreeSet::from(["deepseek-a".into(), "deepseek-b".into()]));
    let deployment = |name: &str| {
        json!({"deploymentId": name, "id": "deepseek", "backendModel": name, "state": "active",
            "trafficPercent": 50, "price": {"currency": "USD", "inputPerMillionTokens": "1",
            "outputPerMillionTokens": "1"}})
    };
    let feed = json!({"items": [deployment("deepseek-a"), deployment("deepseek-b")]});
    catalog
        .apply_catalog(&serde_json::from_value(feed).unwrap_or_else(|_| unreachable!()))
        .unwrap_or_else(|_| unreachable!());
    Arc::new(catalog)
}

#[tokio::test]
async fn the_routing_key_picks_the_stated_deployment() {
    let (address, captured, stop) = spawn_routing_capture().await;
    let app = router_with_admin_and_catalog(
        config(address),
        two_deployments(),
        keys(PEPPER),
        Arc::new(Audit),
        Arc::new(GatewayMetrics::new("test")),
        no_redirect_client(),
        None,
        Router::new(),
    );
    post_inference(&app, CHAT, "accepted", None, CHAT_OPENING).await;
    post_inference(&app, "/v1/messages", "accepted", None, messages_request()).await;
    let vectors = expected(&[(CHAT_KEY, "deepseek-b"), (MESSAGES_KEY, "deepseek-a")]);
    assert_eq!(routed(&captured, "model"), vectors);
    let _ = stop.send(());
}
