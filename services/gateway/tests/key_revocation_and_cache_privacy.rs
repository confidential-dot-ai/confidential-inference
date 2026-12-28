//! Key-snapshot freshness bounds, active-stream termination on key revocation,
//! per-user prefix-cache salt partitioning, and `Cache-Control: no-store` on
//! inference responses.

use std::{
    net::SocketAddr,
    sync::{Arc, Mutex},
    time::Duration,
};

use axum::{
    Json, Router,
    body::{Body, Bytes, to_bytes},
    extract::State,
    http::{HeaderMap, Request, StatusCode, header},
    response::{IntoResponse, Response},
    routing::{get, post},
};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use confidential_gateway::{
    ApiKeyVerifier, AuditEvent, AuditSink, GatewayConfig,
    admin_client::{self, AdminClient, Config, KEY_REFRESH_INTERVAL, KEY_RETRY_INTERVAL},
    api_keys::{KeyStore, admin_router},
    key_registry::MAX_REVISION_JUMP,
    metrics::{GatewayMetrics, MetricsSource},
    protection::ProtectionConfig,
    provider_feed::LiveProviderFeed,
    router_with_admin,
};
use hmac::{Hmac, Mac};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tower::ServiceExt as _;

const TOKEN: &str = "gateway-token-0123456789abcdef0123456789";
const PEPPER: [u8; 32] = [11; 32];
const KEY_A_ID: &str = "key_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const KEY_B_ID: &str = "key_bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
const BEARER_A: &str = "synthetic-key-a";
const BEARER_B: &str = "synthetic-key-b";

struct Audit;
impl AuditSink for Audit {
    fn record(&self, _: AuditEvent) {}
}

fn pepper_fingerprint() -> String {
    hex::encode(
        Sha256::new()
            .chain_update(b"confidential.ai/gateway-pepper-fingerprint/v1")
            .chain_update(PEPPER)
            .finalize(),
    )
}

fn key_hash(plaintext: &str) -> String {
    let mut mac = Hmac::<Sha256>::new_from_slice(&PEPPER).unwrap_or_else(|_| unreachable!());
    mac.update(plaintext.as_bytes());
    URL_SAFE_NO_PAD.encode(mac.finalize().into_bytes())
}

fn key_row(id: &str, plaintext: &str, revoked_at: Option<&str>) -> Value {
    json!({
        "id": id,
        "name": id,
        "owner": "unknown",
        "prefix": "synthetic",
        "keyHash": key_hash(plaintext),
        "pepperFingerprint": pepper_fingerprint(),
        "tags": [],
        "rateLimit": null,
        "createdAt": "2026-10-22T00:00:00Z",
        "createdBy": "operator",
        "revokedAt": revoked_at,
        "revokedBy": revoked_at.map(|_| "operator"),
        "version": 1,
    })
}

fn snapshot_value(revision: i64, keys: &[Value]) -> Value {
    json!({
        "schemaVersion": "confidential.ai/key-registry-snapshot/v1",
        "environment": "staging",
        "revision": revision,
        "generatedAt": "2026-10-22T00:00:00Z",
        "pepperFingerprint": pepper_fingerprint(),
        "keys": keys,
    })
}

fn active_both_snapshot(revision: i64) -> Value {
    snapshot_value(
        revision,
        &[
            key_row(KEY_A_ID, BEARER_A, None),
            key_row(KEY_B_ID, BEARER_B, None),
        ],
    )
}

struct MockAdminState {
    snapshot: Value,
    fail: bool,
}

async fn start_mock_admin(
    state: Arc<Mutex<MockAdminState>>,
) -> Result<(SocketAddr, String), Box<dyn std::error::Error>> {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let certified = rcgen::generate_simple_self_signed(vec!["admin.test".to_owned()])?;
    let certificate = certified.cert.pem();
    let tls = axum_server::tls_rustls::RustlsConfig::from_pem(
        certificate.clone().into_bytes(),
        certified.signing_key.serialize_pem().into_bytes(),
    )
    .await?;
    let app = Router::new()
        .route(
            "/api/gateway/key-snapshot",
            get(
                |State(state): State<Arc<Mutex<MockAdminState>>>, headers: HeaderMap| async move {
                    let authorized = headers
                        .get(header::AUTHORIZATION)
                        .and_then(|v| v.to_str().ok())
                        == Some(&format!("Bearer {TOKEN}"));
                    if !authorized {
                        return StatusCode::UNAUTHORIZED.into_response();
                    }
                    let (fail, snapshot) = {
                        let guard = state.lock().unwrap_or_else(|_| unreachable!());
                        (guard.fail, guard.snapshot.clone())
                    };
                    if fail {
                        return StatusCode::SERVICE_UNAVAILABLE.into_response();
                    }
                    Json(snapshot).into_response()
                },
            ),
        )
        .with_state(state);
    let listener = std::net::TcpListener::bind("127.0.0.1:0")?;
    let address = listener.local_addr()?;
    tokio::spawn(axum_server::from_tcp_rustls(listener, tls).serve(app.into_make_service()));
    Ok((address, certificate))
}

fn admin_client(address: SocketAddr, ca: &str) -> Result<AdminClient, String> {
    let config = Config {
        endpoint: format!("https://admin.test:{}/api/usage/ingest", address.port()),
        token: TOKEN.to_owned(),
        pricing_url: None,
        tls_ca_pem: Some(ca.to_owned()),
        connect_address: Some("127.0.0.1".parse().unwrap_or_else(|_| unreachable!())),
        models: std::collections::BTreeMap::new(),
    };
    AdminClient::new(&config)
}

async fn start_capture_upstream()
-> Result<(SocketAddr, Arc<Mutex<Vec<(String, Value)>>>), Box<dyn std::error::Error>> {
    let captured = Arc::new(Mutex::new(Vec::<(String, Value)>::new()));
    let chat_capture = Arc::clone(&captured);
    let comp_capture = Arc::clone(&captured);
    let make_response = |payload: &Value| {
        let model = payload["model"].as_str().unwrap_or("deepseek");
        if payload["stream"] == true {
            let body = format!(
                "data: {{\"id\":\"chatcmpl-1\",\"object\":\"chat.completion.chunk\",\"created\":0,\"model\":\"{model}\",\"choices\":[{{\"index\":0,\"delta\":{{\"role\":\"assistant\",\"content\":\"ok\"}},\"finish_reason\":\"stop\"}}]}}\n\ndata: [DONE]\n\n"
            );
            (
                [(header::CONTENT_TYPE, "text/event-stream")],
                Body::from(body),
            )
                .into_response()
        } else {
            Json(json!({
                "id": "chatcmpl-1",
                "object": "chat.completion",
                "created": 0,
                "model": model,
                "choices": [{
                    "index": 0,
                    "message": {"role": "assistant", "content": "ok"},
                    "finish_reason": "stop"
                }],
                "usage": {"prompt_tokens": 5, "completion_tokens": 1}
            }))
            .into_response()
        }
    };
    let app = Router::new()
        .route(
            "/v1/chat/completions",
            post(move |Json(payload): Json<Value>| {
                let capture = Arc::clone(&chat_capture);
                async move {
                    capture
                        .lock()
                        .unwrap_or_else(|_| unreachable!())
                        .push(("/v1/chat/completions".to_owned(), payload.clone()));
                    make_response(&payload)
                }
            }),
        )
        .route(
            "/v1/completions",
            post(move |Json(payload): Json<Value>| {
                let capture = Arc::clone(&comp_capture);
                async move {
                    capture
                        .lock()
                        .unwrap_or_else(|_| unreachable!())
                        .push(("/v1/completions".to_owned(), payload.clone()));
                    make_response(&payload)
                }
            }),
        );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let address = listener.local_addr()?;
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    Ok((address, captured))
}

fn gateway_app(
    upstream: SocketAddr,
    keys: Arc<KeyStore>,
    metrics: Arc<GatewayMetrics>,
    protection: ProtectionConfig,
) -> Router {
    let provider_feed = Arc::new(LiveProviderFeed::from_document(json!({
        "data": [{"id": "deepseek"}]
    })));
    router_with_admin(
        GatewayConfig {
            catalog_model_ids: vec!["deepseek".to_owned()],
            inference_model_ids: vec!["deepseek".to_owned()],
            upstream_base_url: format!("http://{upstream}"),
            maximum_body_bytes: 1_048_576,
            upstream_timeout: Duration::from_secs(30),
            protection,
            supported_parameters: Vec::new(),
            provider_feed: Some(provider_feed),
        },
        keys.clone(),
        Arc::new(Audit),
        metrics,
        reqwest::Client::new(),
        None,
        admin_router(keys),
    )
}

fn inference_request(route: &str, bearer: &str, body: &Value) -> Request<Body> {
    Request::builder()
        .method("POST")
        .uri(route)
        .header(header::AUTHORIZATION, format!("Bearer {bearer}"))
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(body.to_string()))
        .unwrap_or_else(|_| unreachable!())
}

fn minimal_body(route: &str, stream: bool) -> Value {
    match route {
        "/v1/chat/completions" => json!({
            "model": "deepseek",
            "stream": stream,
            "messages": [{"role": "user", "content": "hi"}]
        }),
        "/v1/completions" => json!({
            "model": "deepseek",
            "stream": stream,
            "prompt": "hi"
        }),
        "/v1/responses" => json!({
            "model": "deepseek",
            "stream": stream,
            "input": "hi"
        }),
        "/v1/messages" => json!({
            "model": "deepseek",
            "stream": stream,
            "max_tokens": 16,
            "messages": [{"role": "user", "content": "hi"}]
        }),
        other => panic!("unexpected route {other}"),
    }
}

const ALL_INFERENCE_ROUTES: [&str; 4] = [
    "/v1/chat/completions",
    "/v1/completions",
    "/v1/responses",
    "/v1/messages",
];

async fn advance_clock(duration: Duration) {
    tokio::time::pause();
    tokio::time::advance(duration).await;
    tokio::time::resume();
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn snapshot_age_bound_refuses_inference_and_only_successful_pulls_refresh()
-> Result<(), Box<dyn std::error::Error>> {
    let admin_state = Arc::new(Mutex::new(MockAdminState {
        snapshot: active_both_snapshot(10),
        fail: false,
    }));
    let (admin_addr, ca) = start_mock_admin(admin_state.clone()).await?;
    let client = admin_client(admin_addr, &ca)?;
    let (upstream_addr, _captured) = start_capture_upstream().await?;
    let metrics = Arc::new(GatewayMetrics::new("staging"));
    let keys = Arc::new(
        KeyStore::new(PEPPER.to_vec(), "staging")
            .map_err(|e| format!("{e:?}"))?
            .with_max_age(Duration::from_secs(300))
            .with_metrics(metrics.clone()),
    );
    let app = gateway_app(
        upstream_addr,
        keys.clone(),
        metrics.clone(),
        ProtectionConfig {
            requests_per_address_per_second: 10_000,
            ..ProtectionConfig::default()
        },
    );

    // 1. Initial successful pull makes the store ready and fresh -> 200 on all 4 routes.
    assert_eq!(
        admin_client::sync_keys_once(&client, &keys, &metrics).await,
        KEY_REFRESH_INTERVAL
    );
    assert!(keys.is_ready());
    assert!(!keys.is_stale());
    for route in ALL_INFERENCE_ROUTES {
        let resp = app
            .clone()
            .oneshot(inference_request(
                route,
                BEARER_A,
                &minimal_body(route, false),
            ))
            .await?;
        assert_eq!(resp.status(), StatusCode::OK, "fresh snapshot on {route}");
    }

    // 2. Advance 200 s, then equal-revision pull refreshes monotonic age.
    advance_clock(Duration::from_secs(200)).await;
    assert_eq!(
        admin_client::sync_keys_once(&client, &keys, &metrics).await,
        KEY_REFRESH_INTERVAL
    );
    assert!(keys.stale_seconds().is_some_and(|s| s < 5));

    // Advance another 200 s (400 s since initial pull, 200 s since equal-revision pull): still 200.
    advance_clock(Duration::from_secs(200)).await;
    assert!(!keys.is_stale());
    let resp = app
        .clone()
        .oneshot(inference_request(
            "/v1/chat/completions",
            BEARER_A,
            &minimal_body("/v1/chat/completions", false),
        ))
        .await?;
    assert_eq!(resp.status(), StatusCode::OK);

    // 3. Refused pulls (lower revision, > 2^32 jump, i64::MAX) and failed pulls retry in 5 s
    //    and MUST NOT refresh freshness.
    for bad_rev in [9, 10 + MAX_REVISION_JUMP + 1, i64::MAX] {
        admin_state
            .lock()
            .unwrap_or_else(|_| unreachable!())
            .snapshot = active_both_snapshot(bad_rev);
        assert_eq!(
            admin_client::sync_keys_once(&client, &keys, &metrics).await,
            KEY_RETRY_INTERVAL,
            "refused pull for revision {bad_rev} must schedule 5 s retry"
        );
        assert_eq!(keys.cached_revision(), Some(10));
        assert!(keys.stale_seconds().is_some_and(|s| s >= 200));
    }
    admin_state.lock().unwrap_or_else(|_| unreachable!()).fail = true;
    assert_eq!(
        admin_client::sync_keys_once(&client, &keys, &metrics).await,
        KEY_RETRY_INTERVAL
    );
    assert!(keys.stale_seconds().is_some_and(|s| s >= 200));

    // 4. Pushes (higher revision and equal revision) MUST NOT refresh freshness.
    for push_rev in [11, 11] {
        let push_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("PUT")
                    .uri("/admin/v1/api-keys/snapshot")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(active_both_snapshot(push_rev).to_string()))?,
            )
            .await?;
        assert_eq!(push_resp.status(), StatusCode::OK);
        assert_eq!(keys.cached_revision(), Some(11));
        assert!(keys.stale_seconds().is_some_and(|s| s >= 200));
    }

    // 5. Advance 101 s (now 301 s since last confirmed pull): all 4 inference routes return 503
    //    key_registry_stale with Retry-After, while /ready, /health, /v1/models, /v1/provider/models
    //    remain 200.
    advance_clock(Duration::from_secs(101)).await;
    assert!(keys.is_stale());
    for route in ALL_INFERENCE_ROUTES {
        let resp = app
            .clone()
            .oneshot(inference_request(
                route,
                BEARER_A,
                &minimal_body(route, false),
            ))
            .await?;
        assert_eq!(
            resp.status(),
            StatusCode::SERVICE_UNAVAILABLE,
            "stale snapshot must refuse {route}"
        );
        assert!(
            resp.headers().contains_key(header::RETRY_AFTER),
            "missing Retry-After on {route}"
        );
        assert_eq!(
            resp.headers().get(header::CACHE_CONTROL),
            Some(&header::HeaderValue::from_static("no-store")),
            "missing Cache-Control: no-store on {route}"
        );
        let body = to_bytes(resp.into_body(), 16_384).await?;
        let text = String::from_utf8_lossy(&body);
        assert!(
            text.contains("key_registry_stale"),
            "expected key_registry_stale on {route}, got {text}"
        );
    }
    for non_inference in ["/ready", "/health", "/v1/models", "/v1/provider/models"] {
        let resp = app
            .clone()
            .oneshot(Request::builder().uri(non_inference).body(Body::empty())?)
            .await?;
        assert_eq!(
            resp.status(),
            StatusCode::OK,
            "{non_inference} must remain 200 when key snapshot is stale"
        );
    }

    // 6. A subsequent successful pull restores 200 on all 4 inference routes.
    {
        let mut guard = admin_state.lock().unwrap_or_else(|_| unreachable!());
        guard.fail = false;
        guard.snapshot = active_both_snapshot(11);
    }
    assert_eq!(
        admin_client::sync_keys_once(&client, &keys, &metrics).await,
        KEY_REFRESH_INTERVAL
    );
    assert!(!keys.is_stale());
    for route in ALL_INFERENCE_ROUTES {
        let resp = app
            .clone()
            .oneshot(inference_request(
                route,
                BEARER_A,
                &minimal_body(route, false),
            ))
            .await?;
        assert_eq!(
            resp.status(),
            StatusCode::OK,
            "recovered snapshot must restore {route}"
        );
    }
    Ok(())
}

async fn start_streaming_upstream(slow_headers: bool, finish_after_ms: Option<u64>) -> SocketAddr {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .unwrap_or_else(|_| unreachable!());
    let address = listener.local_addr().unwrap_or_else(|_| unreachable!());
    let handler = move |_: Bytes| async move {
        if slow_headers {
            tokio::time::sleep(Duration::from_secs(30)).await;
        }
        let chunks = async_stream::stream! {
            yield Ok::<_, std::io::Error>(Bytes::from_static(
                b"data: {\"id\":\"chatcmpl-1\",\"object\":\"chat.completion.chunk\",\"created\":0,\"model\":\"backend\",\"choices\":[{\"index\":0,\"delta\":{\"role\":\"assistant\",\"content\":\"hello\"},\"finish_reason\":null}]}\n\n",
            ));
            if let Some(ms) = finish_after_ms {
                tokio::time::sleep(Duration::from_millis(ms)).await;
                yield Ok(Bytes::from_static(
                    b"data: {\"id\":\"chatcmpl-1\",\"object\":\"chat.completion.chunk\",\"created\":0,\"model\":\"backend\",\"choices\":[{\"index\":0,\"delta\":{\"content\":\" world\"},\"finish_reason\":\"stop\"}]}\n\ndata: [DONE]\n\n",
                ));
            } else {
                tokio::time::sleep(Duration::from_secs(30)).await;
            }
        };
        Response::builder()
            .header(header::CONTENT_TYPE, "text/event-stream")
            .body(Body::from_stream(chunks))
            .unwrap_or_else(|_| unreachable!())
    };
    tokio::spawn(async move {
        let _ = axum::serve(
            listener,
            Router::new().route("/v1/chat/completions", post(handler)),
        )
        .await;
    });
    address
}

async fn body_text(response: Response<Body>) -> String {
    to_bytes(response.into_body(), 1 << 20).await.map_or_else(
        |error| format!("body error: {error}"),
        |bytes| String::from_utf8_lossy(&bytes).into_owned(),
    )
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn revoking_or_dropping_a_key_terminates_only_its_open_streams()
-> Result<(), Box<dyn std::error::Error>> {
    let metrics = Arc::new(GatewayMetrics::new("staging"));
    let keys = Arc::new(
        KeyStore::new(PEPPER.to_vec(), "staging")
            .map_err(|e| format!("{e:?}"))?
            .with_metrics(metrics.clone()),
    );
    keys.apply(&serde_json::from_value(active_both_snapshot(1))?)
        .map_err(|e| format!("{e:?}"))?;

    let stalled_upstream = start_streaming_upstream(false, None).await;
    let slow_upstream = start_streaming_upstream(true, None).await;
    let completing_upstream = start_streaming_upstream(false, Some(400)).await;

    let protection = ProtectionConfig {
        stream_header_wait: Duration::from_millis(150),
        requests_per_address_per_second: 10_000,
        ..ProtectionConfig::default()
    };
    let stalled_app = gateway_app(
        stalled_upstream,
        keys.clone(),
        metrics.clone(),
        protection.clone(),
    );
    let slow_app = gateway_app(
        slow_upstream,
        keys.clone(),
        metrics.clone(),
        protection.clone(),
    );
    let completing_app = gateway_app(
        completing_upstream,
        keys.clone(),
        metrics.clone(),
        protection,
    );

    // Open streams on key-a across all streaming APIs (relay_stream + early_stream).
    let chat_a = stalled_app
        .clone()
        .oneshot(inference_request(
            "/v1/chat/completions",
            BEARER_A,
            &minimal_body("/v1/chat/completions", true),
        ))
        .await?;
    assert_eq!(chat_a.status(), StatusCode::OK);

    let responses_a = stalled_app
        .clone()
        .oneshot(inference_request(
            "/v1/responses",
            BEARER_A,
            &minimal_body("/v1/responses", true),
        ))
        .await?;
    assert_eq!(responses_a.status(), StatusCode::OK);

    let messages_a = stalled_app
        .clone()
        .oneshot(inference_request(
            "/v1/messages",
            BEARER_A,
            &minimal_body("/v1/messages", true),
        ))
        .await?;
    assert_eq!(messages_a.status(), StatusCode::OK);

    let early_a = slow_app
        .clone()
        .oneshot(inference_request(
            "/v1/chat/completions",
            BEARER_A,
            &minimal_body("/v1/chat/completions", true),
        ))
        .await?;
    assert_eq!(early_a.status(), StatusCode::OK);

    // Also open a stream on key-b that stays active across the snapshot update.
    let chat_b = completing_app
        .clone()
        .oneshot(inference_request(
            "/v1/chat/completions",
            BEARER_B,
            &minimal_body("/v1/chat/completions", true),
        ))
        .await?;
    assert_eq!(chat_b.status(), StatusCode::OK);

    // Revoke key-a in revision 2 while keeping key-b active.
    let keys_for_revoke = keys.clone();
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(150)).await;
        let revoked_snapshot = snapshot_value(
            2,
            &[
                key_row(KEY_A_ID, BEARER_A, Some("2026-10-22T01:00:00Z")),
                key_row(KEY_B_ID, BEARER_B, None),
            ],
        );
        let parsed = serde_json::from_value(revoked_snapshot).unwrap_or_else(|_| unreachable!());
        let _ = keys_for_revoke.apply(&parsed);
    });

    let started = std::time::Instant::now();
    let (revoked_chat_body, responses_a_body, messages_a_body, early_a_body, active_chat_body) = tokio::join!(
        body_text(chat_a),
        body_text(responses_a),
        body_text(messages_a),
        body_text(early_a),
        body_text(chat_b),
    );
    assert!(started.elapsed() < Duration::from_secs(10));

    for (label, body) in [
        ("revoked_chat", &revoked_chat_body),
        ("responses_a", &responses_a_body),
        ("messages_a", &messages_a_body),
        ("early_a", &early_a_body),
        ("active_chat", &active_chat_body),
    ] {
        assert!(!body.contains("body error"), "{label}: {body}");
    }
    assert!(
        revoked_chat_body.contains("\"code\":\"invalid_api_key\""),
        "{revoked_chat_body}"
    );
    assert!(
        responses_a_body.contains("event: response.failed")
            && responses_a_body.contains("\"code\":\"invalid_api_key\""),
        "{responses_a_body}"
    );
    assert!(
        messages_a_body.contains("event: error")
            && messages_a_body.contains("\"type\":\"authentication_error\""),
        "{messages_a_body}"
    );
    assert!(
        early_a_body.starts_with(": keep-alive\n\n"),
        "{early_a_body}"
    );
    assert!(
        early_a_body.contains("\"code\":\"invalid_api_key\""),
        "{early_a_body}"
    );

    // Active key-b stream completed normally without being interrupted.
    assert!(active_chat_body.contains("world"), "{active_chat_body}");
    assert!(
        active_chat_body.contains("data: [DONE]"),
        "{active_chat_body}"
    );
    assert!(
        !active_chat_body.contains("invalid_api_key"),
        "{active_chat_body}"
    );

    // Now drop key-b completely in revision 3 and verify its open stream terminates too.
    let dropped_b = stalled_app
        .clone()
        .oneshot(inference_request(
            "/v1/chat/completions",
            BEARER_B,
            &minimal_body("/v1/chat/completions", true),
        ))
        .await?;
    assert_eq!(dropped_b.status(), StatusCode::OK);

    let keys_for_drop = keys.clone();
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(150)).await;
        let dropped_snapshot = snapshot_value(3, &[]);
        let parsed = serde_json::from_value(dropped_snapshot).unwrap_or_else(|_| unreachable!());
        let _ = keys_for_drop.apply(&parsed);
    });
    let started = std::time::Instant::now();
    let dropped_b_body = body_text(dropped_b).await;
    assert!(started.elapsed() < Duration::from_secs(10));
    assert!(
        dropped_b_body.contains("\"code\":\"invalid_api_key\""),
        "{dropped_b_body}"
    );

    let scrape = metrics.render_prometheus();
    assert!(
        scrape.contains("reason=\"key_revoked\""),
        "expected key_revoked stream error metric, got:\n{scrape}"
    );
    Ok(())
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn prefix_cache_salt_partitions_by_per_user_field_without_forwarding_it()
-> Result<(), Box<dyn std::error::Error>> {
    let (upstream_addr, captured) = start_capture_upstream().await?;
    let metrics = Arc::new(GatewayMetrics::new("staging"));
    let keys = Arc::new(KeyStore::new(PEPPER.to_vec(), "staging").map_err(|e| format!("{e:?}"))?);
    keys.apply(&serde_json::from_value(active_both_snapshot(1))?)
        .map_err(|e| format!("{e:?}"))?;
    let app = gateway_app(
        upstream_addr,
        keys,
        metrics,
        ProtectionConfig {
            requests_per_address_per_second: 10_000,
            ..ProtectionConfig::default()
        },
    );

    let send = |route: &'static str, bearer: &'static str, body: Value| {
        let app = app.clone();
        let captured = Arc::clone(&captured);
        async move {
            let before = captured.lock().unwrap_or_else(|_| unreachable!()).len();
            let resp = app
                .oneshot(inference_request(route, bearer, &body))
                .await
                .unwrap_or_else(|_| unreachable!());
            assert_eq!(resp.status(), StatusCode::OK, "route {route}");
            let _ = to_bytes(resp.into_body(), 65_536).await;
            let guard = captured.lock().unwrap_or_else(|_| unreachable!());
            assert_eq!(guard.len(), before + 1);
            guard[before].1.clone()
        }
    };

    let exact_256 = "u".repeat(256);
    let oversized_257 = "u".repeat(257);

    // Chat Completions: base, user-1, user-2, deterministic repeat, exact 256, oversized 257, empty, client cache_salt.
    let chat_base = send(
        "/v1/chat/completions",
        BEARER_A,
        json!({"model": "deepseek", "messages": [{"role": "user", "content": "hi"}], "cache_salt": "attacker"}),
    )
    .await;
    let chat_u1 = send(
        "/v1/chat/completions",
        BEARER_A,
        json!({"model": "deepseek", "messages": [{"role": "user", "content": "hi"}], "prompt_cache_key": "user-1"}),
    )
    .await;
    let chat_u2 = send(
        "/v1/chat/completions",
        BEARER_A,
        json!({"model": "deepseek", "messages": [{"role": "user", "content": "hi"}], "prompt_cache_key": "user-2"}),
    )
    .await;
    let chat_u1_again = send(
        "/v1/chat/completions",
        BEARER_A,
        json!({"model": "deepseek", "messages": [{"role": "user", "content": "hi"}], "prompt_cache_key": "user-1", "cache_salt": "attacker"}),
    )
    .await;
    let chat_256 = send(
        "/v1/chat/completions",
        BEARER_A,
        json!({"model": "deepseek", "messages": [{"role": "user", "content": "hi"}], "prompt_cache_key": exact_256}),
    )
    .await;
    let chat_257 = send(
        "/v1/chat/completions",
        BEARER_A,
        json!({"model": "deepseek", "messages": [{"role": "user", "content": "hi"}], "prompt_cache_key": oversized_257}),
    )
    .await;
    let chat_empty = send(
        "/v1/chat/completions",
        BEARER_A,
        json!({"model": "deepseek", "messages": [{"role": "user", "content": "hi"}], "prompt_cache_key": ""}),
    )
    .await;

    // Completions, Responses, and Messages under BEARER_A.
    let comp_u1 = send(
        "/v1/completions",
        BEARER_A,
        json!({"model": "deepseek", "prompt": "hi", "prompt_cache_key": "user-1"}),
    )
    .await;
    let comp_base = send(
        "/v1/completions",
        BEARER_A,
        json!({"model": "deepseek", "prompt": "hi"}),
    )
    .await;
    let resp_u1 = send(
        "/v1/responses",
        BEARER_A,
        json!({"model": "deepseek", "input": "hi", "prompt_cache_key": "user-1"}),
    )
    .await;
    let resp_base = send(
        "/v1/responses",
        BEARER_A,
        json!({"model": "deepseek", "input": "hi"}),
    )
    .await;
    let msg_u1 = send(
        "/v1/messages",
        BEARER_A,
        json!({"model": "deepseek", "max_tokens": 16, "messages": [{"role": "user", "content": "hi"}], "metadata": {"user_id": "user-1"}}),
    )
    .await;
    let msg_u2 = send(
        "/v1/messages",
        BEARER_A,
        json!({"model": "deepseek", "max_tokens": 16, "messages": [{"role": "user", "content": "hi"}], "metadata": {"user_id": "user-2"}}),
    )
    .await;
    let msg_base = send(
        "/v1/messages",
        BEARER_A,
        json!({"model": "deepseek", "max_tokens": 16, "messages": [{"role": "user", "content": "hi"}]}),
    )
    .await;
    let msg_oversized = send(
        "/v1/messages",
        BEARER_A,
        json!({"model": "deepseek", "max_tokens": 16, "messages": [{"role": "user", "content": "hi"}], "metadata": {"user_id": oversized_257}}),
    )
    .await;

    // Different API key with the same prompt_cache_key must still yield a distinct salt.
    let other_key_u1 = send(
        "/v1/chat/completions",
        BEARER_B,
        json!({"model": "deepseek", "messages": [{"role": "user", "content": "hi"}], "prompt_cache_key": "user-1"}),
    )
    .await;

    let salt_of = |payload: &Value| -> String {
        let salt = payload["cache_salt"]
            .as_str()
            .unwrap_or_else(|| panic!("missing cache_salt in {payload}"));
        assert_eq!(salt.len(), 64, "salt must be 64 hex chars: {salt}");
        assert!(salt.bytes().all(|b| b.is_ascii_hexdigit()), "{salt}");
        assert_ne!(salt, "attacker");
        assert!(payload.get("prompt_cache_key").is_none(), "{payload}");
        assert!(payload.get("metadata").is_none(), "{payload}");
        salt.to_owned()
    };

    let base_salt = salt_of(&chat_base);
    let u1_salt = salt_of(&chat_u1);
    let u2_salt = salt_of(&chat_u2);
    assert_ne!(u1_salt, base_salt);
    assert_ne!(u2_salt, base_salt);
    assert_ne!(u1_salt, u2_salt);
    assert_eq!(salt_of(&chat_u1_again), u1_salt);
    assert_ne!(salt_of(&chat_256), base_salt);
    assert_eq!(salt_of(&chat_257), base_salt);
    assert_eq!(salt_of(&chat_empty), base_salt);

    assert_eq!(salt_of(&comp_u1), u1_salt);
    assert_eq!(salt_of(&comp_base), base_salt);
    assert_eq!(salt_of(&resp_u1), u1_salt);
    assert_eq!(salt_of(&resp_base), base_salt);
    assert_eq!(salt_of(&msg_u1), u1_salt);
    assert_eq!(salt_of(&msg_u2), u2_salt);
    assert_eq!(salt_of(&msg_base), base_salt);
    assert_eq!(salt_of(&msg_oversized), base_salt);
    assert_ne!(salt_of(&other_key_u1), u1_salt);
    Ok(())
}

#[tokio::test]
async fn inference_responses_carry_cache_control_no_store() -> Result<(), Box<dyn std::error::Error>>
{
    let (upstream_addr, _captured) = start_capture_upstream().await?;
    let slow_addr = start_streaming_upstream(true, Some(10)).await;
    let metrics = Arc::new(GatewayMetrics::new("staging"));
    let keys = Arc::new(KeyStore::new(PEPPER.to_vec(), "staging").map_err(|e| format!("{e:?}"))?);
    keys.apply(&serde_json::from_value(active_both_snapshot(1))?)
        .map_err(|e| format!("{e:?}"))?;

    let protection = ProtectionConfig {
        stream_header_wait: Duration::from_millis(100),
        requests_per_address_per_second: 10_000,
        ..ProtectionConfig::default()
    };
    let app = gateway_app(
        upstream_addr,
        keys.clone(),
        metrics.clone(),
        protection.clone(),
    );
    for route in ALL_INFERENCE_ROUTES {
        for stream in [false, true] {
            let resp = app
                .clone()
                .oneshot(inference_request(
                    route,
                    BEARER_A,
                    &minimal_body(route, stream),
                ))
                .await?;
            assert_eq!(resp.status(), StatusCode::OK, "{route} stream={stream}");
            assert_eq!(
                resp.headers().get(header::CACHE_CONTROL),
                Some(&header::HeaderValue::from_static("no-store")),
                "{route} stream={stream} must set Cache-Control: no-store"
            );
            let _ = to_bytes(resp.into_body(), 65_536).await;
        }
    }

    // Early-stream 200 response (before upstream headers arrive) must also set no-store.
    let slow_app = gateway_app(slow_addr, keys, metrics, protection);
    let resp = slow_app
        .oneshot(inference_request(
            "/v1/chat/completions",
            BEARER_A,
            &minimal_body("/v1/chat/completions", true),
        ))
        .await?;
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(
        resp.headers().get(header::CACHE_CONTROL),
        Some(&header::HeaderValue::from_static("no-store")),
        "early-stream 200 must set Cache-Control: no-store"
    );
    Ok(())
}

#[tokio::test]
async fn upstream_failures_carry_cache_control_no_store() -> Result<(), Box<dyn std::error::Error>>
{
    let keys = Arc::new(KeyStore::new(PEPPER.to_vec(), "staging").map_err(|e| format!("{e:?}"))?);
    keys.apply(&serde_json::from_value(active_both_snapshot(1))?)
        .map_err(|e| format!("{e:?}"))?;
    let closed = {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        listener.local_addr()?
    };
    let mut upstreams = vec![("unreachable", closed)];
    for (name, status) in [
        ("400", StatusCode::BAD_REQUEST),
        ("500", StatusCode::INTERNAL_SERVER_ERROR),
        ("503", StatusCode::SERVICE_UNAVAILABLE),
    ] {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        upstreams.push((name, listener.local_addr()?));
        let router = Router::new().fallback(move || async move { status });
        tokio::spawn(async move { axum::serve(listener, router).await });
    }
    for (name, upstream) in upstreams {
        let app = gateway_app(
            upstream,
            keys.clone(),
            Arc::new(GatewayMetrics::new("staging")),
            ProtectionConfig::default(),
        );
        for route in ALL_INFERENCE_ROUTES {
            let resp = app
                .clone()
                .oneshot(inference_request(
                    route,
                    BEARER_A,
                    &minimal_body(route, false),
                ))
                .await?;
            assert!(!resp.status().is_success(), "{route} upstream={name}");
            assert_eq!(
                resp.headers().get(header::CACHE_CONTROL),
                Some(&header::HeaderValue::from_static("no-store")),
                "{route} upstream={name}"
            );
        }
    }
    Ok(())
}
