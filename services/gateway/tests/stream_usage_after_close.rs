//! A client that closes a streamed response before its usage frame: the
//! gateway reads the upstream stream on until it observes the usage, then
//! counts it against the key and records it in the `cancelled` event.
use std::{
    collections::BTreeMap,
    future::Future,
    net::SocketAddr,
    sync::Arc,
    time::{Duration, Instant},
};

use axum::{
    Json, Router,
    body::{Body, Bytes},
    http::header,
    response::IntoResponse,
    routing::post,
};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use confidential_gateway::{
    AuditEvent, AuditSink, GatewayConfig,
    api_keys::KeyStore,
    key_registry::SnapshotPush,
    metrics::{GatewayMetrics, MetricsSource},
    protection::ProtectionConfig,
    router_with_usage,
    usage::{Event, MAX_PENDING_EVENTS, Model, Outcome, Recorder},
};
use futures_util::StreamExt;
use hmac::{Hmac, Mac};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tokio::sync::Notify;
use tower::ServiceExt;

type TestResult = Result<(), Box<dyn std::error::Error>>;

const PEPPER: [u8; 32] = [7; 32];
const KEY_ID: &str = "key_budget_0123456789abcdef0";
const BEARER: &str = "budget-key";
/// A key without a budget.
const FREE_BEARER: &str = "free-key";
/// The final usage frame reports 60 + 50 tokens: over the budget of 100.
const BUDGET: u64 = 100;
const READING: &str = "gateway_streams_read_after_close{env=\"staging\"}";

struct Audit;
impl AuditSink for Audit {
    fn record(&self, _: AuditEvent) {}
}

/// What the upstream stand-in sends for each request.
#[derive(Clone, Copy, PartialEq)]
enum Script {
    /// The content and `finish_reason` chunks, then the usage frame and
    /// `[DONE]` once released.
    UsageOnRelease,
    /// Response headers, then every frame once released.
    FramesOnRelease,
    /// No response headers until released, then every frame.
    HeadersOnRelease,
    /// Every frame but `[DONE]`, then keep-alive comments.
    UsageThenComments,
    /// A chunk of a model other than the approved one, then its usage frame
    /// and keep-alive comments once released.
    OtherModelUsageOnRelease,
    /// The content and `finish_reason` chunks, then silence.
    NoUsage,
    /// The content and `finish_reason` chunks, then the usage frame and
    /// keep-alive comments once released.
    UsageOnReleaseThenComments,
    /// The content and `finish_reason` chunks, then the end of the stream
    /// once released, with neither usage nor `[DONE]`.
    EndOnRelease,
    /// The content and `finish_reason` chunks, then a read error once
    /// released.
    ErrorOnRelease,
    /// No response headers until released, then a 503 refusal.
    RefusalOnRelease,
    /// Response headers, then a content chunk with per-chunk usage once
    /// released, then silence.
    PerChunkUsageOnRelease,
    /// Response headers, then one read holding a content chunk with
    /// per-chunk usage and an error event once released.
    PerChunkUsageAndErrorOnRelease,
    /// The same frames as `PerChunkUsageAndErrorOnRelease`, in two reads.
    PerChunkUsageThenErrorOnRelease,
}

struct Upstream {
    script: Script,
    release: Notify,
    /// Notified when the gateway dropped a response body.
    dropped: Notify,
}

struct Dropped(Arc<Upstream>);
impl Drop for Dropped {
    fn drop(&mut self) {
        self.0.dropped.notify_one();
    }
}

fn frame(model: &str, choices: &str, usage: &str) -> Bytes {
    Bytes::from(format!(
        "data: {{\"id\":\"c\",\"object\":\"chat.completion.chunk\",\"created\":0,\"model\":\"{model}\",\"choices\":{choices}{usage}}}\n\n"
    ))
}

fn content() -> Bytes {
    frame(
        "model-a",
        r#"[{"index":0,"delta":{"role":"assistant","content":"hi"},"finish_reason":null}]"#,
        "",
    )
}

/// A content chunk with the cumulative usage of a per-chunk report.
fn content_with_usage() -> Bytes {
    frame(
        "model-a",
        r#"[{"index":0,"delta":{"role":"assistant","content":"hi"},"finish_reason":null}]"#,
        r#","usage":{"prompt_tokens":60,"completion_tokens":1}"#,
    )
}

fn finish() -> Bytes {
    frame(
        "model-a",
        r#"[{"index":0,"delta":{},"finish_reason":"stop"}]"#,
        "",
    )
}

fn usage(model: &str) -> Bytes {
    frame(
        model,
        "[]",
        r#","usage":{"prompt_tokens":60,"completion_tokens":50}"#,
    )
}

fn error() -> Bytes {
    Bytes::from_static(b"data: {\"error\":{\"message\":\"failed\",\"code\":500}}\n\n")
}

fn done() -> Bytes {
    Bytes::from_static(b"data: [DONE]\n\n")
}

/// The reads of a per-chunk usage script, which then goes silent.
fn per_chunk_frames(script: Script) -> Option<Vec<Bytes>> {
    match script {
        Script::PerChunkUsageOnRelease => Some(vec![content_with_usage()]),
        Script::PerChunkUsageAndErrorOnRelease => {
            Some(vec![Bytes::from([content_with_usage(), error()].concat())])
        }
        Script::PerChunkUsageThenErrorOnRelease => Some(vec![content_with_usage(), error()]),
        _ => None,
    }
}

async fn start_upstream(script: Script) -> Result<(SocketAddr, Arc<Upstream>), std::io::Error> {
    let upstream = Arc::new(Upstream {
        script,
        release: Notify::new(),
        dropped: Notify::new(),
    });
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let address = listener.local_addr()?;
    let shared = upstream.clone();
    let answer = move |Json(payload): Json<Value>| {
        let upstream = shared.clone();
        async move {
            assert_eq!(payload["stream_options"]["include_usage"], true);
            assert_eq!(payload["stream_options"]["continuous_usage_stats"], true);
            if matches!(
                upstream.script,
                Script::HeadersOnRelease | Script::RefusalOnRelease
            ) {
                upstream.release.notified().await;
            }
            if upstream.script == Script::RefusalOnRelease {
                return (
                    axum::http::StatusCode::SERVICE_UNAVAILABLE,
                    Json(json!({"error": {"message": "overloaded"}})),
                )
                    .into_response();
            }
            let dropped = Dropped(upstream.clone());
            let frames = async_stream::stream! {
                let dropped = dropped;
                let upstream = &dropped.0;
                let per_chunk = per_chunk_frames(upstream.script);
                if upstream.script == Script::FramesOnRelease || per_chunk.is_some() {
                    upstream.release.notified().await;
                }
                if let Some(frames) = per_chunk {
                    for frame in frames {
                        yield Ok::<_, std::io::Error>(frame);
                    }
                    std::future::pending::<()>().await;
                }
                let first = if upstream.script == Script::OtherModelUsageOnRelease {
                    frame("other-model", r#"[{"index":0,"delta":{"content":"hi"}}]"#, "")
                } else {
                    content()
                };
                yield Ok::<_, std::io::Error>(first);
                if upstream.script == Script::OtherModelUsageOnRelease {
                    upstream.release.notified().await;
                    yield Ok(usage("other-model"));
                    loop {
                        tokio::time::sleep(Duration::from_millis(20)).await;
                        yield Ok(Bytes::from_static(b": ping\n\n"));
                    }
                }
                yield Ok(finish());
                match upstream.script {
                    Script::NoUsage => std::future::pending::<()>().await,
                    Script::UsageOnRelease | Script::UsageOnReleaseThenComments => {
                        upstream.release.notified().await;
                    }
                    Script::EndOnRelease => {
                        upstream.release.notified().await;
                        return;
                    }
                    Script::ErrorOnRelease => {
                        upstream.release.notified().await;
                        yield Err(std::io::Error::other("worker failed"));
                        return;
                    }
                    _ => {}
                }
                yield Ok(usage("model-a"));
                if matches!(
                    upstream.script,
                    Script::UsageThenComments | Script::UsageOnReleaseThenComments
                ) {
                    loop {
                        tokio::time::sleep(Duration::from_millis(20)).await;
                        yield Ok(Bytes::from_static(b": ping\n\n"));
                    }
                }
                yield Ok(done());
            };
            (
                [(header::CONTENT_TYPE, "text/event-stream")],
                Body::from_stream(frames),
            )
                .into_response()
        }
    };
    tokio::spawn(async move {
        axum::serve(
            listener,
            Router::new().route("/v1/chat/completions", post(answer)),
        )
        .await
    });
    Ok((address, upstream))
}

fn snapshot() -> Result<SnapshotPush, serde_json::Error> {
    let fingerprint = hex::encode(
        Sha256::new()
            .chain_update(b"confidential.ai/gateway-pepper-fingerprint/v1")
            .chain_update(PEPPER)
            .finalize(),
    );
    let row = |id: &str, bearer: &str, budget: Value| {
        let mut mac = Hmac::<Sha256>::new_from_slice(&PEPPER).unwrap_or_else(|_| unreachable!());
        mac.update(bearer.as_bytes());
        json!({
            "id": id, "name": "test", "owner": "unknown", "prefix": "synthetic",
            "keyHash": URL_SAFE_NO_PAD.encode(mac.finalize().into_bytes()),
            "pepperFingerprint": fingerprint, "tags": [], "rateLimit": null,
            "tokenBudget": budget,
            "createdAt": "2026-11-13T00:00:00Z", "createdBy": "operator",
            "revokedAt": null, "revokedBy": null, "version": 1
        })
    };
    serde_json::from_value(json!({
        "schemaVersion": "confidential.ai/key-registry-snapshot/v1",
        "environment": "staging",
        "revision": 1,
        "generatedAt": "2026-11-13T00:00:00Z",
        "pepperFingerprint": fingerprint,
        "keys": [
            row(KEY_ID, BEARER, json!({"tokens": BUDGET, "window": "day"})),
            row("key_free_0123456789abcdef012", FREE_BEARER, Value::Null),
        ],
    }))
}

struct Gateway {
    app: Router,
    url: String,
    upstream: Arc<Upstream>,
    keys: Arc<KeyStore>,
    metrics: Arc<GatewayMetrics>,
    recorder: Arc<Recorder>,
    client: reqwest::Client,
}

/// Short keep-alives, so the gateway notices a closed client at once.
fn protection() -> ProtectionConfig {
    ProtectionConfig {
        stream_keep_alive: Duration::from_millis(20),
        ..ProtectionConfig::default()
    }
}

async fn start(
    script: Script,
    protection: ProtectionConfig,
) -> Result<Gateway, Box<dyn std::error::Error>> {
    let (upstream_address, upstream) = start_upstream(script).await?;
    let keys = Arc::new(KeyStore::new(PEPPER.to_vec(), "staging").map_err(|e| format!("{e:?}"))?);
    keys.apply(&snapshot()?).map_err(|e| format!("{e:?}"))?;
    let metrics = Arc::new(GatewayMetrics::new("staging"));
    let models = BTreeMap::from([(
        "model-a".to_owned(),
        Model {
            served_model: "model-a".into(),
            model_revision: "revision-1".into(),
        },
    )]);
    let recorder = Recorder::new("gateway-test", models, MAX_PENDING_EVENTS, metrics.clone());
    let app = router_with_usage(
        GatewayConfig {
            catalog_model_ids: vec!["model-a".into()],
            inference_model_ids: vec!["model-a".into()],
            upstream_base_url: format!("http://{upstream_address}"),
            maximum_body_bytes: 4096,
            upstream_timeout: Duration::from_secs(30),
            protection,
            supported_parameters: Vec::new(),
            provider_feed: None,
        },
        keys.clone(),
        Arc::new(Audit),
        metrics.clone(),
        reqwest::Client::new(),
        Some(recorder.clone()),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let address = listener.local_addr()?;
    let served = app.clone();
    tokio::spawn(async move {
        axum::serve(
            listener,
            served.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .await
    });
    Ok(Gateway {
        app,
        url: format!("http://{address}/v1/chat/completions"),
        upstream,
        keys,
        metrics,
        recorder,
        client: reqwest::Client::new(),
    })
}

impl Gateway {
    async fn send(&self, bearer: &str, body: &Value) -> reqwest::Result<reqwest::Response> {
        self.client
            .post(&self.url)
            .bearer_auth(bearer)
            .json(body)
            .send()
            .await
    }

    async fn stream(&self) -> reqwest::Result<reqwest::Response> {
        self.stream_as(BEARER).await
    }

    async fn stream_as(&self, bearer: &str) -> reqwest::Result<reqwest::Response> {
        self.send(
            bearer,
            &json!({"model":"model-a","stream":true,"messages":[{"role":"user","content":"hi"}]}),
        )
        .await
    }

    /// The error code of a request the gateway refuses.
    async fn refusal(&self, bearer: &str) -> Result<String, Box<dyn std::error::Error>> {
        let response = self.stream_as(bearer).await?;
        if response.status() != 429 {
            return Err(format!("expected a 429 refusal, got {}", response.status()).into());
        }
        let body: Value = serde_json::from_slice(&response.bytes().await?)?;
        Ok(body["error"]["code"]
            .as_str()
            .unwrap_or_default()
            .to_owned())
    }

    fn reading(&self) -> bool {
        self.metrics
            .render_prometheus()
            .contains(&format!("{READING} 1"))
    }

    fn cancelled(&self) -> Option<Event> {
        let (_, events) = self.recorder.batch(MAX_PENDING_EVENTS)?;
        events
            .into_iter()
            .find(|event| event.outcome == Outcome::Cancelled)
    }

    /// The gateway noticed the close and reads on.
    async fn read_starts(&self) -> TestResult {
        until("the read after the close", || async { self.reading() }).await
    }

    async fn cancelled_event(&self) -> Result<Event, Box<dyn std::error::Error>> {
        until("the cancelled event", || async {
            self.cancelled().is_some()
        })
        .await?;
        until("the end of the read", || async { !self.reading() }).await?;
        self.cancelled().ok_or_else(|| "no cancelled event".into())
    }

    /// The final counts are in the event, the spend, and the next admission.
    async fn assert_final_usage_counted(&self) -> TestResult {
        let event = self.cancelled_event().await?;
        assert_eq!(event.input_tokens, Some(60));
        assert_eq!(event.output_tokens, Some(50));
        assert!(event.final_usage);
        assert_eq!(self.keys.spent_tokens(KEY_ID), Some(110));
        assert_eq!(self.refusal(BEARER).await?, "insufficient_quota");
        Ok(())
    }
}

/// Poll `condition` until it holds, for at most 10 s.
async fn until<F, C>(what: &str, mut condition: C) -> TestResult
where
    C: FnMut() -> F,
    F: Future<Output = bool>,
{
    let deadline = Instant::now() + Duration::from_secs(10);
    while !condition().await {
        if Instant::now() > deadline {
            return Err(format!("timed out waiting for {what}").into());
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    Ok(())
}

/// Read the response body until it contains `marker`.
async fn read_until(response: &mut reqwest::Response, marker: &str) -> TestResult {
    let mut text = String::new();
    while !text.contains(marker) {
        let chunk = tokio::time::timeout(Duration::from_secs(10), response.chunk())
            .await??
            .ok_or_else(|| format!("the stream ended before {marker}: {text}"))?;
        text.push_str(&String::from_utf8_lossy(&chunk));
    }
    Ok(())
}

#[tokio::test]
async fn a_close_after_the_finish_chunk_counts_the_final_usage() -> TestResult {
    let gateway = start(Script::UsageOnRelease, protection()).await?;
    let mut response = gateway.stream().await?;
    read_until(&mut response, "\"finish_reason\":\"stop\"").await?;
    drop(response);
    gateway.read_starts().await?;
    gateway.upstream.release.notify_one();
    gateway.assert_final_usage_counted().await
}

#[tokio::test]
async fn a_close_before_the_first_chunk_counts_the_final_usage() -> TestResult {
    let gateway = start(Script::FramesOnRelease, protection()).await?;
    drop(gateway.stream().await?);
    gateway.read_starts().await?;
    gateway.upstream.release.notify_one();
    gateway.assert_final_usage_counted().await
}

#[tokio::test]
async fn a_close_before_the_router_answers_counts_the_final_usage() -> TestResult {
    // The gateway answers 200 with keep-alives before the router's headers.
    let gateway = start(
        Script::HeadersOnRelease,
        ProtectionConfig {
            stream_header_wait: Duration::from_millis(50),
            ..protection()
        },
    )
    .await?;
    let mut response = gateway.stream().await?;
    read_until(&mut response, ": keep-alive").await?;
    drop(response);
    gateway.read_starts().await?;
    gateway.upstream.release.notify_one();
    gateway.assert_final_usage_counted().await
}

#[tokio::test]
async fn the_read_holds_the_key_concurrency_until_it_ends() -> TestResult {
    let gateway = start(
        Script::UsageOnRelease,
        ProtectionConfig {
            per_key_concurrency: 1,
            ..protection()
        },
    )
    .await?;
    let mut response = gateway.stream_as(FREE_BEARER).await?;
    read_until(&mut response, "\"finish_reason\":\"stop\"").await?;
    drop(response);
    gateway.read_starts().await?;
    assert_eq!(gateway.refusal(FREE_BEARER).await?, "inference_capacity");
    gateway.upstream.release.notify_one();
    gateway.cancelled_event().await?;
    let admitted = gateway.stream_as(FREE_BEARER).await?;
    assert_eq!(admitted.status(), 200);
    Ok(())
}

#[tokio::test]
async fn a_read_that_never_sees_usage_ends_at_the_idle_deadline() -> TestResult {
    let gateway = start(
        Script::NoUsage,
        ProtectionConfig {
            per_key_concurrency: 1,
            stream_idle_timeout: Duration::from_secs(2),
            ..protection()
        },
    )
    .await?;
    let mut response = gateway.stream_as(FREE_BEARER).await?;
    read_until(&mut response, "\"finish_reason\":\"stop\"").await?;
    drop(response);
    gateway.read_starts().await?;
    assert_eq!(gateway.refusal(FREE_BEARER).await?, "inference_capacity");
    let event = gateway.cancelled_event().await?;
    assert_eq!(event.input_tokens, None);
    assert_eq!(event.output_tokens, None);
    assert!(!event.final_usage);
    let admitted = gateway.stream_as(FREE_BEARER).await?;
    assert_eq!(admitted.status(), 200);
    Ok(())
}

/// Regression guard: a close after usage was observed still drops the
/// upstream request at once.
#[tokio::test]
async fn a_close_with_nothing_left_to_observe_drops_the_upstream_request() -> TestResult {
    let gateway = start(Script::UsageThenComments, protection()).await?;
    let mut response = gateway
        .send(
            BEARER,
            &json!({"model":"model-a","stream":true,"stream_options":{"include_usage":true},
            "messages":[{"role":"user","content":"hi"}]}),
        )
        .await?;
    read_until(&mut response, "\"prompt_tokens\":60").await?;
    drop(response);
    tokio::time::timeout(Duration::from_secs(10), gateway.upstream.dropped.notified()).await?;
    let event = gateway.cancelled_event().await?;
    assert_eq!(event.input_tokens, Some(60));
    assert!(event.final_usage);
    assert!(
        !gateway
            .metrics
            .render_prometheus()
            .contains(&format!("{READING} 1"))
    );
    Ok(())
}

/// The event carries no counts of an unapproved model, but the budget is
/// still charged, so the read goes on until the usage frame.
#[tokio::test]
async fn a_close_on_an_unapproved_model_still_charges_the_budget() -> TestResult {
    let gateway = start(Script::OtherModelUsageOnRelease, protection()).await?;
    let mut response = gateway.stream().await?;
    read_until(&mut response, "\"content\":\"hi\"").await?;
    drop(response);
    gateway.read_starts().await?;
    gateway.upstream.release.notify_one();
    tokio::time::timeout(Duration::from_secs(10), gateway.upstream.dropped.notified()).await?;
    let event = gateway.cancelled_event().await?;
    assert_eq!(event.input_tokens, None);
    assert_eq!(event.output_tokens, None);
    assert!(!event.final_usage);
    assert_eq!(gateway.keys.spent_tokens(KEY_ID), Some(110));
    assert_eq!(gateway.refusal(BEARER).await?, "insufficient_quota");
    Ok(())
}

#[tokio::test]
async fn a_read_that_observes_usage_drops_the_upstream_request() -> TestResult {
    let gateway = start(Script::UsageOnReleaseThenComments, protection()).await?;
    let mut response = gateway.stream().await?;
    read_until(&mut response, "\"finish_reason\":\"stop\"").await?;
    drop(response);
    gateway.read_starts().await?;
    gateway.upstream.release.notify_one();
    tokio::time::timeout(Duration::from_secs(10), gateway.upstream.dropped.notified()).await?;
    gateway.assert_final_usage_counted().await
}

/// A read that ends without usage: the event is `cancelled` with null
/// counts, and the key's concurrency is released.
async fn assert_read_ends_cancelled(script: Script, protection: ProtectionConfig) -> TestResult {
    let gateway = start(
        script,
        ProtectionConfig {
            per_key_concurrency: 1,
            ..protection
        },
    )
    .await?;
    let mut response = gateway.stream_as(FREE_BEARER).await?;
    read_until(&mut response, ": keep-alive").await?;
    drop(response);
    gateway.read_starts().await?;
    gateway.upstream.release.notify_one();
    let event = gateway.cancelled_event().await?;
    assert_eq!(event.input_tokens, None);
    assert_eq!(event.output_tokens, None);
    assert!(!event.final_usage);
    let admitted = gateway.stream_as(FREE_BEARER).await?;
    assert_eq!(admitted.status(), 200);
    Ok(())
}

#[tokio::test]
async fn a_read_ended_by_the_upstream_is_cancelled() -> TestResult {
    assert_read_ends_cancelled(Script::EndOnRelease, protection()).await?;
    assert_read_ends_cancelled(Script::ErrorOnRelease, protection()).await
}

/// The client drops the body right after it read the error event, before the
/// gateway ends the stream.
#[tokio::test]
async fn a_close_after_the_error_event_keeps_the_outcome() -> TestResult {
    for (script, outcome) in [
        (Script::PerChunkUsageAndErrorOnRelease, Outcome::Failed),
        (Script::ErrorOnRelease, Outcome::Interrupted),
        (Script::EndOnRelease, Outcome::Interrupted),
    ] {
        let gateway = start(script, ProtectionConfig::default()).await?;
        let request = axum::http::Request::post("/v1/chat/completions")
            .header(header::AUTHORIZATION, format!("Bearer {BEARER}"))
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(
                json!({"model":"model-a","stream":true,"messages":[{"role":"user","content":"hi"}]})
                    .to_string(),
            ))?;
        let response = gateway.app.clone().oneshot(request).await?;
        // The response headers are in: a failure from here on is in the stream.
        gateway.upstream.release.notify_one();
        let mut body = response.into_body().into_data_stream();
        let mut text = String::new();
        while !text.contains("\"error\"") {
            let chunk = tokio::time::timeout(Duration::from_secs(10), body.next())
                .await?
                .ok_or_else(|| format!("no error event: {text}"))??;
            text.push_str(&String::from_utf8_lossy(&chunk));
        }
        drop(body);
        until("the usage event", || async {
            gateway.recorder.pending() > 0
        })
        .await?;
        let (_, events) = gateway.recorder.batch(1).ok_or("no usage event")?;
        assert_eq!(events[0].outcome, outcome);
    }
    Ok(())
}

#[tokio::test]
async fn a_router_refusal_after_a_close_is_cancelled() -> TestResult {
    assert_read_ends_cancelled(
        Script::RefusalOnRelease,
        ProtectionConfig {
            stream_header_wait: Duration::from_millis(50),
            ..protection()
        },
    )
    .await
}

#[tokio::test]
async fn a_read_ends_at_the_first_chunk_with_usage() -> TestResult {
    let gateway = start(Script::PerChunkUsageOnRelease, protection()).await?;
    drop(gateway.stream().await?);
    gateway.read_starts().await?;
    gateway.upstream.release.notify_one();
    // The upstream holds the rest of the stream back: only the end of the
    // read at the first chunk drops the upstream request.
    tokio::time::timeout(Duration::from_secs(10), gateway.upstream.dropped.notified()).await?;
    let event = gateway.cancelled_event().await?;
    assert_eq!(event.input_tokens, Some(60));
    assert_eq!(event.output_tokens, Some(1));
    assert!(!event.final_usage);
    assert_eq!(gateway.keys.spent_tokens(KEY_ID), Some(61));
    Ok(())
}

#[tokio::test]
async fn usage_before_an_error_in_one_read_is_counted() -> TestResult {
    for script in [
        Script::PerChunkUsageAndErrorOnRelease,
        Script::PerChunkUsageThenErrorOnRelease,
    ] {
        let gateway = start(script, protection()).await?;
        drop(gateway.stream().await?);
        gateway.read_starts().await?;
        gateway.upstream.release.notify_one();
        let event = gateway.cancelled_event().await?;
        assert_eq!(event.input_tokens, Some(60));
        assert_eq!(event.output_tokens, Some(1));
        assert!(!event.final_usage);
        assert_eq!(gateway.keys.spent_tokens(KEY_ID), Some(61));
    }
    Ok(())
}
