//! A scripted upstream and a gateway that records usage, shared by the
//! stream usage tests.
#![allow(dead_code)]

use std::{
    collections::BTreeMap,
    future::Future,
    net::SocketAddr,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};

use axum::{
    Json, Router,
    body::{Body, Bytes},
    http::{Uri, header},
    response::{IntoResponse, Response},
    routing::post,
};
use confidential_gateway::{
    ApiKeyVerifier, AuditEvent, AuditSink, GatewayConfig,
    metrics::{GatewayMetrics, MetricsSource},
    protection::ProtectionConfig,
    router_with_usage,
    settings::{DEFAULT_SUPPORTED_PARAMETER_NAMES, SupportedParameter},
    usage::{Event, MAX_PENDING_EVENTS, Model, Outcome, Recorder},
};
use futures_util::StreamExt as _;
use serde_json::{Value, json};
use tokio::sync::Notify;

pub type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

const KEY_ID: &str = "key_budget_0123456789abcdef0";
const BEARER: &str = "budget-key";
const READING: &str = "gateway_streams_read_after_close{env=\"staging\"} 1";

/// One step of the upstream's answer.
#[derive(Clone, PartialEq)]
pub enum Step {
    /// Answer with no headers until released. Only as the first step.
    HoldHeaders,
    Send(String),
    Release,
    /// Keep-alive comments every 20 ms, forever.
    Pings,
    Hang,
    Fail,
    Pause(Duration),
}

/// The upstream's steps for a request path and body.
pub type Script = Arc<dyn Fn(&str, &Value) -> Vec<Step> + Send + Sync>;

pub fn script(steps: Vec<Step>) -> Script {
    Arc::new(move |_, _| steps.clone())
}

pub fn frame(model: &str, choices: &str, usage: &str) -> Step {
    Step::Send(format!(
        "data: {{\"id\":\"c\",\"object\":\"chat.completion.chunk\",\"created\":0,\"model\":\"{model}\",\"choices\":{choices}{usage}}}\n\n"
    ))
}

pub fn content(usage: &str) -> Step {
    frame(
        "model-a",
        r#"[{"index":0,"delta":{"content":"hi"},"finish_reason":null}]"#,
        usage,
    )
}

pub fn finish() -> Step {
    frame(
        "model-a",
        r#"[{"index":0,"delta":{},"finish_reason":"stop"}]"#,
        "",
    )
}

pub const PER_CHUNK_USAGE: &str = r#","usage":{"prompt_tokens":60,"completion_tokens":1}"#;

/// The final usage frame: 60 + 50 tokens.
pub fn usage() -> Step {
    frame(
        "model-a",
        "[]",
        r#","usage":{"prompt_tokens":60,"completion_tokens":50}"#,
    )
}

pub fn done() -> Step {
    Step::Send("data: [DONE]\n\n".to_owned())
}

pub struct Upstream {
    script: Script,
    pub release: Notify,
    /// Notified when the gateway dropped a request.
    pub dropped: Notify,
}

struct Dropped(Arc<Upstream>);
impl Drop for Dropped {
    fn drop(&mut self) {
        self.0.dropped.notify_one();
    }
}

async fn answer(upstream: Arc<Upstream>, path: String, payload: Value) -> Response {
    let dropped = Dropped(upstream.clone());
    let mut steps = (upstream.script)(&path, &payload);
    if matches!(steps.first(), Some(Step::HoldHeaders)) {
        steps.remove(0);
        upstream.release.notified().await;
    }
    let frames = async_stream::stream! {
        let dropped = dropped;
        for step in steps {
            match step {
                Step::Send(frame) => yield Ok(Bytes::from(frame)),
                Step::Release => dropped.0.release.notified().await,
                Step::Pings => loop {
                    tokio::time::sleep(Duration::from_millis(20)).await;
                    yield Ok(Bytes::from_static(b": ping\n\n"));
                },
                Step::Hang => std::future::pending::<()>().await,
                Step::Pause(time) => tokio::time::sleep(time).await,
                Step::Fail => yield Err(std::io::Error::other("worker failed")),
                Step::HoldHeaders => unreachable!(),
            }
        }
    };
    (
        [(header::CONTENT_TYPE, "text/event-stream")],
        Body::from_stream(frames),
    )
        .into_response()
}

/// The one key. It has a token budget, and its charges add up in `spent`.
#[derive(Default)]
pub struct Keys {
    spent: AtomicU64,
    revoked: tokio::sync::watch::Sender<u64>,
}

impl ApiKeyVerifier for Keys {
    fn verify_bearer(&self, bearer: &str) -> Option<String> {
        (bearer == BEARER).then(|| KEY_ID.to_owned())
    }
    fn has_token_budget(&self, _: &str) -> bool {
        true
    }
    fn is_key_active(&self, _: &str) -> bool {
        *self.revoked.borrow() == 0
    }
    fn subscribe_key_updates(&self) -> Option<tokio::sync::watch::Receiver<u64>> {
        Some(self.revoked.subscribe())
    }
    fn record_tokens(&self, _: &str, tokens: u64) {
        self.spent.fetch_add(tokens, Ordering::Relaxed);
    }
    fn record_unreported_tokens(&self, _: &str, tokens: u64) {
        self.spent.fetch_add(tokens, Ordering::Relaxed);
    }
}

impl Keys {
    pub fn spent(&self) -> u64 {
        self.spent.load(Ordering::Relaxed)
    }

    pub fn revoke(&self) {
        self.revoked.send_replace(1);
    }
}

pub struct Gateway {
    url: String,
    pub upstream: Arc<Upstream>,
    pub keys: Arc<Keys>,
    pub recorder: Arc<Recorder>,
    metrics: Arc<GatewayMetrics>,
}

/// A gateway that records usage and charges the one key's token budget, in
/// front of an upstream that answers with `script`.
pub async fn start(script: Script, protection: ProtectionConfig) -> TestResult<Gateway> {
    let upstream = Arc::new(Upstream {
        script,
        release: Notify::new(),
        dropped: Notify::new(),
    });
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let upstream_address = listener.local_addr()?;
    let shared = upstream.clone();
    let upstream_app = Router::new().fallback(post(move |uri: Uri, Json(payload): Json<Value>| {
        answer(shared.clone(), uri.path().to_owned(), payload)
    }));
    tokio::spawn(async move { axum::serve(listener, upstream_app).await });

    let keys = Arc::new(Keys::default());
    let metrics = Arc::new(GatewayMetrics::new("staging"));
    let models = BTreeMap::from([(
        "model-a".to_owned(),
        Model {
            served_model: "model-a".into(),
            served_models: Vec::new(),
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
            // The default accepts one choice; these tests also stream several.
            supported_parameters: DEFAULT_SUPPORTED_PARAMETER_NAMES
                .iter()
                .map(|name| SupportedParameter {
                    name: (*name).to_owned(),
                    allowed: Vec::new(),
                })
                .collect(),
            provider_feed: None,
        },
        keys.clone(),
        Arc::new(Audit),
        metrics.clone(),
        reqwest::Client::new(),
        Some(recorder.clone()),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let url = format!("http://{}", listener.local_addr()?);
    tokio::spawn(async move {
        axum::serve(
            listener,
            app.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .await
    });
    Ok(Gateway {
        url,
        upstream,
        keys,
        recorder,
        metrics,
    })
}

struct Audit;
impl AuditSink for Audit {
    fn record(&self, _: AuditEvent) {}
}

/// The body of a stream on `route`, with the members of `extra`.
pub fn request(route: &str, extra: &Value) -> Value {
    let mut body = match route {
        "/v1/completions" => json!({"model":"model-a","stream":true,"prompt":"hi"}),
        "/v1/responses" => json!({"model":"model-a","stream":true,"input":"hi"}),
        "/v1/messages" => {
            json!({"model":"model-a","stream":true,"max_tokens":16,"messages":[{"role":"user","content":"hi"}]})
        }
        _ => json!({"model":"model-a","stream":true,"messages":[{"role":"user","content":"hi"}]}),
    };
    for (name, value) in extra.as_object().into_iter().flatten() {
        body[name] = value.clone();
    }
    body
}

impl Gateway {
    pub async fn send(&self, route: &str, body: &Value) -> reqwest::Result<reqwest::Response> {
        reqwest::Client::new()
            .post(format!("{}{route}", self.url))
            .bearer_auth(BEARER)
            .json(body)
            .send()
            .await
    }

    /// Stream `body` to `route` and close the response once it contains
    /// `until`; `None` reads it to the end.
    pub async fn read(&self, route: &str, body: &Value, until: Option<&str>) -> TestResult<String> {
        let response = self.send(route, body).await?;
        if response.status() != 200 {
            return Err(format!("{route}: status {}", response.status()).into());
        }
        let mut chunks = response.bytes_stream();
        let mut text = String::new();
        while let Some(chunk) = tokio::time::timeout(Duration::from_secs(10), chunks.next()).await?
        {
            // A stream of many choices is megabytes long: search the new bytes.
            let mut start = text.len().saturating_sub(until.map_or(0, str::len));
            while !text.is_char_boundary(start) {
                start -= 1;
            }
            text.push_str(&String::from_utf8_lossy(&chunk?));
            if until.is_some_and(|marker| text[start..].contains(marker)) {
                return Ok(text);
            }
        }
        if until.is_some() {
            return Err(format!("{route}: the stream ended: {text}").into());
        }
        Ok(text)
    }

    pub fn reading(&self) -> bool {
        self.metrics.render_prometheus().contains(READING)
    }

    /// The event with `outcome`, once no read goes on. Acknowledges it and
    /// the events before it.
    pub async fn event(&self, outcome: Outcome) -> TestResult<Event> {
        let found = || {
            let (last, events) = self.recorder.batch(MAX_PENDING_EVENTS)?;
            Some((
                last,
                events.into_iter().find(|event| event.outcome == outcome)?,
            ))
        };
        until("the usage event", || async {
            !self.reading() && found().is_some()
        })
        .await?;
        let (last, event) = found().ok_or("no usage event")?;
        self.recorder.acknowledge(last);
        Ok(event)
    }
}

/// Poll `condition` until it holds, for at most 10 s.
pub async fn until<F: Future<Output = bool>>(
    what: &str,
    mut condition: impl FnMut() -> F,
) -> TestResult {
    let deadline = Instant::now() + Duration::from_secs(10);
    while !condition().await {
        if Instant::now() > deadline {
            return Err(format!("timed out waiting for {what}").into());
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    Ok(())
}
