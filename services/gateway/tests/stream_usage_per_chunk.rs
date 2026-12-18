//! A stream the client closes before the final usage frame is counted with
//! the usage the upstream reported in its chunks.
use std::{
    collections::BTreeMap,
    net::SocketAddr,
    sync::{Arc, Mutex},
    time::Duration,
};

use axum::{
    Json, Router,
    body::{Body, Bytes},
    extract::State,
    http::{Uri, header},
    response::Response,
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
    usage::{MAX_PENDING_EVENTS, Model, Recorder},
};
use futures_util::StreamExt as _;
use hmac::{Hmac, Mac};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

const PEPPER: [u8; 32] = [7; 32];
const KEY_ID: &str = "key_limited_0123456789abcdef";
const KEY: &str = "limited-key";
const PROMPT_TOKENS: u64 = 12;
const WORDS: [&str; 3] = ["Hel", "lo", " world"];
/// The upstream sends this comment after the finish frames, and `MID_STREAM`
/// after the second content chunk of each choice.
const FINISHED: &str = ": finished";
const MID_STREAM: &str = ": mid-stream";
/// The keep-alive the gateway writes on a held stream finds the closed
/// client connection.
const SHORT_KEEP_ALIVE: Duration = Duration::from_millis(50);

struct Audit;
impl AuditSink for Audit {
    fn record(&self, _: AuditEvent) {}
}

#[derive(Clone, Copy, PartialEq)]
enum Mode {
    /// The whole stream.
    Complete,
    /// Hold the final usage frame back.
    HoldFinal,
    /// Hold after the second content chunk.
    HoldMidStream,
    /// Hold the final usage frame back until `Upstream::release`.
    ReleaseFinal,
}

struct Upstream {
    mode: Mode,
    /// Honor `stream_options.continuous_usage_stats`, as the worker does.
    continuous: bool,
    payloads: Mutex<Vec<Value>>,
    release: tokio::sync::Notify,
}

fn usage(completion: u64) -> Value {
    json!({"prompt_tokens": PROMPT_TOKENS, "completion_tokens": completion, "total_tokens": PROMPT_TOKENS + completion})
}

/// The worker's chunk shapes: a chat content chunk has `usage` only with
/// continuous usage; a text completion chunk always has it, `null` without.
fn chunk(completions: bool, index: u64, text: Option<&str>, usage: Option<Value>) -> String {
    let finish = if text.is_none() {
        json!("stop")
    } else {
        Value::Null
    };
    let mut frame = if completions {
        json!({"id":"cmpl-1","object":"text_completion","created":0,"model":"model-a",
            "choices":[{"index":index,"text":text.unwrap_or(""),"logprobs":null,"finish_reason":finish,"matched_stop":null}],
            "usage": Value::Null})
    } else {
        let delta = text.map_or_else(|| json!({}), |text| json!({"content": text}));
        json!({"id":"chatcmpl-1","object":"chat.completion.chunk","created":0,"model":"model-a",
            "choices":[{"index":index,"delta":delta,"logprobs":null,"finish_reason":finish}]})
    };
    if let Some(usage) = usage {
        frame["usage"] = usage;
    }
    format!("data: {frame}\n\n")
}

async fn upstream_answer(
    State(upstream): State<Arc<Upstream>>,
    uri: Uri,
    Json(payload): Json<Value>,
) -> Response {
    upstream
        .payloads
        .lock()
        .unwrap_or_else(|_| unreachable!())
        .push(payload.clone());
    let completions = uri.path() == "/v1/completions";
    let continuous =
        upstream.continuous && payload["stream_options"]["continuous_usage_stats"] == true;
    let include_usage = payload["stream_options"]["include_usage"] == true;
    #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
    let n = payload["n"].as_f64().map_or(1, |n| n as u64);
    let mode = upstream.mode;
    let held = upstream.clone();
    // Choice `i` reports `k * (i + 1)` completion tokens after its `k`th chunk.
    let count = move |index: u64, chunks: u64| chunks * (index + 1);
    let frames = async_stream::stream! {
        if !completions {
            for index in 0..n {
                yield Ok::<_, std::io::Error>(Bytes::from(format!(
                    "data: {}\n\n",
                    json!({"id":"chatcmpl-1","object":"chat.completion.chunk","created":0,"model":"model-a",
                        "choices":[{"index":index,"delta":{"role":"assistant","content":""},"logprobs":null,"finish_reason":null}]})
                )));
            }
        }
        for (chunks, word) in (1..).zip(WORDS) {
            for index in 0..n {
                let usage = continuous.then(|| usage(count(index, chunks)));
                yield Ok(Bytes::from(chunk(completions, index, Some(word), usage)));
            }
            if chunks == 2 && mode == Mode::HoldMidStream {
                yield Ok(Bytes::from(format!("{MID_STREAM}\n\n")));
                futures_util::future::pending::<()>().await;
            }
        }
        if !completions {
            for index in 0..n {
                // A tool call chunk lists every delta member and always has
                // `usage`, `null` without continuous usage.
                let usage = if continuous { usage(count(index, 3)) } else { Value::Null };
                yield Ok(Bytes::from(format!(
                    "data: {}\n\n",
                    json!({"id":"chatcmpl-1","object":"chat.completion.chunk","created":0,"model":"model-a",
                        "choices":[{"index":index,"delta":{"role":null,"content":null,"reasoning_content":null,
                            "tool_calls":[{"index":0,"id":"call_1","type":"function","function":{"name":"f","arguments":"{}"}}]},
                            "logprobs":null,"finish_reason":null,"matched_stop":null}],
                        "usage":usage})
                )));
            }
        }
        for index in 0..n {
            // The worker puts per-chunk usage on a text completion's finish
            // chunk, not on a chat one.
            let usage = (continuous && completions).then(|| usage(count(index, 3)));
            yield Ok(Bytes::from(chunk(completions, index, None, usage)));
        }
        yield Ok(Bytes::from(format!("{FINISHED}\n\n")));
        if mode == Mode::HoldFinal {
            futures_util::future::pending::<()>().await;
        }
        if mode == Mode::ReleaseFinal {
            held.release.notified().await;
        }
        if include_usage {
            let total = (0..n).map(|index| count(index, 3)).sum();
            let object = if completions { "text_completion" } else { "chat.completion.chunk" };
            yield Ok(Bytes::from(format!(
                "data: {}\n\n",
                json!({"id":"x-1","object":object,"created":0,"model":"model-a","choices":[],"usage":usage(total)})
            )));
        }
        yield Ok(Bytes::from_static(b"data: [DONE]\n\n"));
    };
    Response::builder()
        .header(header::CONTENT_TYPE, "text/event-stream")
        .body(Body::from_stream(frames))
        .unwrap_or_else(|_| unreachable!())
}

async fn start_upstream(mode: Mode, continuous: bool) -> (SocketAddr, Arc<Upstream>) {
    let upstream = Arc::new(Upstream {
        mode,
        continuous,
        payloads: Mutex::new(Vec::new()),
        release: tokio::sync::Notify::new(),
    });
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .unwrap_or_else(|_| unreachable!());
    let address = listener.local_addr().unwrap_or_else(|_| unreachable!());
    let app = Router::new()
        .route("/v1/chat/completions", post(upstream_answer))
        .route("/v1/completions", post(upstream_answer))
        .with_state(upstream.clone());
    tokio::spawn(async move { axum::serve(listener, app).await });
    (address, upstream)
}

fn fingerprint() -> String {
    hex::encode(
        Sha256::new()
            .chain_update(b"confidential.ai/gateway-pepper-fingerprint/v1")
            .chain_update(PEPPER)
            .finalize(),
    )
}

/// A key store with one key whose daily budget is `budget` tokens.
fn keys(budget: Option<u64>) -> Arc<KeyStore> {
    let mut mac = Hmac::<Sha256>::new_from_slice(&PEPPER).unwrap_or_else(|_| unreachable!());
    mac.update(KEY.as_bytes());
    let token_budget = budget.map_or(
        Value::Null,
        |tokens| json!({"tokens": tokens, "window": "day"}),
    );
    let push: SnapshotPush = serde_json::from_value(json!({
        "schemaVersion": "confidential.ai/key-registry-snapshot/v1",
        "environment": "staging",
        "revision": 1,
        "generatedAt": "2026-11-13T00:00:00Z",
        "pepperFingerprint": fingerprint(),
        "keys": [{
            "id": KEY_ID, "name": "test", "owner": "unknown", "prefix": "synthetic",
            "keyHash": URL_SAFE_NO_PAD.encode(mac.finalize().into_bytes()),
            "pepperFingerprint": fingerprint(), "tags": [],
            "rateLimit": null, "tokenBudget": token_budget,
            "createdAt": "2026-11-13T00:00:00Z", "createdBy": "operator",
            "revokedAt": null, "revokedBy": null, "version": 1
        }],
    }))
    .unwrap_or_else(|error| panic!("{error}"));
    let keys =
        Arc::new(KeyStore::new(PEPPER.to_vec(), "staging").unwrap_or_else(|_| unreachable!()));
    keys.apply(&push)
        .unwrap_or_else(|error| panic!("{error:?}"));
    keys
}

struct Gateway {
    url: String,
    recorder: Arc<Recorder>,
    metrics: Arc<GatewayMetrics>,
}

/// `keep_alive`: the gateway's SSE comment interval on a silent stream.
async fn start_gateway(upstream: SocketAddr, keys: Arc<KeyStore>, keep_alive: Duration) -> Gateway {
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
            upstream_base_url: format!("http://{upstream}"),
            maximum_body_bytes: 4096,
            upstream_timeout: Duration::from_secs(30),
            protection: ProtectionConfig {
                stream_keep_alive: keep_alive,
                ..ProtectionConfig::default()
            },
            supported_parameters: Vec::new(),
            provider_feed: None,
        },
        keys,
        Arc::new(Audit),
        metrics.clone(),
        reqwest::Client::new(),
        Some(recorder.clone()),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .unwrap_or_else(|_| unreachable!());
    let address = listener.local_addr().unwrap_or_else(|_| unreachable!());
    tokio::spawn(async move { axum::serve(listener, app).await });
    Gateway {
        url: format!("http://{address}"),
        recorder,
        metrics,
    }
}

/// The request body of a stream on `route`.
fn request(route: &str, extra: &Value) -> Value {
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

/// Send `body` and read the response until it contains `until`, then close
/// it. `None` reads the whole body.
async fn stream(gateway: &Gateway, route: &str, body: &Value, until: Option<&str>) -> String {
    let response = reqwest::Client::new()
        .post(format!("{}{route}", gateway.url))
        .bearer_auth(KEY)
        .json(body)
        .send()
        .await
        .unwrap_or_else(|error| panic!("{route}: {error}"));
    assert_eq!(response.status(), 200, "{route}");
    let mut chunks = response.bytes_stream();
    let mut text = String::new();
    while let Some(chunk) = chunks.next().await {
        // Search only the new bytes and a marker's length before them: a
        // stream of many choices is megabytes long.
        let mut start = text.len().saturating_sub(until.map_or(0, str::len));
        while !text.is_char_boundary(start) {
            start -= 1;
        }
        text.push_str(&String::from_utf8_lossy(
            &chunk.unwrap_or_else(|error| panic!("{route}: {error}")),
        ));
        if until.is_some_and(|marker| text[start..].contains(marker)) {
            return text;
        }
    }
    assert!(until.is_none(), "{route}: the stream ended: {text}");
    text
}

/// The one usage event of the gateway, once the request has ended.
async fn event(gateway: &Gateway) -> Value {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    loop {
        if let Some((_, events)) = gateway.recorder.batch(10) {
            assert_eq!(events.len(), 1, "{events:?}");
            return serde_json::to_value(&events[0]).unwrap_or_else(|_| unreachable!());
        }
        assert!(tokio::time::Instant::now() < deadline, "no usage event");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

const ROUTES: [&str; 4] = [
    "/v1/chat/completions",
    "/v1/completions",
    "/v1/responses",
    "/v1/messages",
];

#[tokio::test]
async fn a_stream_closed_after_its_finish_reason_is_charged_its_per_chunk_usage() {
    for route in ROUTES {
        let (upstream, received) = start_upstream(Mode::HoldFinal, true).await;
        let keys = keys(Some(PROMPT_TOKENS + 3));
        let gateway = start_gateway(upstream, keys.clone(), SHORT_KEEP_ALIVE).await;
        assert_eq!(keys.spent_tokens(KEY_ID), Some(0));

        stream(&gateway, route, &request(route, &json!({})), Some(FINISHED)).await;
        let event = event(&gateway).await;
        assert_eq!(event["outcome"], "cancelled", "{route}: {event}");
        assert_eq!(event["final_usage"], false, "{route}: {event}");
        assert_eq!(event["input_tokens"], PROMPT_TOKENS, "{route}: {event}");
        assert_eq!(event["output_tokens"], 3, "{route}: {event}");
        let payload = received.payloads.lock().unwrap_or_else(|_| unreachable!())[0].clone();
        assert_eq!(
            payload["stream_options"]["continuous_usage_stats"], true,
            "{route}"
        );
        assert_eq!(
            keys.spent_tokens(KEY_ID),
            Some(PROMPT_TOKENS + 3),
            "{route}"
        );

        let refused = reqwest::Client::new()
            .post(format!("{}{route}", gateway.url))
            .bearer_auth(KEY)
            .json(&request(route, &json!({})))
            .send()
            .await
            .unwrap_or_else(|error| panic!("{route}: {error}"));
        assert_eq!(refused.status(), 429, "{route}");
        let body: Value = refused.json().await.unwrap_or_default();
        // A Messages error names the code in its message.
        let code = &body["error"][if route == "/v1/messages" {
            "message"
        } else {
            "code"
        }];
        assert_eq!(code, "insufficient_quota", "{route}: {body}");
    }
}

#[tokio::test]
async fn a_stream_closed_mid_stream_is_charged_the_usage_of_its_last_chunk() {
    let route = "/v1/chat/completions";
    let (upstream, _) = start_upstream(Mode::HoldMidStream, true).await;
    let keys = keys(Some(1_000));
    let gateway = start_gateway(upstream, keys.clone(), SHORT_KEEP_ALIVE).await;
    stream(
        &gateway,
        route,
        &request(route, &json!({})),
        Some(MID_STREAM),
    )
    .await;
    let event = event(&gateway).await;
    assert_eq!(event["outcome"], "cancelled", "{event}");
    assert_eq!(event["final_usage"], false, "{event}");
    assert_eq!(event["input_tokens"], PROMPT_TOKENS, "{event}");
    assert_eq!(event["output_tokens"], 2, "{event}");
    assert_eq!(keys.spent_tokens(KEY_ID), Some(PROMPT_TOKENS + 2));
}

#[tokio::test]
async fn per_chunk_usage_of_two_choices_adds_their_completions_and_counts_the_prompt_once() {
    let route = "/v1/chat/completions";
    for n in [json!(2), json!(2.0)] {
        let (upstream, _) = start_upstream(Mode::HoldFinal, true).await;
        let gateway = start_gateway(upstream, keys(None), SHORT_KEEP_ALIVE).await;
        stream(
            &gateway,
            route,
            &request(route, &json!({"n": n})),
            Some(FINISHED),
        )
        .await;
        let event = event(&gateway).await;
        assert_eq!(event["final_usage"], false, "{n}: {event}");
        assert_eq!(event["input_tokens"], PROMPT_TOKENS, "{n}: {event}");
        // Choice 0 reported 3 tokens, choice 1 reported 6.
        assert_eq!(event["output_tokens"], 9, "{n}: {event}");
    }
}

#[tokio::test]
async fn a_stream_with_more_choices_than_the_gateway_tracks_is_read_on_to_its_final_usage() {
    let route = "/v1/chat/completions";
    // One past the number of choices whose per-chunk usage the gateway adds up.
    let n: u64 = 4097;
    let (upstream, received) = start_upstream(Mode::ReleaseFinal, true).await;
    let keys = keys(Some(1_000_000_000));
    let gateway = start_gateway(upstream, keys.clone(), SHORT_KEEP_ALIVE).await;
    stream(
        &gateway,
        route,
        &request(route, &json!({"n": n})),
        Some(FINISHED),
    )
    .await;
    // Release the final frame only once the gateway noticed the close.
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    while !gateway
        .metrics
        .render_prometheus()
        .contains("gateway_streams_read_after_close{env=\"staging\"} 1")
    {
        assert!(
            tokio::time::Instant::now() < deadline,
            "the gateway did not read on after the close"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    received.release.notify_one();
    let event = event(&gateway).await;
    let output = (0..n).map(|index| 3 * (index + 1)).sum::<u64>();
    assert_eq!(event["outcome"], "cancelled", "{event}");
    assert_eq!(event["final_usage"], true, "{event}");
    assert_eq!(event["input_tokens"], PROMPT_TOKENS, "{event}");
    assert_eq!(event["output_tokens"], output, "{event}");
    assert_eq!(keys.spent_tokens(KEY_ID), Some(PROMPT_TOKENS + output));
}

/// Replace the identifiers and times the gateway makes for each Messages
/// and Responses stream.
fn normalize(text: &str) -> String {
    let ids = regex::Regex::new(r"[a-z]+_[0-9a-f]{32}").unwrap_or_else(|_| unreachable!());
    let times = regex::Regex::new(r#""created_at":\d+"#).unwrap_or_else(|_| unreachable!());
    times
        .replace_all(&ids.replace_all(text, "ID"), r#""created_at":0"#)
        .into_owned()
}

#[tokio::test]
async fn a_client_that_did_not_ask_for_per_chunk_usage_gets_the_same_stream() {
    let (honoring, received) = start_upstream(Mode::Complete, true).await;
    let (ignoring, _) = start_upstream(Mode::Complete, false).await;
    // The default keep-alive: a comment in one stream only would differ.
    let default = ProtectionConfig::default().stream_keep_alive;
    let honoring = start_gateway(honoring, keys(None), default).await;
    let ignoring = start_gateway(ignoring, keys(None), default).await;
    for route in ROUTES {
        for extra in [
            json!({}),
            json!({"stream_options": {"include_usage": true}}),
        ] {
            let body = request(route, &extra);
            let with = stream(&honoring, route, &body, None).await;
            let payload = received
                .payloads
                .lock()
                .unwrap_or_else(|_| unreachable!())
                .pop()
                .unwrap_or_default();
            assert_eq!(
                payload["stream_options"]["continuous_usage_stats"], true,
                "{route}"
            );
            let without = stream(&ignoring, route, &body, None).await;
            assert_eq!(normalize(&with), normalize(&without), "{route} {extra}");
            for frame in with.lines().filter_map(|line| line.strip_prefix("data: ")) {
                let frame: Value = serde_json::from_str(frame).unwrap_or_default();
                if frame["choices"]
                    .as_array()
                    .is_some_and(|choices| !choices.is_empty())
                {
                    assert!(frame["usage"].is_null(), "{route} {extra}: {frame}");
                }
            }
            for gateway in [&honoring, &ignoring] {
                let event = event(gateway).await;
                assert_eq!(event["outcome"], "completed", "{route}: {event}");
                assert_eq!(event["final_usage"], true, "{route}: {event}");
                assert_eq!(event["output_tokens"], 3, "{route}: {event}");
                let (last, _) = gateway.recorder.batch(1).unwrap_or_else(|| unreachable!());
                gateway.recorder.acknowledge(last);
            }
        }
    }

    // A client that asks for per-chunk usage gets it, with or without the
    // final usage frame.
    for route in ["/v1/chat/completions", "/v1/completions"] {
        for include_usage in [true, false] {
            let body = request(
                route,
                &json!({"stream_options": {"include_usage": include_usage, "continuous_usage_stats": true}}),
            );
            let text = stream(&honoring, route, &body, None).await;
            let frames: Vec<Value> = text
                .lines()
                .filter_map(|line| line.strip_prefix("data: "))
                .filter_map(|frame| serde_json::from_str(frame).ok())
                .collect();
            let with_usage = frames
                .iter()
                .filter(|frame| {
                    let choice = &frame["choices"][0];
                    (choice["delta"]["content"].is_string() || choice["text"].is_string())
                        && choice["finish_reason"].is_null()
                        && frame["usage"].is_object()
                })
                .count();
            assert_eq!(with_usage, WORDS.len(), "{route} {include_usage}: {text}");
            let finals = frames
                .iter()
                .filter(|frame| frame["choices"] == json!([]))
                .count();
            assert_eq!(
                finals,
                usize::from(include_usage),
                "{route} {include_usage}: {text}"
            );
            let (last, _) = honoring.recorder.batch(1).unwrap_or_else(|| unreachable!());
            honoring.recorder.acknowledge(last);
        }
    }
}
