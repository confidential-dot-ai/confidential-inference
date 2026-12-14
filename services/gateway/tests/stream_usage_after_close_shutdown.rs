//! The shutdown deadline ends a stream the gateway reads on after its client
//! closed it, and its usage event is still queued. Its own test binary: the
//! signal is process-wide.
use std::{
    collections::BTreeMap,
    net::SocketAddr,
    sync::Arc,
    time::{Duration, Instant},
};

use axum::{
    Router,
    body::{Body, Bytes},
    http::header,
    response::IntoResponse,
    routing::post,
};
use confidential_gateway::{
    ApiKeyVerifier, AuditEvent, AuditSink, GatewayConfig, end_streams,
    metrics::{GatewayMetrics, MetricsSource},
    protection::ProtectionConfig,
    router_with_usage,
    usage::{MAX_PENDING_EVENTS, Model, Outcome, Recorder},
};

type TestResult = Result<(), Box<dyn std::error::Error>>;

const READING: &str = "gateway_streams_read_after_close{env=\"staging\"} 1";

struct Keys;
impl ApiKeyVerifier for Keys {
    fn verify_bearer(&self, bearer: &str) -> Option<String> {
        (bearer == "valid").then(|| "key-a".to_owned())
    }
}

struct Audit;
impl AuditSink for Audit {
    fn record(&self, _: AuditEvent) {}
}

/// An upstream that sends one chunk and then nothing, never its usage.
async fn start_upstream() -> Result<SocketAddr, std::io::Error> {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let address = listener.local_addr()?;
    let answer = |_: Bytes| async {
        let frames = async_stream::stream! {
            yield Ok::<_, std::io::Error>(Bytes::from_static(
                b"data: {\"id\":\"c\",\"object\":\"chat.completion.chunk\",\"created\":0,\"model\":\"model-a\",\"choices\":[{\"index\":0,\"delta\":{\"content\":\"hi\"},\"finish_reason\":null}]}\n\n",
            ));
            std::future::pending::<()>().await;
        };
        (
            [(header::CONTENT_TYPE, "text/event-stream")],
            Body::from_stream(frames),
        )
            .into_response()
    };
    tokio::spawn(async move {
        axum::serve(
            listener,
            Router::new().route("/v1/chat/completions", post(answer)),
        )
        .await
    });
    Ok(address)
}

async fn until(what: &str, mut condition: impl FnMut() -> bool) -> TestResult {
    let deadline = Instant::now() + Duration::from_secs(10);
    while !condition() {
        if Instant::now() > deadline {
            return Err(format!("timed out waiting for {what}").into());
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    Ok(())
}

#[tokio::test]
async fn the_shutdown_deadline_ends_a_read_after_close_and_keeps_its_event() -> TestResult {
    let upstream = start_upstream().await?;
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
            upstream_timeout: Duration::from_secs(60),
            protection: ProtectionConfig {
                stream_keep_alive: Duration::from_millis(20),
                ..ProtectionConfig::default()
            },
            supported_parameters: Vec::new(),
            provider_feed: None,
        },
        Arc::new(Keys),
        Arc::new(Audit),
        metrics.clone(),
        reqwest::Client::new(),
        Some(recorder.clone()),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let address = listener.local_addr()?;
    tokio::spawn(async move { axum::serve(listener, app).await });

    let mut response = reqwest::Client::new()
        .post(format!("http://{address}/v1/chat/completions"))
        .bearer_auth("valid")
        .json(&serde_json::json!({"model":"model-a","stream":true,"messages":[{"role":"user","content":"hi"}]}))
        .send()
        .await?;
    let mut text = String::new();
    while !text.contains("\"content\":\"hi\"") {
        let chunk = tokio::time::timeout(Duration::from_secs(10), response.chunk())
            .await??
            .ok_or("the stream ended early")?;
        text.push_str(&String::from_utf8_lossy(&chunk));
    }
    drop(response);
    until("the read after the close", || {
        metrics.render_prometheus().contains(READING)
    })
    .await?;
    assert_eq!(recorder.pending(), 0);

    end_streams();
    tokio::time::timeout(Duration::from_secs(10), recorder.records_closed()).await?;
    let (_, events) = recorder.batch(MAX_PENDING_EVENTS).ok_or("no event")?;
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].outcome, Outcome::Cancelled);
    assert_eq!(events[0].input_tokens, None);
    until("the end of the read", || {
        !metrics.render_prometheus().contains(READING)
    })
    .await
}
