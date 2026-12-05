//! The gateway's shutdown deadline ends an open stream with the API's error
//! event, not a cut connection. Its own test binary: the signal is
//! process-wide.

use std::{sync::Arc, time::Duration};

use axum::{
    Router,
    body::{Body, Bytes, to_bytes},
    http::{Request, StatusCode, header},
    response::Response,
    routing::post,
};
use confidential_gateway::{
    ApiKeyVerifier, AuditEvent, AuditSink, GatewayConfig, end_streams, metrics::GatewayMetrics,
    protection::ProtectionConfig, router,
};
use tower::ServiceExt as _;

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

#[tokio::test]
async fn the_shutdown_deadline_ends_an_open_stream_with_the_error_event() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .unwrap_or_else(|_| unreachable!());
    let address = listener.local_addr().unwrap_or_else(|_| unreachable!());
    let stream = |_: Bytes| async move {
        let chunks = async_stream::stream! {
            yield Ok::<_, std::io::Error>(Bytes::from_static(
                b"data: {\"id\":\"chatcmpl-1\",\"object\":\"chat.completion.chunk\",\"created\":0,\"model\":\"backend\",\"choices\":[{\"index\":0,\"delta\":{\"role\":\"assistant\",\"content\":\"hi\"},\"finish_reason\":null}]}\n\n",
            ));
            tokio::time::sleep(Duration::from_secs(30)).await;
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
    let app = router(
        GatewayConfig {
            catalog_model_ids: vec!["deepseek".to_owned()],
            inference_model_ids: vec!["deepseek".to_owned()],
            upstream_base_url: format!("http://{address}"),
            maximum_body_bytes: 1_024,
            upstream_timeout: Duration::from_secs(60),
            protection: ProtectionConfig::default(),
            unsupported_parameters: Vec::new(),
            provider_feed: None,
        },
        Arc::new(Keys),
        Arc::new(Audit),
        Arc::new(GatewayMetrics::new("test")),
        reqwest::Client::new(),
    );
    let request = Request::builder()
        .method("POST")
        .uri("/v1/chat/completions")
        .header(header::AUTHORIZATION, "Bearer valid")
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(
            r#"{"model":"deepseek","stream":true,"messages":[{"role":"user","content":"hi"}]}"#,
        ))
        .unwrap_or_else(|_| unreachable!());
    let response = app
        .oneshot(request)
        .await
        .unwrap_or_else(|_| unreachable!());
    assert_eq!(response.status(), StatusCode::OK);
    tokio::spawn(async {
        tokio::time::sleep(Duration::from_millis(500)).await;
        end_streams();
    });
    let started = std::time::Instant::now();
    let body = to_bytes(response.into_body(), 1 << 20).await.map_or_else(
        |error| format!("body error: {error}"),
        |bytes| String::from_utf8_lossy(&bytes).into_owned(),
    );
    assert!(started.elapsed() < Duration::from_secs(10), "{body}");
    assert!(body.contains("\"content\":\"hi\""), "{body}");
    assert!(body.ends_with("\"type\":\"server_error\"}}\n\n"), "{body}");
    assert!(body.contains("\"code\":\"upstream_error\""), "{body}");
}
