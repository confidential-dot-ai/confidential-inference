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

/// A router stand-in: a stream with one chunk, then silence; or, with
/// `slow`, no response headers for 30 s.
async fn start_upstream(slow: bool) -> String {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .unwrap_or_else(|_| unreachable!());
    let address = listener.local_addr().unwrap_or_else(|_| unreachable!());
    let stream = move |_: Bytes| async move {
        if slow {
            tokio::time::sleep(Duration::from_secs(30)).await;
        }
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
    format!("http://{address}")
}

/// A router stand-in that answers a non-streaming request after a moment.
async fn start_json_upstream() -> String {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .unwrap_or_else(|_| unreachable!());
    let address = listener.local_addr().unwrap_or_else(|_| unreachable!());
    let answer = |_: Bytes| async move {
        tokio::time::sleep(Duration::from_millis(300)).await;
        Response::builder()
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(
                r#"{"id":"chatcmpl-1","object":"chat.completion","created":0,"model":"backend","choices":[{"index":0,"message":{"role":"assistant","content":"whole"},"finish_reason":"stop"}]}"#,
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

async fn open(upstream: String, stream: bool) -> Response<Body> {
    let body = format!(
        r#"{{"model":"deepseek","stream":{stream},"messages":[{{"role":"user","content":"hi"}}]}}"#
    );
    open_api(upstream, "/v1/chat/completions", body).await
}

async fn open_api(upstream: String, path: &str, body: String) -> Response<Body> {
    let app = router(
        GatewayConfig {
            catalog_model_ids: vec!["deepseek".to_owned()],
            inference_model_ids: vec!["deepseek".to_owned()],
            upstream_base_url: upstream,
            maximum_body_bytes: 1_024,
            upstream_timeout: Duration::from_secs(60),
            protection: ProtectionConfig {
                stream_header_wait: Duration::from_millis(200),
                ..ProtectionConfig::default()
            },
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
        .uri(path)
        .header(header::AUTHORIZATION, "Bearer valid")
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(body))
        .unwrap_or_else(|_| unreachable!());
    app.oneshot(request)
        .await
        .unwrap_or_else(|_| unreachable!())
}

async fn body_text(response: Response<Body>) -> String {
    to_bytes(response.into_body(), 1 << 20).await.map_or_else(
        |error| format!("body error: {error}"),
        |bytes| String::from_utf8_lossy(&bytes).into_owned(),
    )
}

// One test: the signal is process-wide, so every stream is open before it.
#[tokio::test]
async fn the_shutdown_deadline_ends_open_streams_with_the_error_event() {
    // Per API, a stream with output, and one still waiting for the router's
    // headers after its early 200.
    let apis = [
        (
            "/v1/chat/completions",
            r#"{"model":"deepseek","stream":true,"messages":[{"role":"user","content":"hi"}]}"#,
            "\"code\":\"upstream_error\"",
        ),
        (
            "/v1/responses",
            r#"{"model":"deepseek","stream":true,"input":"hi"}"#,
            "\"code\":\"server_error\"",
        ),
        (
            "/v1/messages",
            r#"{"model":"deepseek","stream":true,"max_tokens":16,"messages":[{"role":"user","content":"hi"}]}"#,
            "api_error",
        ),
    ];
    let mut open_streams = Vec::new();
    for (path, body, event) in apis {
        for slow in [false, true] {
            let response = open_api(start_upstream(slow).await, path, body.to_owned()).await;
            assert_eq!(response.status(), StatusCode::OK, "{path}");
            open_streams.push((path, slow, event, response));
        }
    }
    tokio::spawn(async {
        tokio::time::sleep(Duration::from_millis(600)).await;
        end_streams();
    });
    let started = std::time::Instant::now();
    // Read every body at once, as the server sends them.
    let bodies =
        futures_util::future::join_all(open_streams.into_iter().map(
            |(path, slow, event, response)| async move {
                (path, slow, event, body_text(response).await)
            },
        ))
        .await;
    for (path, slow, event, body) in bodies {
        assert!(body.contains(event), "{path} slow={slow}: {body}");
        assert!(!body.contains("body error"), "{path} slow={slow}: {body}");
        if slow {
            assert!(body.starts_with(": keep-alive\n\n"), "{path}: {body}");
        } else {
            assert!(body.contains("hi"), "{path}: {body}");
        }
    }
    assert!(started.elapsed() < Duration::from_secs(10));
    // A non-streaming response still finishes after the signal.
    let whole = body_text(open(start_json_upstream().await, false).await).await;
    assert!(whole.contains("\"content\":\"whole\""), "{whole}");
}
