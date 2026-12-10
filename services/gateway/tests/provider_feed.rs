//! The provider models feed: settings to V2 documents, and its route.
//!
//! `tests/api/provider-feed/settings.json` is what the chart renders, and
//! `document.json` the feed this gateway must write for it.
//! `tests/api/test_provider_feed.py` checks that document against the V2
//! schema.
use std::{path::PathBuf, sync::Arc, time::Duration};

use axum::{
    body::{Body, to_bytes},
    http::{Request, StatusCode},
};
use confidential_gateway::{
    ApiKeyVerifier, AuditEvent, AuditSink, GatewayConfig, metrics::GatewayMetrics,
    protection::ProtectionConfig, router, settings::GatewaySettings,
};
use serde_json::{Value, json};
use tower::ServiceExt;

struct Keys;
impl ApiKeyVerifier for Keys {
    fn verify_bearer(&self, _: &str) -> Option<String> {
        None
    }
}

struct Audit;
impl AuditSink for Audit {
    fn record(&self, _: AuditEvent) {}
}

fn fixture(name: &str) -> Result<Value, Box<dyn std::error::Error>> {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../tests/api/provider-feed")
        .join(name);
    Ok(serde_json::from_str(&std::fs::read_to_string(path)?)?)
}

fn settings(feed: &Value) -> Result<GatewaySettings, serde_json::Error> {
    let supported: Vec<Value> = confidential_gateway::settings::DEFAULT_SUPPORTED_PARAMETER_NAMES
        .iter()
        .map(|name| match *name {
            "min_p" => json!({"name": "min_p", "allowed": [0]}),
            "logprobs" => json!({"name": "logprobs", "allowed": [false]}),
            "top_logprobs" => json!({"name": "top_logprobs", "allowed": [0]}),
            "n" => json!({"name": "n", "allowed": [1]}),
            "best_of" => json!({"name": "best_of", "allowed": [1]}),
            other => json!({"name": other}),
        })
        .collect();
    serde_json::from_value(json!({
        "schemaVersion": 1,
        "catalogModelIds": ["example/model"],
        "inferenceModelIds": ["example/model"],
        "maximumBodyBytes": 33_554_432, "upstreamTimeoutSeconds": 1800, "bodyTimeoutSeconds": 60,
        "streamIdleTimeoutSeconds": 60, "attestationCacheSeconds": 10,
        "globalRequestConcurrency": 512, "perAddressConcurrency": 256, "inferenceConcurrency": 32,
        "inferenceQueue": 0, "queueTimeoutSeconds": 30, "perKeyConcurrency": 128,
        "attestationConcurrency": 4, "requestsPerAddressPerSecond": 256,
        "supportedParameters": supported,
        "providerFeed": feed,
    }))
}

#[test]
fn the_feed_is_the_expected_v2_document() -> Result<(), Box<dyn std::error::Error>> {
    let settings = settings(&fixture("settings.json")?)?;
    settings.validate()?;
    let document = settings.provider_feed_document().ok_or("no feed")?;
    assert_eq!(document, fixture("document.json")?);
    Ok(())
}

#[test]
fn an_invalid_feed_refuses_the_settings() -> Result<(), Box<dyn std::error::Error>> {
    let cases: [(&str, Value); 11] = [
        ("/models/0/id", json!("not-served")),
        ("/models/0/quantization", json!("fp7")),
        ("/models/0/pricingUsdPerMillionTokens/prompt", json!("0")),
        (
            "/models/0/pricingUsdPerMillionTokens/completion",
            json!("1e-7"),
        ),
        (
            "/models/0/pricingUsdPerMillionTokens/cachedPrompt",
            json!("0.0"),
        ),
        ("/models/0/maxOutputTokens", json!(2_000_000)),
        ("/models/0/datacenters/0/countryCode", json!("usa")),
        (
            "/supportedParameters/max_tokens",
            json!({"type": "integer"}),
        ),
        (
            "/supportedParameters/tools",
            json!({"type": "boolean", "max": 1}),
        ),
        (
            "/supportedParameters/top_k",
            json!({"type": "integer", "min": 1.5}),
        ),
        (
            "/supportedParameters/temperature",
            json!({"type": "range", "min": 2, "max": 0}),
        ),
    ];
    let feed = fixture("settings.json")?;
    for (pointer, value) in cases {
        let mut feed = feed.clone();
        let (parent, key) = pointer.rsplit_once('/').ok_or("pointer")?;
        feed.pointer_mut(parent)
            .and_then(Value::as_object_mut)
            .ok_or(pointer)?
            .insert(key.to_owned(), value);
        let refused = settings(&feed).map_or(true, |settings| settings.validate().is_err());
        assert!(refused, "{pointer}");
    }
    // An unknown key is a typo, not an extension.
    let mut unknown = feed;
    unknown["models"][0]["owned_by"] = json!("us");
    assert!(settings(&unknown).is_err());
    Ok(())
}

fn app(provider_feed: Option<Value>) -> axum::Router {
    router(
        GatewayConfig {
            catalog_model_ids: vec!["example/model".to_owned()],
            inference_model_ids: vec!["example/model".to_owned()],
            upstream_base_url: "http://127.0.0.1:9".to_owned(),
            maximum_body_bytes: 1_024,
            upstream_timeout: Duration::from_secs(2),
            protection: ProtectionConfig::default(),
            supported_parameters: Vec::new(),
            provider_feed,
        },
        Arc::new(Keys),
        Arc::new(Audit),
        Arc::new(GatewayMetrics::new("test")),
        reqwest::Client::new(),
    )
}

async fn get(
    app: axum::Router,
    uri: &str,
) -> Result<(StatusCode, Value), Box<dyn std::error::Error>> {
    let response = app
        .oneshot(Request::builder().uri(uri).body(Body::empty())?)
        .await?;
    let status = response.status();
    let body = to_bytes(response.into_body(), 1 << 20).await?;
    Ok((status, serde_json::from_slice(&body)?))
}

#[tokio::test]
async fn the_route_serves_the_feed_without_a_key() -> Result<(), Box<dyn std::error::Error>> {
    let document = fixture("document.json")?;
    let (status, body) = get(app(Some(document.clone())), "/v1/provider/models").await?;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body, document);
    // /v1/models keeps its OpenAI shape.
    let (status, body) = get(app(Some(document)), "/v1/models").await?;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["data"][0]["object"], "model");
    let (status, _) = get(app(None), "/v1/provider/models").await?;
    assert_eq!(status, StatusCode::NOT_FOUND);
    Ok(())
}
