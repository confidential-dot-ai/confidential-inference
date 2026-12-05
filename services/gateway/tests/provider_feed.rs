//! The provider models feed: settings to V2 documents, and its route.
use std::{sync::Arc, time::Duration};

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

fn settings(feed: &Value) -> Result<GatewaySettings, serde_json::Error> {
    serde_json::from_value(json!({
        "schemaVersion": 1,
        "catalogModelIds": ["deepseek-ai/DeepSeek-V4.1-Flash"],
        "inferenceModelIds": ["deepseek-ai/DeepSeek-V4.1-Flash"],
        "maximumBodyBytes": 33_554_432, "upstreamTimeoutSeconds": 1800, "bodyTimeoutSeconds": 60,
        "streamIdleTimeoutSeconds": 60, "attestationCacheSeconds": 10,
        "globalRequestConcurrency": 512, "perAddressConcurrency": 256, "inferenceConcurrency": 32,
        "inferenceQueue": 0, "queueTimeoutSeconds": 30, "perKeyConcurrency": 128,
        "attestationConcurrency": 4, "requestsPerAddressPerSecond": 256,
        "unsupportedParameters": [{"name": "min_p", "allowed": [0]}],
        "providerFeed": feed,
    }))
}

fn feed() -> Value {
    json!({
        "models": [{
            "id": "deepseek-ai/DeepSeek-V4.1-Flash",
            "name": "DeepSeek V4.1 Flash",
            "huggingFaceId": "deepseek-ai/DeepSeek-V4.1-Flash-1017",
            "quantization": "fp8",
            "maxContextTokens": 1_048_576,
            "maxOutputTokens": 65_536,
            "pricingUsdPerMillionTokens": {"prompt": "0.14", "cachedPrompt": "0.07", "completion": "0.28"},
            "datacenters": [{"countryCode": "US"}],
            "isReady": true,
        }],
        "supportedParameters": {
            "temperature": {"type": "range", "min": 0, "max": 2},
            "min_p": {"type": "range", "min": 0, "max": 1},
            "stop": {"type": "array", "maxItems": 16},
            "tools": {"type": "boolean"},
        },
    })
}

#[test]
fn the_feed_is_a_strict_v2_document() -> Result<(), Box<dyn std::error::Error>> {
    let settings = settings(&feed())?;
    settings.validate()?;
    let document = settings.provider_feed_document().ok_or("no feed")?;
    assert_eq!(
        document,
        json!({"data": [{
            "schema_version": "2.4",
            "id": "deepseek-ai/DeepSeek-V4.1-Flash",
            "hugging_face_id": "deepseek-ai/DeepSeek-V4.1-Flash-1017",
            "name": "DeepSeek V4.1 Flash",
            "quantization": "fp8",
            "input_modalities": [{
                "type": "text",
                "supported_inputs": {"max_context_length": {"value": 1_048_576, "unit": "token"}},
                "pricing": [
                    {"type": "prompt", "unit": "token", "cost_usd": "0.00000014"},
                    {"type": "cached_prompt", "unit": "token", "cost_usd": "0.00000007"},
                ],
            }],
            "output_modalities": [{
                "type": "text",
                "max_length": {"value": 65_536, "unit": "token"},
                "streaming": true,
                // min_p is refused by the deployment, so it is left out.
                "supported_parameters": {
                    "temperature": {"type": "range", "min": 0.0, "max": 2.0},
                    "stop": {"type": "array", "max_items": 16},
                    "tools": {"type": "boolean"},
                    "max_tokens": {"type": "integer", "min": 1, "max": 65_536, "unit": "token"},
                },
                "pricing": [{"type": "completion", "unit": "token", "cost_usd": "0.00000028"}],
            }],
            "is_ready": true,
            "datacenters": [{"country_code": "US"}],
        }]})
    );
    Ok(())
}

#[test]
fn an_invalid_feed_refuses_the_settings() -> Result<(), Box<dyn std::error::Error>> {
    let cases: [(&str, Value); 9] = [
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
    ];
    for (pointer, value) in cases {
        let mut feed = feed();
        let (parent, key) = pointer.rsplit_once('/').ok_or("pointer")?;
        feed.pointer_mut(parent)
            .and_then(Value::as_object_mut)
            .ok_or(pointer)?
            .insert(key.to_owned(), value);
        let refused = settings(&feed).map_or(true, |settings| settings.validate().is_err());
        assert!(refused, "{pointer}");
    }
    // An unknown key is a typo, not an extension.
    let mut feed = feed();
    feed["models"][0]["owned_by"] = json!("us");
    assert!(settings(&feed).is_err());
    Ok(())
}

fn app(provider_feed: Option<Value>) -> axum::Router {
    router(
        GatewayConfig {
            catalog_model_ids: vec!["deepseek-ai/DeepSeek-V4.1-Flash".to_owned()],
            inference_model_ids: vec!["deepseek-ai/DeepSeek-V4.1-Flash".to_owned()],
            upstream_base_url: "http://127.0.0.1:9".to_owned(),
            maximum_body_bytes: 1_024,
            upstream_timeout: Duration::from_secs(2),
            protection: ProtectionConfig::default(),
            unsupported_parameters: Vec::new(),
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
    let document = settings(&feed())?
        .provider_feed_document()
        .ok_or("no feed")?;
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
