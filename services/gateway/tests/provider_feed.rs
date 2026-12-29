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
use confidential_gateway::routing_key::{RoutingKeys, RoutingPepper};
use confidential_gateway::{
    ApiKeyVerifier, AuditEvent, AuditSink, GatewayConfig,
    admin_client::{self, AdminClient},
    metrics::GatewayMetrics,
    protection::ProtectionConfig,
    provider_feed::{LiveProviderFeed, PricingFeedResponse},
    router,
    settings::GatewaySettings,
};
use serde_json::{Value, json};
use tower::ServiceExt;

struct Keys;
impl ApiKeyVerifier for Keys {
    fn verify_bearer(&self, _: &str) -> Option<String> {
        None
    }
    fn routing_keys(&self, bearer: &str) -> RoutingKeys {
        RoutingPepper::new(b"test pepper").routing_keys(bearer)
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
    app_with_live_feed(provider_feed.map(|doc| Arc::new(LiveProviderFeed::from_document(doc))))
}

fn app_with_live_feed(provider_feed: Option<Arc<LiveProviderFeed>>) -> axum::Router {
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

#[tokio::test]
async fn live_pricing_updates_feed_and_rejects_invalid_payloads()
-> Result<(), Box<dyn std::error::Error>> {
    let settings = settings(&fixture("settings.json")?)?;
    settings.validate()?;
    let live = Arc::new(settings.live_provider_feed().ok_or("no feed")?);
    let initial = live.document();
    assert_eq!(initial, fixture("document.json")?);

    // Valid Cloud-shaped pricing update for known model + unknown model (ignored).
    let update: PricingFeedResponse = serde_json::from_value(json!({
        "items": [
            {
                "id": "example/model",
                "name": "Ignored Display Name",
                "price": {
                    "currency": "USD",
                    "inputPerMillionTokens": "0.25",
                    "cachedInputPerMillionTokens": "0.006",
                    "outputPerMillionTokens": "1.05",
                    "startsOn": "2026-12-16"
                }
            },
            {
                "id": "other/not-served",
                "price": {
                    "currency": "USD",
                    "inputPerMillionTokens": "9.99",
                    "outputPerMillionTokens": "19.99"
                }
            }
        ]
    }))?;
    assert_eq!(live.apply_pricing(&update), Ok(1));

    let (status, body) = get(
        app_with_live_feed(Some(live.clone())),
        "/v1/provider/models",
    )
    .await?;
    assert_eq!(status, StatusCode::OK);
    // Only the served model appears; V2 shape and display name stay pinned.
    assert_eq!(body["data"].as_array().map(Vec::len), Some(1));
    assert_eq!(body["data"][0]["id"], "example/model");
    assert_eq!(body["data"][0]["name"], initial["data"][0]["name"]);
    assert_eq!(
        body["data"][0]["input_modalities"][0]["pricing"],
        json!([
            {"type": "prompt", "unit": "token", "cost_usd": "0.00000025"},
            {"type": "cached_prompt", "unit": "token", "cost_usd": "0.000000006"}
        ])
    );
    assert_eq!(
        body["data"][0]["output_modalities"][0]["pricing"],
        json!([
            {"type": "completion", "unit": "token", "cost_usd": "0.00000105"}
        ])
    );

    // Invalid payloads are rejected wholesale and preserve the last valid prices.
    let before_bad = live.document();
    for bad in [
        // Negative price
        json!({"items": [{"id": "example/model", "price": {"currency": "USD", "inputPerMillionTokens": "-0.1", "outputPerMillionTokens": "1.0"}}]}),
        // Zero input price
        json!({"items": [{"id": "example/model", "price": {"currency": "USD", "inputPerMillionTokens": "0", "outputPerMillionTokens": "1.0"}}]}),
        // More than 6 decimal places
        json!({"items": [{"id": "example/model", "price": {"currency": "USD", "inputPerMillionTokens": "0.1234567", "outputPerMillionTokens": "1.0"}}]}),
        // Out of range (> $1,000,000 / 1M)
        json!({"items": [{"id": "example/model", "price": {"currency": "USD", "inputPerMillionTokens": "1000000.01", "outputPerMillionTokens": "1.0"}}]}),
        // Unsupported currency
        json!({"items": [{"id": "example/model", "price": {"currency": "EUR", "inputPerMillionTokens": "0.25", "outputPerMillionTokens": "1.0"}}]}),
        // Duplicate model ID
        json!({"items": [
            {"id": "example/model", "price": {"currency": "USD", "inputPerMillionTokens": "0.25", "outputPerMillionTokens": "1.0"}},
            {"id": "example/model", "price": {"currency": "USD", "inputPerMillionTokens": "0.50", "outputPerMillionTokens": "2.0"}}
        ]}),
    ] {
        let rejected = serde_json::from_value::<PricingFeedResponse>(bad)
            .map_or(true, |parsed| live.apply_pricing(&parsed).is_err());
        assert!(rejected);
        assert_eq!(live.document(), before_bad);
    }

    // Unknown fields are ignored so Cloud can add fields without breaking gateways.
    let forward_compat: PricingFeedResponse = serde_json::from_value(json!({
        "futureField": "ignored",
        "items": [{
            "id": "example/model",
            "futureItemField": true,
            "price": {
                "currency": "USD",
                "inputPerMillionTokens": "0.25",
                "outputPerMillionTokens": "1.0",
                "futurePriceField": 1
            }
        }]
    }))?;
    assert_eq!(live.apply_pricing(&forward_compat), Ok(1));

    // Missing served model falls back to pinned deploy defaults.
    let empty: PricingFeedResponse = serde_json::from_value(json!({"items": []}))?;
    assert_eq!(live.apply_pricing(&empty), Ok(0));
    assert_eq!(live.document(), initial);
    Ok(())
}

#[test]
fn pricing_url_requires_plain_https_on_admin_origin() {
    let base = |endpoint: &str, pricing_url: &str| admin_client::Config {
        endpoint: endpoint.into(),
        token: "a".repeat(40),
        pricing_url: Some(pricing_url.into()),
        tls_ca_pem: None,
        connect_address: None,
        models: std::collections::BTreeMap::new(),
    };
    let endpoint = "https://admin.example.com/api/usage/ingest";
    assert!(
        AdminClient::new(&base(
            endpoint,
            "https://admin.example.com/api/gateway/pricing"
        ))
        .is_ok()
    );
    assert!(
        AdminClient::new(&base(
            endpoint,
            "https://admin.example.com:443/api/gateway/pricing"
        ))
        .is_ok()
    );
    assert!(
        AdminClient::new(&base(
            "https://admin.example.com:8443/api/usage/ingest",
            "https://admin.example.com:8443/api/gateway/pricing"
        ))
        .is_ok()
    );
    // Reject non-https, credentials, queries, and any host or port mismatch.
    for invalid in [
        "http://admin.example.com/api/gateway/pricing",
        "https://user:pass@admin.example.com/api/gateway/pricing",
        "https://admin.example.com/api/gateway/pricing?x=1",
        "https://other.example.com/api/gateway/pricing",
        "https://sub.admin.example.com/api/gateway/pricing",
        "https://admin.example.com:8443/api/gateway/pricing",
    ] {
        assert!(
            AdminClient::new(&base(endpoint, invalid)).is_err(),
            "accepted invalid pricing URL: {invalid}"
        );
    }
    assert!(
        AdminClient::new(&base(
            "https://admin.example.com:8443/api/usage/ingest",
            "https://admin.example.com/api/gateway/pricing"
        ))
        .is_err()
    );
}
