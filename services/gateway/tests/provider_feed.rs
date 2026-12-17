//! The provider models feed: settings to V2 documents, and its route.
//!
//! `tests/api/provider-feed/settings.json` is what the chart renders, and
//! `document.json` the feed this gateway must write for it at [`PRICES`].
//! `tests/api/test_provider_feed.py` checks that document against the V2
//! schema.
use std::{collections::HashMap, path::PathBuf, sync::Arc, time::Duration};

use axum::{
    body::{Body, to_bytes},
    http::{Request, StatusCode},
};
use confidential_gateway::{
    ApiKeyVerifier, AuditEvent, AuditSink, GatewayConfig,
    metrics::GatewayMetrics,
    protection::ProtectionConfig,
    provider_feed::{Feed, PriceList, Prices, Pricing},
    router,
    settings::GatewaySettings,
};
use futures_util::future::BoxFuture;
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

/// The prices `document.json` states, per million tokens.
const PRICES: (&str, &str, &str) = ("0.14", "0.07", "0.28");

/// A fixed price list; `None` gives no prices.
struct Fixed(Option<Arc<Prices>>);
impl PriceList for Fixed {
    fn prices(&self) -> BoxFuture<'_, Option<Arc<Prices>>> {
        Box::pin(std::future::ready(self.0.clone()))
    }
}

fn priced(models: &[(&str, (&str, &str, &str))]) -> Arc<dyn PriceList> {
    let prices: Prices = models
        .iter()
        .map(|(id, (prompt, cached_prompt, completion))| {
            let pricing = Pricing {
                prompt: (*prompt).to_owned(),
                cached_prompt: (*cached_prompt).to_owned(),
                completion: (*completion).to_owned(),
            };
            ((*id).to_owned(), pricing)
        })
        .collect::<HashMap<_, _>>();
    Arc::new(Fixed(Some(Arc::new(prices))))
}

fn feed(prices: Arc<dyn PriceList>) -> Result<Feed, Box<dyn std::error::Error>> {
    let settings = settings(&fixture("settings.json")?)?;
    settings.validate()?;
    Ok(settings.provider_feed(prices).ok_or("no feed")?)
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

#[tokio::test]
async fn the_feed_is_the_expected_v2_document() -> Result<(), Box<dyn std::error::Error>> {
    let feed = feed(priced(&[("example/model", PRICES)]))?;
    assert_eq!(feed.document().await, Some(fixture("document.json")?));
    Ok(())
}

#[tokio::test]
async fn the_feed_states_only_the_prices_billed() -> Result<(), Box<dyn std::error::Error>> {
    let expected = fixture("document.json")?;
    let pricing = |document: &Value| {
        (
            document["data"][0]["input_modalities"][0]["pricing"].clone(),
            document["data"][0]["output_modalities"][0]["pricing"].clone(),
        )
    };
    // A changed price shows as it is billed.
    let document = feed(priced(&[("example/model", ("0.30", "0.003", "1.20"))]))?
        .document()
        .await
        .ok_or("no document")?;
    assert_eq!(
        pricing(&document),
        (
            json!([
                {"type": "prompt", "unit": "token", "cost_usd": "0.0000003"},
                {"type": "cached_prompt", "unit": "token", "cost_usd": "0.000000003"},
            ]),
            json!([{"type": "completion", "unit": "token", "cost_usd": "0.0000012"}]),
        )
    );
    // A cached prompt that is not billed is left out, not stated at zero.
    let document = feed(priced(&[("example/model", ("0.14", "0.00", "0.28"))]))?
        .document()
        .await
        .ok_or("no document")?;
    let mut uncached = pricing(&expected);
    uncached.0 = json!([uncached.0[0]]);
    assert_eq!(pricing(&document), uncached);
    // A model with no price, or a prompt or completion it cannot state, is
    // not listed.
    for prices in [
        priced(&[("other/model", PRICES)]),
        priced(&[("example/model", ("0", "0.07", "0.28"))]),
        priced(&[("example/model", ("0.14", "0.07", "1e-7"))]),
    ] {
        assert_eq!(feed(prices)?.document().await, Some(json!({"data": []})));
    }
    // No prices: no feed.
    assert_eq!(feed(Arc::new(Fixed(None)))?.document().await, None);
    Ok(())
}

#[test]
fn an_invalid_feed_refuses_the_settings() -> Result<(), Box<dyn std::error::Error>> {
    let cases: [(&str, Value); 8] = [
        ("/models/0/id", json!("not-served")),
        ("/models/0/quantization", json!("fp7")),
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
    // An unknown key is a typo, not an extension. Prices are no longer set
    // in the deployment.
    for key in ["owned_by", "pricingUsdPerMillionTokens"] {
        let mut unknown = feed.clone();
        unknown["models"][0][key] = json!({"prompt": "0.14", "completion": "0.28"});
        assert!(settings(&unknown).is_err(), "{key}");
    }
    Ok(())
}

fn app(provider_feed: Option<Feed>) -> axum::Router {
    router(
        GatewayConfig {
            catalog_model_ids: vec!["example/model".to_owned()],
            inference_model_ids: vec!["example/model".to_owned()],
            upstream_base_url: "http://127.0.0.1:9".to_owned(),
            maximum_body_bytes: 1_024,
            upstream_timeout: Duration::from_secs(2),
            protection: ProtectionConfig::default(),
            supported_parameters: Vec::new(),
            provider_feed: provider_feed.map(Arc::new),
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
    let served = || feed(priced(&[("example/model", PRICES)]));
    let (status, body) = get(app(Some(served()?)), "/v1/provider/models").await?;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body, fixture("document.json")?);
    // /v1/models keeps its OpenAI shape.
    let (status, body) = get(app(Some(served()?)), "/v1/models").await?;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["data"][0]["object"], "model");
    let (status, _) = get(app(None), "/v1/provider/models").await?;
    assert_eq!(status, StatusCode::NOT_FOUND);
    // Without prices the router keeps its last copy.
    let unpriced = feed(Arc::new(Fixed(None)))?;
    let (status, body) = get(app(Some(unpriced)), "/v1/provider/models").await?;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(body["error"]["code"], "prices_unavailable");
    Ok(())
}
