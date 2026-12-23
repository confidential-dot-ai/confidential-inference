//! The provider models feed: `GET /v1/provider/models`.
//!
//! A model router that resells our endpoint polls this feed to list our
//! models, their limits and their prices. The feed uses the strict "V2"
//! model document: `{"data": [document, ...]}`, where an unknown key at any
//! level rejects the whole document. So it has its own route, and
//! `/v1/models` keeps its `OpenAI` shape.
//!
//! The chart builds the feed from the deployment (`gateway.providerFeed` in
//! `GATEWAY_RUNTIME_CONFIG`). The gateway checks it at startup and writes
//! the documents once. A deployment without a feed answers 404.

use std::{
    collections::{BTreeMap, BTreeSet},
    sync::RwLock,
};

use serde::Deserialize;
use serde_json::{Map, Number, Value, json};

/// The V2 document version this gateway writes.
pub const SCHEMA_VERSION: &str = "2.4";

/// The deployment's feed.
#[derive(Clone, Debug, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ProviderFeed {
    pub models: Vec<FeedModel>,
    /// The generation parameters of every model, as V2 capability
    /// descriptors. The gateway keeps only the ones enabled by the deployment's
    /// `supportedParameters`, and writes `max_tokens` itself.
    #[serde(default)]
    pub supported_parameters: BTreeMap<String, ParameterDescriptor>,
}

/// One served model in the feed.
#[derive(Clone, Debug, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct FeedModel {
    /// The exact `model` value a client sends: a catalog model ID.
    pub id: String,
    pub name: String,
    /// The Hugging Face repository of the weights. The router matches a new
    /// entry by it.
    #[serde(default)]
    pub hugging_face_id: Option<String>,
    #[serde(default)]
    pub quantization: Option<Quantization>,
    /// Prompt plus output tokens. It must fit the smallest request body
    /// limit on the path (`docs/request-body-limit.md`).
    pub max_context_tokens: u64,
    pub max_output_tokens: u64,
    pub pricing_usd_per_million_tokens: Pricing,
    #[serde(default)]
    pub datacenters: Vec<Datacenter>,
    /// Allowed inline image input sources for this model (for example `["base64"]`).
    /// Empty (the default) keeps the model text-only.
    #[serde(default)]
    pub image_sources: Vec<ImageSource>,
    /// `false` hides the endpoint at the router.
    pub is_ready: bool,
}

/// Supported image input source kinds in the `OpenRouter` V2 provider feed.
/// Remote URLs are intentionally excluded to match the engine's inline-only
/// media hardening (`harden_media.py`).
#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum ImageSource {
    Base64,
}

impl ImageSource {
    const fn name(self) -> &'static str {
        match self {
            Self::Base64 => "base64",
        }
    }
}

/// Prices in US dollars per million tokens, as decimal strings. The feed
/// states them per token.
#[derive(Clone, Debug, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Pricing {
    pub prompt: String,
    #[serde(default)]
    pub cached_prompt: Option<String>,
    pub completion: String,
    #[serde(default)]
    pub internal_reasoning: Option<String>,
}

#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum Quantization {
    Int4,
    Int8,
    Fp4,
    Mxfp4,
    Nvfp4,
    Fp6,
    Fp8,
    Mxfp8,
    Fp16,
    Bf16,
    Fp32,
}

impl Quantization {
    const fn name(self) -> &'static str {
        match self {
            Self::Int4 => "int4",
            Self::Int8 => "int8",
            Self::Fp4 => "fp4",
            Self::Mxfp4 => "mxfp4",
            Self::Nvfp4 => "nvfp4",
            Self::Fp6 => "fp6",
            Self::Fp8 => "fp8",
            Self::Mxfp8 => "mxfp8",
            Self::Fp16 => "fp16",
            Self::Bf16 => "bf16",
            Self::Fp32 => "fp32",
        }
    }
}

#[derive(Clone, Debug, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Datacenter {
    /// ISO 3166-1 alpha-2.
    pub country_code: String,
    #[serde(default)]
    pub region: Option<String>,
}

#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum DescriptorType {
    Range,
    Integer,
    Boolean,
    Enum,
    Array,
}

/// A V2 capability descriptor, without the nested kinds. The bounds keep
/// their JSON number, so an integer bound stays an integer.
#[derive(Clone, Debug, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ParameterDescriptor {
    #[serde(rename = "type")]
    pub kind: DescriptorType,
    #[serde(default)]
    pub min: Option<Number>,
    #[serde(default)]
    pub max: Option<Number>,
    #[serde(default)]
    pub values: Option<Vec<Value>>,
    #[serde(default)]
    pub max_items: Option<u32>,
}

impl ParameterDescriptor {
    fn is_valid(&self) -> bool {
        let bounds = [&self.min, &self.max];
        let has_bounds = bounds.iter().any(|bound| bound.is_some());
        let integers = bounds
            .iter()
            .copied()
            .flatten()
            .all(|bound| bound.is_i64() || bound.is_u64());
        let ordered = match (&self.min, &self.max) {
            (Some(min), Some(max)) => min.as_f64() <= max.as_f64(),
            _ => true,
        };
        let values_valid = self.values.as_ref().is_none_or(|values| {
            !values.is_empty()
                && values.len() <= 64
                && values
                    .iter()
                    .all(|value| matches!(value, Value::String(_) | Value::Number(_)))
        });
        ordered
            && values_valid
            && match self.kind {
                DescriptorType::Range => self.values.is_none() && self.max_items.is_none(),
                DescriptorType::Integer => {
                    integers && self.values.is_none() && self.max_items.is_none()
                }
                DescriptorType::Boolean => {
                    !has_bounds && self.values.is_none() && self.max_items.is_none()
                }
                DescriptorType::Enum => {
                    !has_bounds && self.values.is_some() && self.max_items.is_none()
                }
                DescriptorType::Array => {
                    !has_bounds && self.values.is_none() && self.max_items.is_none_or(|n| n >= 1)
                }
            }
    }

    fn document(&self) -> Value {
        let mut fields = Map::new();
        let kind = match self.kind {
            DescriptorType::Range => "range",
            DescriptorType::Integer => "integer",
            DescriptorType::Boolean => "boolean",
            DescriptorType::Enum => "enum",
            DescriptorType::Array => "array",
        };
        fields.insert("type".into(), kind.into());
        if let Some(min) = &self.min {
            fields.insert("min".into(), Value::Number(min.clone()));
        }
        if let Some(max) = &self.max {
            fields.insert("max".into(), Value::Number(max.clone()));
        }
        if let Some(values) = &self.values {
            fields.insert("values".into(), Value::Array(values.clone()));
        }
        if let Some(max_items) = self.max_items {
            fields.insert("max_items".into(), max_items.into());
        }
        Value::Object(fields)
    }
}

impl ProviderFeed {
    /// Check the feed against the served models.
    ///
    /// # Errors
    ///
    /// Returns the first problem found.
    pub fn validate(&self, catalog_model_ids: &[String]) -> Result<(), String> {
        let mut ids = BTreeSet::new();
        if self.models.is_empty() || self.models.len() > 64 {
            return Err("providerFeed.models must list 1 to 64 models".into());
        }
        for model in &self.models {
            let id = &model.id;
            if !catalog_model_ids.contains(id) {
                return Err(format!("providerFeed: {id} is not a served model"));
            }
            if !ids.insert(id) {
                return Err(format!("providerFeed: {id} is listed twice"));
            }
            let text = |value: &str| {
                !value.is_empty() && value.len() <= 256 && !value.chars().any(char::is_control)
            };
            if !text(&model.name)
                || model
                    .hugging_face_id
                    .as_deref()
                    .is_some_and(|value| !text(value))
            {
                return Err(format!(
                    "providerFeed: {id} has an invalid name or huggingFaceId"
                ));
            }
            if model.max_context_tokens == 0
                || model.max_output_tokens == 0
                || model.max_output_tokens > model.max_context_tokens
                || model.max_context_tokens > 1 << 53
            {
                return Err(format!(
                    "providerFeed: {id} needs 1 <= maxOutputTokens <= maxContextTokens"
                ));
            }
            let pricing = &model.pricing_usd_per_million_tokens;
            for (name, price, paid) in [
                ("prompt", Some(&pricing.prompt), true),
                ("completion", Some(&pricing.completion), true),
                ("cachedPrompt", pricing.cached_prompt.as_ref(), false),
                (
                    "internalReasoning",
                    pricing.internal_reasoning.as_ref(),
                    false,
                ),
            ] {
                let Some(price) = price else { continue };
                // Unbilled kinds stay out of the feed rather than at zero.
                match per_token(price) {
                    Some(value) if !value.chars().all(|c| c == '0' || c == '.') => {}
                    Some(_) if !paid => {
                        return Err(format!(
                            "providerFeed: {id} {name} is zero; leave it out instead"
                        ));
                    }
                    _ => {
                        return Err(format!(
                            "providerFeed: {id} {name} must be a positive decimal string"
                        ));
                    }
                }
            }
            if model.datacenters.len() > 32
                || !model.datacenters.iter().all(|datacenter| {
                    datacenter.country_code.len() == 2
                        && datacenter
                            .country_code
                            .bytes()
                            .all(|b| b.is_ascii_uppercase())
                        && datacenter.region.as_deref().is_none_or(text)
                })
            {
                return Err(format!("providerFeed: {id} has an invalid datacenter"));
            }
        }
        if self.supported_parameters.len() > 64
            || self.supported_parameters.contains_key("max_tokens")
            || !self.supported_parameters.iter().all(|(name, descriptor)| {
                !name.is_empty()
                    && name.len() <= 64
                    && name
                        .bytes()
                        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
                    && descriptor.is_valid()
            })
        {
            return Err("providerFeed.supportedParameters is invalid (max_tokens is written by the gateway)".into());
        }
        Ok(())
    }

    /// The feed body. `enabled` names the parameters the deployment supports
    /// unconstrained.
    #[must_use]
    pub fn document(&self, enabled: &BTreeSet<&str>) -> Value {
        let data: Vec<Value> = self
            .models
            .iter()
            .map(|model| self.model_document(model, enabled))
            .collect();
        json!({ "data": data })
    }

    fn model_document(&self, model: &FeedModel, enabled: &BTreeSet<&str>) -> Value {
        let pricing = &model.pricing_usd_per_million_tokens;
        let price = |kind: &str, value: &String| json!({"type": kind, "unit": "token", "cost_usd": per_token(value).unwrap_or_default()});
        let mut input_pricing = vec![price("prompt", &pricing.prompt)];
        if let Some(value) = &pricing.cached_prompt {
            input_pricing.push(price("cached_prompt", value));
        }
        let mut output_pricing = vec![price("completion", &pricing.completion)];
        if let Some(value) = &pricing.internal_reasoning {
            output_pricing.push(price("internal_reasoning", value));
        }
        let mut parameters: Map<String, Value> = self
            .supported_parameters
            .iter()
            .filter(|(name, _)| enabled.contains(name.as_str()))
            .map(|(name, descriptor)| (name.clone(), descriptor.document()))
            .collect();
        parameters.insert(
            "max_tokens".into(),
            json!({"type": "integer", "min": 1, "max": model.max_output_tokens, "unit": "token"}),
        );
        let mut document = json!({
            "schema_version": SCHEMA_VERSION,
            "id": model.id,
            "name": model.name,
            "quantization": model.quantization.map(Quantization::name),
            "input_modalities": [
                {
                    "type": "text",
                    "supported_inputs": {
                        "max_context_length": {"value": model.max_context_tokens, "unit": "token"}
                    },
                    "pricing": input_pricing,
                },
                {
                    "type": "image",
                    "supported_inputs": {
                        "sources": {
                            "type": "enum",
                            "values": model
                                .image_sources
                                .iter()
                                .map(|source| source.name())
                                .collect::<Vec<_>>()
                        }
                    }
                }
            ],
            "output_modalities": [{
                "type": "text",
                "max_length": {"value": model.max_output_tokens, "unit": "token"},
                "streaming": true,
                "supported_parameters": parameters,
                "pricing": output_pricing,
            }],
            "is_ready": model.is_ready,
        });
        if let Some(id) = &model.hugging_face_id {
            document["hugging_face_id"] = id.as_str().into();
        }
        if !model.datacenters.is_empty() {
            document["datacenters"] = model
                .datacenters
                .iter()
                .map(|datacenter| {
                    let mut entry = json!({"country_code": datacenter.country_code});
                    if let Some(region) = &datacenter.region {
                        entry["region"] = region.as_str().into();
                    }
                    entry
                })
                .collect();
        }
        document
    }
}

/// Maximum number of model entries accepted from `GATEWAY_PRICING_URL`.
const MAX_PRICING_ITEMS: usize = 256;
/// Sanity ceiling: $1,000,000 per million tokens ($1/token).
const MAX_PRICE_USD_PER_MILLION: u64 = 1_000_000;

/// Cloud-compatible response shape for `GATEWAY_PRICING_URL`
/// (`GET /v1/inference-models` / `GET /api/gateway/pricing`).
#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct PricingFeedResponse {
    pub items: Vec<PricingFeedItem>,
}

/// Rollout state for one model on a deployment.
#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum ModelRolloutState {
    Canary,
    Active,
    Draining,
}

/// One model pricing / catalog entry from `GATEWAY_PRICING_URL` or Cloud
/// `GET /v1/inference-endpoints/{id}/catalog` (or legacy `/api/gateway/pricing`).
#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct PricingFeedItem {
    /// Optional deployment ID when the endpoint feed lists one entry per
    /// deployment (allowing the same public model `id` to appear in two
    /// deployments during an engine ramp).
    #[serde(default)]
    pub deployment_id: Option<String>,
    pub id: String,
    /// Optional backend `--served-model-name` targeted in `sglang-router`
    /// (defaults to `id` when omitted).
    #[serde(default)]
    pub backend_model: Option<String>,
    #[serde(default)]
    pub name: Option<String>,
    pub price: TokenPrice,
    #[serde(default)]
    pub next_price: Option<TokenPrice>,
    #[serde(default)]
    pub state: Option<ModelRolloutState>,
    /// Traffic weight (`0..=100`) for weighted splitting across healthy
    /// deployments serving the same public model or alias. Defaults to `100`.
    #[serde(default)]
    pub traffic_percent: Option<u8>,
    #[serde(default)]
    pub aliases: Vec<String>,
}

/// Per-million-token USD prices, matching Confidential Cloud's `TokenPrice`.
#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct TokenPrice {
    pub currency: String,
    pub input_per_million_tokens: String,
    #[serde(default)]
    pub cached_input_per_million_tokens: Option<String>,
    pub output_per_million_tokens: String,
    #[serde(default)]
    pub starts_on: Option<String>,
}

/// Live-updatable provider models feed.
///
/// The served model list, V2 schema, capabilities, limits, and fallback prices
/// stay pinned from deploy settings; only per-model prices may be refreshed
/// from `GATEWAY_PRICING_URL`.
pub struct LiveProviderFeed {
    base_feed: Option<ProviderFeed>,
    enabled_parameters: BTreeSet<String>,
    current_feed: RwLock<Option<ProviderFeed>>,
    current_document: RwLock<Value>,
}

impl LiveProviderFeed {
    /// Build a live feed from validated deploy settings.
    #[must_use]
    pub fn new(base_feed: ProviderFeed, enabled_parameters: BTreeSet<String>) -> Self {
        let enabled_refs: BTreeSet<&str> = enabled_parameters.iter().map(String::as_str).collect();
        let initial = base_feed.document(&enabled_refs);
        Self {
            current_feed: RwLock::new(Some(base_feed.clone())),
            base_feed: Some(base_feed),
            enabled_parameters,
            current_document: RwLock::new(initial),
        }
    }

    /// Wrap a pre-rendered document (used by route tests).
    #[must_use]
    pub fn from_document(document: Value) -> Self {
        Self {
            base_feed: None,
            enabled_parameters: BTreeSet::new(),
            current_feed: RwLock::new(None),
            current_document: RwLock::new(document),
        }
    }

    /// Return the current rendered V2 `GET /v1/provider/models` JSON body.
    #[must_use]
    pub fn document(&self) -> Value {
        self.current_document
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    /// Return true when `model_id` is configured to accept inline base64 images.
    #[must_use]
    pub fn allows_inline_images(&self, model_id: &str) -> bool {
        self.base_feed.as_ref().is_some_and(|feed| {
            feed.models.iter().any(|model| {
                model.id == model_id && model.image_sources.contains(&ImageSource::Base64)
            })
        })
    }

    /// Validate a pricing payload wholesale and atomically update the rendered
    /// `/v1/provider/models` document for known served models.
    ///
    /// Unknown model IDs in `response` are ignored. Served models missing from
    /// `response` retain their pinned default prices. Any validation error
    /// rejects the entire payload and leaves the current document untouched.
    ///
    /// # Errors
    ///
    /// Returns a short static reason code if validation fails.
    pub fn apply_pricing(&self, response: &PricingFeedResponse) -> Result<usize, &'static str> {
        let Some(base_feed) = &self.base_feed else {
            return Ok(0);
        };
        if response.items.len() > MAX_PRICING_ITEMS {
            return Err("too_many_items");
        }
        let mut overrides: BTreeMap<&str, (&str, Option<&str>, &str)> = BTreeMap::new();
        let mut seen_deployments: BTreeSet<&str> = BTreeSet::new();
        for item in &response.items {
            if item.id.is_empty() || item.id.len() > 256 || item.id.chars().any(char::is_control) {
                return Err("invalid_model_id");
            }
            if let Some(dep_id) = item.deployment_id.as_deref() {
                if dep_id.is_empty() || dep_id.len() > 256 || dep_id.chars().any(char::is_control) {
                    return Err("invalid_deployment_id");
                }
                if !seen_deployments.insert(dep_id) {
                    return Err("duplicate_deployment_id");
                }
            }
            let (input, cached_input, output) = validate_token_price(&item.price)?;
            if let Some(next) = &item.next_price {
                validate_token_price(next)?;
            }
            if let Some(prev) = overrides.insert(item.id.as_str(), (input, cached_input, output)) {
                // Multi-deployment endpoint feeds may list the same model ID
                // across two deployments (e.g. old vs new engine image).
                if item.deployment_id.is_none() {
                    return Err("duplicate_model_id");
                }
                if prev != (input, cached_input, output) {
                    return Err("conflicting_model_price");
                }
            }
        }

        let mut updated = base_feed.clone();
        let mut matched = 0usize;
        for model in &mut updated.models {
            if let Some(&(input, cached_input, output)) = overrides.get(model.id.as_str()) {
                model.pricing_usd_per_million_tokens.prompt = input.to_owned();
                model.pricing_usd_per_million_tokens.cached_prompt =
                    cached_input.map(str::to_owned);
                model.pricing_usd_per_million_tokens.completion = output.to_owned();
                matched += 1;
            }
        }

        let enabled_refs: BTreeSet<&str> =
            self.enabled_parameters.iter().map(String::as_str).collect();
        let next_document = updated.document(&enabled_refs);
        *self
            .current_feed
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(updated);
        *self
            .current_document
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = next_document;
        Ok(matched)
    }

    /// Update each model's `is_ready` flag in the rendered `/v1/provider/models`
    /// document based on the live intersection of `SGLang` health and rollout state.
    pub fn apply_readiness(&self, ready_model_ids: &BTreeSet<String>) {
        let mut feed_guard = self
            .current_feed
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let Some(feed) = feed_guard.as_mut() else {
            return;
        };
        for model in &mut feed.models {
            model.is_ready = ready_model_ids.contains(&model.id);
        }
        let enabled_refs: BTreeSet<&str> =
            self.enabled_parameters.iter().map(String::as_str).collect();
        let next_document = feed.document(&enabled_refs);
        *self
            .current_document
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = next_document;
    }
}

fn validate_token_price(price: &TokenPrice) -> Result<(&str, Option<&str>, &str), &'static str> {
    if price.currency != "USD" {
        return Err("unsupported_currency");
    }
    validate_live_price(&price.input_per_million_tokens, true)?;
    validate_live_price(&price.output_per_million_tokens, true)?;
    let cached = match price.cached_input_per_million_tokens.as_deref() {
        None => None,
        Some(value) => {
            let is_zero = validate_live_price(value, false)?;
            if is_zero { None } else { Some(value) }
        }
    };
    Ok((
        price.input_per_million_tokens.as_str(),
        cached,
        price.output_per_million_tokens.as_str(),
    ))
}

/// Validate a live USD-per-million-tokens decimal string: plain non-negative
/// decimal (`^\d+(\.\d{1,6})?$`), at most `MAX_PRICE_USD_PER_MILLION`.
/// Returns `Ok(true)` when the parsed value is zero.
fn validate_live_price(value: &str, require_positive: bool) -> Result<bool, &'static str> {
    let Some(scaled) = per_token(value) else {
        return Err("invalid_price");
    };
    let (whole, fraction) = value.split_once('.').unwrap_or((value, ""));
    if fraction.len() > 6 {
        return Err("invalid_price");
    }
    let whole_num: u64 = whole.parse().map_err(|_| "invalid_price")?;
    let fraction_nonzero = fraction.bytes().any(|b| b != b'0');
    if whole_num > MAX_PRICE_USD_PER_MILLION
        || (whole_num == MAX_PRICE_USD_PER_MILLION && fraction_nonzero)
    {
        return Err("price_out_of_range");
    }
    let is_zero = scaled.chars().all(|c| c == '0' || c == '.');
    if require_positive && is_zero {
        return Err("invalid_price");
    }
    Ok(is_zero)
}

/// A price per million tokens as a price per token: the same decimal
/// string with the point six places to the left. `None` when `value` is not
/// a plain decimal (`^\d+(\.\d+)?$`, at most 12 places).
#[must_use]
pub fn per_token(value: &str) -> Option<String> {
    let (whole, fraction) = value.split_once('.').unwrap_or((value, ""));
    let digits = |part: &str| part.bytes().all(|b| b.is_ascii_digit());
    if whole.is_empty()
        || whole.len() > 12
        || !digits(whole)
        || !digits(fraction)
        || fraction.len() > 12
        || (value.contains('.') && fraction.is_empty())
    {
        return None;
    }
    let all = format!("{whole:0>7}{fraction}");
    let point = all.len() - 6 - fraction.len();
    let (whole, fraction) = all.split_at(point);
    let whole = whole.trim_start_matches('0');
    let fraction = fraction.trim_end_matches('0');
    let whole = if whole.is_empty() { "0" } else { whole };
    Some(if fraction.is_empty() {
        whole.to_owned()
    } else {
        format!("{whole}.{fraction}")
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prices_move_six_places() {
        for (per_million, per_token_value) in [
            ("0.14", "0.00000014"),
            ("0.28", "0.00000028"),
            ("2", "0.000002"),
            ("15.5", "0.0000155"),
            ("1000000", "1"),
            ("1234567.89", "1.23456789"),
            ("0", "0"),
            ("0.000001", "0.000000000001"),
        ] {
            assert_eq!(
                per_token(per_million).as_deref(),
                Some(per_token_value),
                "{per_million}"
            );
        }
        for bad in [
            "",
            ".5",
            "1.",
            "-1",
            "1e-6",
            "0x10",
            " 1",
            "1.0000000000001",
            "1,5",
        ] {
            assert_eq!(per_token(bad), None, "{bad}");
        }
    }
}
