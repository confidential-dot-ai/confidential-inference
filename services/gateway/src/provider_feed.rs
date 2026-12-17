//! The provider models feed: `GET /v1/provider/models`.
//!
//! A model router that resells our endpoint polls this feed to list our
//! models, their limits and their prices. The feed uses the strict "V2"
//! model document: `{"data": [document, ...]}`, where an unknown key at any
//! level rejects the whole document. So it has its own route, and
//! `/v1/models` keeps its `OpenAI` shape.
//!
//! The chart builds the models, their limits and parameters from the
//! deployment (`gateway.providerFeed` in `GATEWAY_RUNTIME_CONFIG`), and the
//! gateway checks them at startup. Their prices are the ones Confidential
//! Cloud bills (`crate::cloud_prices`), read when the feed is asked for, so
//! the feed never states a price billing does not charge. A model with no
//! price is left out. A deployment without a feed answers 404, and one whose
//! prices cannot be read answers 503, which leaves the router its last copy.

use std::{
    collections::{BTreeMap, BTreeSet, HashMap},
    sync::Arc,
};

use futures_util::future::BoxFuture;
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
    #[serde(default)]
    pub datacenters: Vec<Datacenter>,
    /// `false` hides the endpoint at the router.
    pub is_ready: bool,
}

/// A model's price in US dollars per million tokens, as decimal strings.
/// The feed states it per token.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Pricing {
    pub prompt: String,
    pub cached_prompt: String,
    pub completion: String,
}

/// The prices in effect, by model ID.
pub type Prices = HashMap<String, Pricing>;

/// Where the feed's prices come from.
pub trait PriceList: Send + Sync + 'static {
    /// The prices in effect, or `None` when none can be had.
    fn prices(&self) -> BoxFuture<'_, Option<Arc<Prices>>>;
}

/// The feed of a running gateway: the deployment's models, priced when
/// asked for.
pub struct Feed {
    models: ProviderFeed,
    enabled: BTreeSet<String>,
    prices: Arc<dyn PriceList>,
}

impl Feed {
    /// `enabled` names the parameters the deployment supports unconstrained.
    #[must_use]
    pub fn new(
        models: ProviderFeed,
        enabled: BTreeSet<String>,
        prices: Arc<dyn PriceList>,
    ) -> Self {
        Self {
            models,
            enabled,
            prices,
        }
    }

    /// The feed body, or `None` when the prices cannot be read.
    pub async fn document(&self) -> Option<Value> {
        let prices = self.prices.prices().await?;
        Some(self.models.document(&self.enabled, &prices))
    }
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

    /// The feed body: each model with a price in `prices`. `enabled` names
    /// the parameters the deployment supports unconstrained.
    #[must_use]
    pub fn document(&self, enabled: &BTreeSet<String>, prices: &Prices) -> Value {
        let data: Vec<Value> = self
            .models
            .iter()
            .filter_map(|model| self.model_document(model, enabled, prices.get(&model.id)?))
            .collect();
        json!({ "data": data })
    }

    /// `None` for a price the feed cannot state: a prompt or completion price
    /// that is not a positive decimal. A cached prompt price of zero, or one
    /// that is not a decimal, is left out, as a kind that is not billed.
    fn model_document(
        &self,
        model: &FeedModel,
        enabled: &BTreeSet<String>,
        pricing: &Pricing,
    ) -> Option<Value> {
        let positive = |value: &str| per_token(value).filter(|value| value.as_str() != "0");
        let price =
            |kind: &str, cost: String| json!({"type": kind, "unit": "token", "cost_usd": cost});
        let mut input_pricing = vec![price("prompt", positive(&pricing.prompt)?)];
        if let Some(cost) = positive(&pricing.cached_prompt) {
            input_pricing.push(price("cached_prompt", cost));
        }
        let output_pricing = vec![price("completion", positive(&pricing.completion)?)];
        let mut parameters: Map<String, Value> = self
            .supported_parameters
            .iter()
            .filter(|(name, _)| enabled.contains(*name))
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
                        "sources": {"type": "enum", "values": []}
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
        Some(document)
    }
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
