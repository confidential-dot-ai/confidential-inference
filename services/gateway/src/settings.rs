//! Gateway settings from the chart, in `GATEWAY_RUNTIME_CONFIG`. They are
//! environment, so the exact allowlist pins them and a change rolls the pods.

use serde::Deserialize;
use serde_json::{Value, json};

/// A request parameter the served model supports (the recipe's
/// `behavior.supportedParameters`). The gateway refuses any non-null top-level
/// upstream request parameter not in this allowlist, and when `allowed` is
/// non-empty, refuses any value not in `allowed`.
#[derive(Clone, Debug, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SupportedParameter {
    pub name: String,
    /// Optional list of accepted values, such as `[1]` for `n` or `[false]`
    /// for `logprobs`. Empty means any value is accepted. Numbers compare by
    /// value, so `1` also accepts `1.0`.
    #[serde(default)]
    pub allowed: Vec<Value>,
}

/// Safe default upstream request parameter allowlist used when
/// `supportedParameters` is omitted (fail-closed; never includes
/// `chat_template` or arbitrary engine extensions).
pub const DEFAULT_SUPPORTED_PARAMETER_NAMES: &[&str] = &[
    "best_of",
    "chat_template_kwargs",
    "echo",
    "frequency_penalty",
    "logit_bias",
    "logprobs",
    "max_completion_tokens",
    "max_tokens",
    "messages",
    "min_p",
    "modalities",
    "model",
    "n",
    "parallel_tool_calls",
    "presence_penalty",
    "prompt",
    "reasoning_effort",
    "repetition_penalty",
    "response_format",
    "seed",
    "service_tier",
    "stop",
    "stream",
    "stream_options",
    "suffix",
    "temperature",
    "tool_choice",
    "tools",
    "top_k",
    "top_logprobs",
    "top_p",
    "user",
];

/// Build the default `SupportedParameter` allowlist. `n` and `best_of` accept
/// only 1; a configured allowlist can accept more.
#[must_use]
pub fn default_supported_parameters() -> Vec<SupportedParameter> {
    DEFAULT_SUPPORTED_PARAMETER_NAMES
        .iter()
        .map(|name| SupportedParameter {
            name: (*name).to_owned(),
            allowed: match *name {
                "n" | "best_of" => vec![json!(1)],
                _ => Vec::new(),
            },
        })
        .collect()
}

#[derive(Clone, Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct GatewaySettings {
    pub schema_version: u32,
    #[serde(default)]
    pub router_service: Option<String>,
    // The chart still renders `attestationCacheSeconds` and
    // `attestationConcurrency`; the gateway reads neither.
    pub catalog_model_ids: Vec<String>,
    pub inference_model_ids: Vec<String>,
    pub maximum_body_bytes: usize,
    pub upstream_timeout_seconds: u64,
    pub body_timeout_seconds: u64,
    pub stream_idle_timeout_seconds: u64,
    // Optional, so a settings file of an earlier chart still applies; the
    // process default stays then.
    #[serde(default)]
    pub first_token_timeout_seconds: Option<u64>,
    #[serde(default)]
    pub body_memory_bytes: Option<usize>,
    #[serde(default)]
    pub stream_keep_alive_seconds: Option<u64>,
    #[serde(default)]
    pub non_stream_timeout_seconds: Option<u64>,
    #[serde(default)]
    pub stream_header_wait_seconds: Option<u64>,
    pub attestation_cache_seconds: u64,
    pub global_request_concurrency: usize,
    pub per_address_concurrency: usize,
    pub inference_concurrency: usize,
    pub inference_queue: usize,
    pub queue_timeout_seconds: u64,
    pub per_key_concurrency: usize,
    pub attestation_concurrency: usize,
    pub requests_per_address_per_second: u32,
    // Optional: a chart without the field uses DEFAULT_SUPPORTED_PARAMETER_NAMES.
    #[serde(default)]
    pub supported_parameters: Vec<SupportedParameter>,
    /// Optional public -> backend model name map (`runtimeConfig.modelRoutes`).
    #[serde(default)]
    pub model_routes: std::collections::BTreeMap<String, Vec<String>>,
    /// The provider models feed (`crate::provider_feed`). Absent: none.
    #[serde(default)]
    pub provider_feed: Option<crate::provider_feed::ProviderFeed>,
    /// Confidential Cloud keys (`crate::cloud_keys`). Absent: the admin's.
    #[serde(default)]
    pub cloud_keys: Option<crate::cloud_keys::Config>,
}

impl GatewaySettings {
    /// Validate the fields the process arguments cannot express. The startup
    /// argument checks bound the numeric limits.
    ///
    /// # Errors
    /// Returns an error for unsafe settings or inconsistent model lists.
    pub fn validate(&self) -> Result<(), String> {
        let names_valid = |names: &[String]| {
            names.len() <= 1024
                && names
                    .iter()
                    .collect::<std::collections::BTreeSet<_>>()
                    .len()
                    == names.len()
                && names.iter().all(|name| {
                    !name.is_empty() && name.len() <= 256 && !name.chars().any(char::is_control)
                })
        };
        if self.schema_version != 1
            || !names_valid(&self.catalog_model_ids)
            || !names_valid(&self.inference_model_ids)
            || !self
                .catalog_model_ids
                .iter()
                .all(|name| self.inference_model_ids.contains(name))
            || self.stream_idle_timeout_seconds > self.upstream_timeout_seconds
            || self
                .first_token_timeout_seconds
                .is_some_and(|seconds| seconds > self.upstream_timeout_seconds)
            || self.router_service.as_ref().is_some_and(|name| {
                !(name == "sglang-router" || name.starts_with("router-"))
                    || name.len() > 63
                    || name.ends_with('-')
                    || !name.bytes().all(|byte| {
                        byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-'
                    })
            })
        {
            return Err("invalid gateway settings".into());
        }
        let parameters = &self.supported_parameters;
        if parameters.len() > 128
            || parameters
                .iter()
                .map(|parameter| &parameter.name)
                .collect::<std::collections::BTreeSet<_>>()
                .len()
                != parameters.len()
            || !parameters.iter().all(|parameter| {
                !parameter.name.is_empty()
                    && parameter.name.len() <= 64
                    && parameter.name != "chat_template"
                    && parameter.name.bytes().all(|byte| {
                        byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'_'
                    })
                    && parameter.allowed.len() <= 16
                    && parameter.allowed.iter().all(|value| {
                        matches!(value, Value::Bool(_) | Value::Number(_) | Value::String(_))
                    })
            })
        {
            return Err("invalid gateway settings: supportedParameters".into());
        }
        if let Some(feed) = &self.provider_feed {
            feed.validate(&self.catalog_model_ids)
                .map_err(|error| format!("invalid gateway settings: {error}"))?;
        }
        Ok(())
    }

    /// The provider feed body, keeping only parameters enabled by
    /// `supportedParameters`. `None` without a feed.
    #[must_use]
    pub fn provider_feed_document(&self) -> Option<serde_json::Value> {
        self.live_provider_feed().map(|feed| feed.document())
    }

    /// Build a live-updatable provider models feed from these settings.
    /// `None` without a feed.
    #[must_use]
    pub fn live_provider_feed(&self) -> Option<crate::provider_feed::LiveProviderFeed> {
        let defaults;
        let active: &[SupportedParameter] = if self.supported_parameters.is_empty() {
            defaults = default_supported_parameters();
            &defaults
        } else {
            &self.supported_parameters
        };
        let mut enabled: std::collections::BTreeSet<String> = active
            .iter()
            .filter(|parameter| parameter.allowed.is_empty())
            .map(|parameter| parameter.name.clone())
            .collect();
        if enabled.contains("reasoning_effort") || enabled.contains("chat_template_kwargs") {
            enabled.insert("reasoning".into());
            enabled.insert("include_reasoning".into());
        }
        if enabled.contains("response_format") {
            enabled.insert("structured_outputs".into());
        }
        self.provider_feed
            .clone()
            .map(|feed| crate::provider_feed::LiveProviderFeed::new(feed, enabled))
    }
}
