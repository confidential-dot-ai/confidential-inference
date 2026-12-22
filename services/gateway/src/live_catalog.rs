//! Live model catalog and in-cluster SGLang worker health intersection.
//!
//! Combines two independent sources of truth off the request path:
//! 1. **Cluster reality:** periodic `GET <upstream>/v1/models` against the
//!    in-cluster SGLang router over the mesh (every 15 s) to know which models
//!    currently have healthy workers.
//! 2. **Operator rollout policy:** periodic `GET` against a standalone catalog
//!    URL (Cloud `GET /v1/inference-deployments/{id}/catalog` or Admin
//!    `/api/gateway/pricing`, every 30 s) carrying per-model rollout state
//!    (`canary`, `active`, `draining`), optional aliases, and live pricing.
//!
//! Both pollers parse and validate responses completely before acquiring a
//! brief write lock to swap the in-memory snapshot. Any transport, HTTP, or
//! validation error leaves the last valid snapshot active.

use std::{
    collections::{BTreeMap, BTreeSet},
    net::IpAddr,
    sync::{Arc, RwLock},
    time::Duration,
};

use serde::Deserialize;

use crate::{
    metrics::GatewayMetrics,
    provider_feed::{LiveProviderFeed, ModelRolloutState, PricingFeedResponse},
};

/// How often the gateway polls the live catalog / pricing URL.
pub const CATALOG_REFRESH_INTERVAL: Duration = Duration::from_secs(30);

/// How often the gateway polls the in-cluster SGLang router `/v1/models`.
pub const UPSTREAM_MODELS_REFRESH_INTERVAL: Duration = Duration::from_secs(15);

/// Maximum response body accepted from either catalog or upstream `/v1/models`.
const MAX_RESPONSE_BYTES: usize = 256 * 1024;

/// Maximum model IDs accepted from upstream `/v1/models`.
const MAX_UPSTREAM_MODELS: usize = 256;

/// Policy entry for one model from the live catalog feed.
#[derive(Clone, Debug, PartialEq, Eq)]
struct ModelPolicy {
    state: ModelRolloutState,
    aliases: Vec<String>,
}

/// Pre-computed fast-path snapshot read on every request.
#[derive(Clone, Debug)]
struct CatalogSnapshot {
    upstream_healthy: Option<BTreeSet<String>>,
    policy: Option<BTreeMap<String, ModelPolicy>>,
    advertised_ids: Vec<String>,
    accepted_targets: BTreeMap<String, String>,
}

/// Thread-safe live model catalog shared across all gateway request handlers.
pub struct LiveModelCatalog {
    fallback_catalog_ids: Vec<String>,
    fallback_inference_ids: Vec<String>,
    provider_feed: Option<Arc<LiveProviderFeed>>,
    state: RwLock<CatalogSnapshot>,
}

impl LiveModelCatalog {
    /// Build a live catalog seeded with the static startup model lists.
    #[must_use]
    pub fn new(
        fallback_catalog_ids: Vec<String>,
        fallback_inference_ids: Vec<String>,
        provider_feed: Option<Arc<LiveProviderFeed>>,
    ) -> Self {
        let accepted_targets = fallback_inference_ids
            .iter()
            .map(|id| (id.clone(), id.clone()))
            .collect();
        let initial = CatalogSnapshot {
            upstream_healthy: None,
            policy: None,
            advertised_ids: fallback_catalog_ids.clone(),
            accepted_targets,
        };
        Self {
            fallback_catalog_ids,
            fallback_inference_ids,
            provider_feed,
            state: RwLock::new(initial),
        }
    }

    /// Return the model IDs (and active aliases) to advertise on `GET /v1/models`.
    #[must_use]
    pub fn advertised_model_ids(&self) -> Vec<String> {
        self.state
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .advertised_ids
            .clone()
    }

    /// Resolve a requested model ID (or alias) to the canonical backend model ID.
    /// Returns `None` if the model is not currently accepted for inference.
    #[must_use]
    pub fn resolve_inference_model(&self, requested: &str) -> Option<String> {
        self.state
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .accepted_targets
            .get(requested)
            .cloned()
    }

    /// Apply a validated catalog / pricing response from Cloud or Admin.
    ///
    /// # Errors
    ///
    /// Returns a short static reason code if validation fails; leaves the
    /// current snapshot untouched.
    pub fn apply_catalog(&self, response: &PricingFeedResponse) -> Result<usize, &'static str> {
        if let Some(feed) = &self.provider_feed {
            feed.apply_pricing(response)?;
        }
        let mut policy = BTreeMap::new();
        let mut seen_aliases = BTreeSet::new();
        for item in &response.items {
            if item.id.is_empty() || item.id.len() > 256 || item.id.chars().any(char::is_control) {
                return Err("invalid_model_id");
            }
            for alias in &item.aliases {
                if alias.is_empty()
                    || alias.len() > 256
                    || alias.chars().any(char::is_control)
                    || alias == &item.id
                {
                    return Err("invalid_alias");
                }
                if !seen_aliases.insert(alias.clone()) {
                    return Err("duplicate_alias");
                }
            }
            let entry = ModelPolicy {
                state: item.state.unwrap_or(ModelRolloutState::Active),
                aliases: item.aliases.clone(),
            };
            if policy.insert(item.id.clone(), entry).is_some() {
                return Err("duplicate_model_id");
            }
        }
        for alias in &seen_aliases {
            if policy.contains_key(alias) {
                return Err("alias_conflicts_with_model");
            }
        }

        let count = policy.len();
        let ready_ids = {
            let mut guard = self
                .state
                .write()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            guard.policy = Some(policy);
            self.recompute(&mut guard);
            guard.advertised_ids.iter().cloned().collect::<BTreeSet<_>>()
        };
        if let Some(feed) = &self.provider_feed {
            feed.apply_readiness(&ready_ids);
        }
        Ok(count)
    }

    /// Apply a fresh set of healthy model IDs reported by the SGLang router.
    pub fn apply_upstream_models(&self, healthy: BTreeSet<String>) {
        let ready_ids = {
            let mut guard = self
                .state
                .write()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            guard.upstream_healthy = Some(healthy);
            self.recompute(&mut guard);
            guard.advertised_ids.iter().cloned().collect::<BTreeSet<_>>()
        };
        if let Some(feed) = &self.provider_feed {
            feed.apply_readiness(&ready_ids);
        }
    }

    fn recompute(&self, snap: &mut CatalogSnapshot) {
        let mut advertised = Vec::new();
        let mut accepted = BTreeMap::new();

        match (&snap.upstream_healthy, &snap.policy) {
            (Some(healthy), Some(policy)) => {
                // Full intersection: Cluster Reality ∩ Business Policy.
                for (id, p) in policy {
                    if !healthy.contains(id) {
                        continue;
                    }
                    accepted.insert(id.clone(), id.clone());
                    for alias in &p.aliases {
                        accepted.insert(alias.clone(), id.clone());
                    }
                    if p.state == ModelRolloutState::Active {
                        advertised.push(id.clone());
                        for alias in &p.aliases {
                            advertised.push(alias.clone());
                        }
                    }
                }
            }
            (Some(healthy), None) => {
                // Only SGLang router health is active (no external catalog URL).
                for id in &self.fallback_inference_ids {
                    if healthy.contains(id) {
                        accepted.insert(id.clone(), id.clone());
                    }
                }
                for id in &self.fallback_catalog_ids {
                    if healthy.contains(id) {
                        advertised.push(id.clone());
                    }
                }
            }
            (None, Some(policy)) => {
                // Only external catalog policy is active (upstream poll has not
                // succeeded yet): intersect with configured fallback models.
                let fallback: BTreeSet<&str> = self
                    .fallback_inference_ids
                    .iter()
                    .map(String::as_str)
                    .collect();
                for (id, p) in policy {
                    if !fallback.contains(id.as_str()) {
                        continue;
                    }
                    accepted.insert(id.clone(), id.clone());
                    for alias in &p.aliases {
                        accepted.insert(alias.clone(), id.clone());
                    }
                    if p.state == ModelRolloutState::Active {
                        advertised.push(id.clone());
                        for alias in &p.aliases {
                            advertised.push(alias.clone());
                        }
                    }
                }
            }
            (None, None) => {
                advertised.clone_from(&self.fallback_catalog_ids);
                for id in &self.fallback_inference_ids {
                    accepted.insert(id.clone(), id.clone());
                }
            }
        }

        snap.advertised_ids = advertised;
        snap.accepted_targets = accepted;
    }
}

/// Configuration for the standalone catalog HTTPS poller.
#[derive(Clone, Debug)]
pub struct CatalogClientConfig {
    pub url: String,
    pub token: Option<String>,
    pub api_version: Option<String>,
    pub connect_address: Option<IpAddr>,
    pub tls_ca_pem: Option<String>,
}

/// Standalone HTTPS client for polling the live model catalog (Cloud or Admin).
pub struct CatalogClient {
    http: reqwest::Client,
    url: url::Url,
    token: Option<String>,
    api_version: Option<String>,
}

impl CatalogClient {
    /// Build a standalone catalog client.
    ///
    /// # Errors
    ///
    /// Returns a static reason code if the URL or TLS settings are invalid.
    pub fn new(config: &CatalogClientConfig) -> Result<Self, &'static str> {
        let parsed = url::Url::parse(&config.url).map_err(|_| "invalid_url")?;
        if !matches!(parsed.scheme(), "https" | "http") {
            return Err("invalid_scheme");
        }
        let host = parsed.host_str().ok_or("missing_host")?.to_owned();
        let mut builder = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(Duration::from_secs(10))
            .timeout(Duration::from_secs(20));
        if let Some(address) = config.connect_address {
            let port = parsed.port_or_known_default().unwrap_or(443);
            builder = builder.resolve(&host, std::net::SocketAddr::new(address, port));
        }
        if let Some(pem) = &config.tls_ca_pem {
            let cert =
                reqwest::Certificate::from_pem(pem.as_bytes()).map_err(|_| "invalid_ca_pem")?;
            builder = builder.tls_certs_only([cert]);
        }
        let http = builder.build().map_err(|_| "client_build_failed")?;
        Ok(Self {
            http,
            url: parsed,
            token: config.token.clone().filter(|t| !t.is_empty()),
            api_version: config.api_version.clone().filter(|v| !v.is_empty()),
        })
    }

    /// Fetch and parse one catalog / pricing response.
    ///
    /// # Errors
    ///
    /// Returns a short static reason code on transport, HTTP, size, or JSON error.
    pub async fn fetch(&self) -> Result<PricingFeedResponse, &'static str> {
        let mut req = self.http.get(self.url.clone());
        if let Some(token) = &self.token {
            req = req.bearer_auth(token);
        }
        if let Some(version) = &self.api_version {
            req = req.header("Api-Version", version);
        }
        let response = req.send().await.map_err(|_| "unreachable")?;
        if response.status() != reqwest::StatusCode::OK {
            return Err("http_status");
        }
        let bytes = read_bounded_bytes(response, MAX_RESPONSE_BYTES).await?;
        serde_json::from_slice(&bytes).map_err(|_| "invalid_body")
    }
}

/// Poll the live catalog URL every 30 s until shutdown. Any error keeps the
/// last valid snapshot active.
pub async fn sync_catalog(
    client: Arc<CatalogClient>,
    catalog: Arc<LiveModelCatalog>,
    metrics: Arc<GatewayMetrics>,
) {
    loop {
        match client.fetch().await {
            Ok(response) => {
                if let Err(reason) = catalog.apply_catalog(&response) {
                    metrics.record_pricing_fetch_failure(reason);
                    tracing::warn!(reason, "refused the pulled model catalog");
                }
            }
            Err(reason) => {
                metrics.record_pricing_fetch_failure(reason);
                tracing::warn!(reason, "the model catalog pull failed");
            }
        }
        tokio::time::sleep(CATALOG_REFRESH_INTERVAL).await;
    }
}

#[derive(Deserialize)]
struct UpstreamModelsResponse {
    data: Vec<UpstreamModelEntry>,
}

#[derive(Deserialize)]
struct UpstreamModelEntry {
    id: String,
}

/// Fetch live healthy model IDs from the in-cluster SGLang router `/v1/models`.
///
/// # Errors
///
/// Returns a short static reason code on transport, HTTP, or JSON error.
pub async fn fetch_upstream_models(
    http: &reqwest::Client,
    upstream_base_url: &str,
) -> Result<BTreeSet<String>, &'static str> {
    let url = format!("{}/v1/models", upstream_base_url.trim_end_matches('/'));
    let response = http
        .get(url)
        .timeout(Duration::from_secs(10))
        .send()
        .await
        .map_err(|_| "unreachable")?;
    if response.status() != reqwest::StatusCode::OK {
        return Err("http_status");
    }
    let bytes = read_bounded_bytes(response, MAX_RESPONSE_BYTES).await?;
    let parsed: UpstreamModelsResponse =
        serde_json::from_slice(&bytes).map_err(|_| "invalid_body")?;
    if parsed.data.len() > MAX_UPSTREAM_MODELS {
        return Err("too_many_models");
    }
    let mut ids = BTreeSet::new();
    for entry in parsed.data {
        if !entry.id.is_empty() && entry.id.len() <= 256 && !entry.id.chars().any(char::is_control)
        {
            ids.insert(entry.id);
        }
    }
    Ok(ids)
}

/// Poll the in-cluster SGLang router `/v1/models` every 15 s until shutdown.
/// Any error keeps the last valid healthy set active.
pub async fn sync_upstream_models(
    http: reqwest::Client,
    upstream_base_url: String,
    catalog: Arc<LiveModelCatalog>,
) {
    loop {
        match fetch_upstream_models(&http, &upstream_base_url).await {
            Ok(healthy) => {
                catalog.apply_upstream_models(healthy);
            }
            Err(reason) => {
                tracing::warn!(reason, "upstream /v1/models health poll failed");
            }
        }
        tokio::time::sleep(UPSTREAM_MODELS_REFRESH_INTERVAL).await;
    }
}

async fn read_bounded_bytes(
    mut response: reqwest::Response,
    limit: usize,
) -> Result<Vec<u8>, &'static str> {
    let mut body = Vec::new();
    while let Some(chunk) = response.chunk().await.map_err(|_| "read_failed")? {
        if body.len().saturating_add(chunk.len()) > limit {
            return Err("response_too_large");
        }
        body.extend_from_slice(&chunk);
    }
    Ok(body)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::provider_feed::{PricingFeedItem, TokenPrice};

    fn sample_price() -> TokenPrice {
        TokenPrice {
            currency: "USD".to_owned(),
            input_per_million_tokens: "0.30".to_owned(),
            cached_input_per_million_tokens: Some("0.003".to_owned()),
            output_per_million_tokens: "1.20".to_owned(),
            starts_on: Some("2026-12-21".to_owned()),
        }
    }

    fn item(id: &str, state: Option<ModelRolloutState>, aliases: &[&str]) -> PricingFeedItem {
        PricingFeedItem {
            id: id.to_owned(),
            name: None,
            price: sample_price(),
            next_price: None,
            state,
            aliases: aliases.iter().map(|s| (*s).to_owned()).collect(),
        }
    }

    #[test]
    fn canary_active_draining_and_unhealthy_intersection() {
        let catalog = LiveModelCatalog::new(
            vec!["model-1017".to_owned()],
            vec!["model-1017".to_owned()],
            None,
        );
        catalog
            .apply_catalog(&PricingFeedResponse {
                items: vec![
                    item("model-1017", Some(ModelRolloutState::Draining), &[]),
                    item("model-1214", Some(ModelRolloutState::Canary), &["flash"]),
                    item("model-down", Some(ModelRolloutState::Active), &[]),
                ],
            })
            .expect("valid catalog");
        // SGLang reports 1017 and 1214 healthy, but NOT model-down.
        catalog.apply_upstream_models(BTreeSet::from([
            "model-1017".to_owned(),
            "model-1214".to_owned(),
        ]));

        // Neither draining nor canary nor unhealthy is advertised on /v1/models.
        assert!(catalog.advertised_model_ids().is_empty());
        // Both draining (1017) and canary (1214 + alias "flash") are accepted for inference.
        assert_eq!(
            catalog.resolve_inference_model("model-1017").as_deref(),
            Some("model-1017")
        );
        assert_eq!(
            catalog.resolve_inference_model("model-1214").as_deref(),
            Some("model-1214")
        );
        assert_eq!(
            catalog.resolve_inference_model("flash").as_deref(),
            Some("model-1214")
        );
        // Unhealthy model is rejected even though policy says active.
        assert_eq!(catalog.resolve_inference_model("model-down"), None);

        // Flip 1214 to active -> now 1214 and its alias appear on /v1/models.
        catalog
            .apply_catalog(&PricingFeedResponse {
                items: vec![
                    item("model-1017", Some(ModelRolloutState::Draining), &[]),
                    item("model-1214", Some(ModelRolloutState::Active), &["flash"]),
                ],
            })
            .expect("valid catalog flip");
        assert_eq!(
            catalog.advertised_model_ids(),
            vec!["model-1214".to_owned(), "flash".to_owned()]
        );
    }

    #[test]
    fn invalid_catalog_preserves_last_good_snapshot() {
        let catalog = LiveModelCatalog::new(
            vec!["model-1017".to_owned()],
            vec!["model-1017".to_owned()],
            None,
        );
        catalog
            .apply_catalog(&PricingFeedResponse {
                items: vec![item("model-1017", Some(ModelRolloutState::Active), &[])],
            })
            .expect("initial apply");
        catalog.apply_upstream_models(BTreeSet::from(["model-1017".to_owned()]));
        assert_eq!(catalog.advertised_model_ids(), vec!["model-1017"]);

        // Duplicate model ID is rejected and does NOT clear the active catalog.
        let err = catalog.apply_catalog(&PricingFeedResponse {
            items: vec![
                item("model-1017", Some(ModelRolloutState::Active), &[]),
                item("model-1017", Some(ModelRolloutState::Canary), &[]),
            ],
        });
        assert_eq!(err, Err("duplicate_model_id"));
        assert_eq!(catalog.advertised_model_ids(), vec!["model-1017"]);
    }

    #[tokio::test]
    async fn concurrent_reads_during_live_state_flips_never_stall_or_fail() {
        let catalog = Arc::new(LiveModelCatalog::new(
            vec!["model-1017".to_owned()],
            vec!["model-1017".to_owned()],
            None,
        ));
        catalog.apply_upstream_models(BTreeSet::from([
            "model-1017".to_owned(),
            "model-1214".to_owned(),
        ]));
        catalog
            .apply_catalog(&PricingFeedResponse {
                items: vec![
                    item("model-1017", Some(ModelRolloutState::Active), &[]),
                    item("model-1214", Some(ModelRolloutState::Canary), &["flash"]),
                ],
            })
            .expect("seed");

        let mut tasks = Vec::new();
        for _ in 0..50 {
            let c = catalog.clone();
            tasks.push(tokio::spawn(async move {
                for _ in 0..200 {
                    assert_eq!(
                        c.resolve_inference_model("model-1017").as_deref(),
                        Some("model-1017")
                    );
                    assert_eq!(
                        c.resolve_inference_model("flash").as_deref(),
                        Some("model-1214")
                    );
                    let _ = c.advertised_model_ids();
                }
            }));
        }
        let writer = {
            let c = catalog.clone();
            tokio::spawn(async move {
                for i in 0..50 {
                    let s1214 = if i % 2 == 0 {
                        ModelRolloutState::Active
                    } else {
                        ModelRolloutState::Canary
                    };
                    c.apply_catalog(&PricingFeedResponse {
                        items: vec![
                            item("model-1017", Some(ModelRolloutState::Active), &[]),
                            item("model-1214", Some(s1214), &["flash"]),
                        ],
                    })
                    .expect("flip");
                }
            })
        };
        for t in tasks {
            t.await.expect("reader ok");
        }
        writer.await.expect("writer ok");
    }
}
