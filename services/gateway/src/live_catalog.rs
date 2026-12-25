//! Live model catalog and in-cluster `SGLang` worker health intersection.
//!
//! Combines two independent sources of truth off the request path:
//! 1. **Cluster reality:** periodic `GET <upstream>/v1/models` against the
//!    in-cluster `SGLang` router over the mesh (every 15 s) to know which models
//!    currently have healthy workers.
//! 2. **Operator rollout policy:** periodic `GET` against a standalone catalog
//!    URL (Cloud `GET /v1/inference-endpoints/{id}/catalog` or Admin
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

/// How often the gateway polls the in-cluster `SGLang` router `/v1/models`.
pub const UPSTREAM_MODELS_REFRESH_INTERVAL: Duration = Duration::from_secs(15);

/// Maximum response body accepted from either catalog or upstream `/workers`.
const MAX_RESPONSE_BYTES: usize = 256 * 1024;

/// Resolved routing target for one incoming inference request.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ResolvedTarget {
    /// Canonical public model ID (used for response rewriting & usage accounting).
    pub public_model: String,
    /// Backend `--served-model-name` sent to `sglang-router`.
    pub backend_model: String,
    /// True when selected by an authoritative endpoint catalog policy (so usage
    /// response verification must expect `backend_model` verbatim, even when it
    /// equals `public_model`).
    pub from_endpoint_catalog: bool,
}

/// One weighted routing candidate for a public model ID or alias.
#[derive(Clone, Debug, PartialEq, Eq)]
struct WeightedTarget {
    public_model: String,
    backend_model: String,
    weight: u8,
}

/// Policy entry for one deployment in the live endpoint feed.
#[derive(Clone, Debug, PartialEq, Eq)]
struct DeploymentPolicy {
    public_model: String,
    backend_model: String,
    state: ModelRolloutState,
    explicit_state: bool,
    traffic_percent: u8,
    aliases: Vec<String>,
}

/// Pre-computed fast-path snapshot read on every request.
#[derive(Clone, Debug)]
struct CatalogSnapshot {
    upstream_healthy: Option<BTreeSet<String>>,
    policy: Option<Vec<DeploymentPolicy>>,
    advertised_ids: Vec<String>,
    /// Publicly callable models + aliases (`active` and `draining`), with weights.
    accepted_targets: BTreeMap<String, Vec<WeightedTarget>>,
    /// Canary-only models + aliases (only callable by entitled canary/monitoring keys).
    canary_targets: BTreeMap<String, Vec<WeightedTarget>>,
    /// Model IDs marked `canary` in any previous policy (cleared only on explicit
    /// promotion to `active`/`draining`, so an omitted canary never auto-promotes).
    ever_canary: BTreeSet<String>,
}

static WEIGHT_COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

fn next_weight_roll(total: u32) -> u32 {
    let mut z = WEIGHT_COUNTER
        .fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        .wrapping_add(0x9e37_79b9_7f4a_7c15);
    z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    z ^= z >> 31;
    #[allow(clippy::cast_possible_truncation)]
    let v = (z % u64::from(total)) as u32;
    v
}

fn hash_affinity_roll(affinity_key: &[u8], total: u32) -> u32 {
    let mut z: u64 = 0xcbf2_9ce4_8422_2325;
    for &b in affinity_key {
        z ^= u64::from(b);
        z = z.wrapping_mul(0x0000_0100_0000_01b3);
    }
    z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    z ^= z >> 31;
    #[allow(clippy::cast_possible_truncation)]
    let v = (z % u64::from(total)) as u32;
    v
}

fn pick_weighted(
    targets: &[WeightedTarget],
    affinity_key: Option<&[u8]>,
    from_endpoint_catalog: bool,
) -> Option<ResolvedTarget> {
    let total: u32 = targets.iter().map(|t| u32::from(t.weight)).sum();
    if total == 0 {
        return None;
    }
    let mut roll = match affinity_key {
        Some(key) if !key.is_empty() => hash_affinity_roll(key, total),
        _ => next_weight_roll(total),
    };
    for target in targets {
        let w = u32::from(target.weight);
        if w == 0 {
            continue;
        }
        if roll < w {
            return Some(ResolvedTarget {
                public_model: target.public_model.clone(),
                backend_model: target.backend_model.clone(),
                from_endpoint_catalog,
            });
        }
        roll -= w;
    }
    None
}

/// Thread-safe live model catalog shared across all gateway request handlers.
pub struct LiveModelCatalog {
    fallback_catalog_ids: Vec<String>,
    fallback_inference_ids: Vec<String>,
    /// Optional public -> backend model name map (from `runtimeConfig.modelRoutes`).
    model_routes: BTreeMap<String, Vec<String>>,
    /// Key IDs entitled to call `canary` models (e.g. Cloud `monitoringKeyIds`).
    canary_key_ids: BTreeSet<String>,
    /// When true (an external catalog URL is configured), fail closed until the
    /// first valid catalog policy loads so `canary` models cannot be invoked by
    /// ordinary keys during startup.
    require_initial_policy: bool,
    /// When true (legacy state-free admin pricing feed), configured fallback
    /// models omitted from a response remain `active` unless previously marked
    /// `canary`. When false (rollout-aware Cloud catalog), omitted models stay
    /// inactive even on the first response after a restart.
    allow_unlisted_fallback: bool,
    /// Optional public -> approved `served_model` names (when `gateway.usage.enabled`
    /// is true). When non-empty, every catalog entry's `(public_model, backend_model)`
    /// must match an approved usage binding.
    usage_bindings: BTreeMap<String, BTreeSet<String>>,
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
        Self::with_routes_and_canary_keys(
            fallback_catalog_ids,
            fallback_inference_ids,
            BTreeMap::new(),
            BTreeSet::new(),
            false,
            true,
            provider_feed,
        )
    }

    /// Build a live catalog with explicit public->backend route mappings and
    /// key IDs authorized to invoke `canary` models.
    #[must_use]
    #[allow(clippy::too_many_arguments, clippy::fn_params_excessive_bools)]
    pub fn with_routes_and_canary_keys(
        fallback_catalog_ids: Vec<String>,
        fallback_inference_ids: Vec<String>,
        model_routes: BTreeMap<String, Vec<String>>,
        canary_key_ids: BTreeSet<String>,
        require_initial_policy: bool,
        allow_unlisted_fallback: bool,
        provider_feed: Option<Arc<LiveProviderFeed>>,
    ) -> Self {
        let (advertised_ids, accepted_targets) = if require_initial_policy {
            (Vec::new(), BTreeMap::new())
        } else {
            let accepted = fallback_inference_ids
                .iter()
                .map(|id| {
                    (
                        id.clone(),
                        vec![WeightedTarget {
                            public_model: id.clone(),
                            backend_model: id.clone(),
                            weight: 100,
                        }],
                    )
                })
                .collect();
            (fallback_catalog_ids.clone(), accepted)
        };
        let initial = CatalogSnapshot {
            upstream_healthy: None,
            policy: None,
            advertised_ids,
            accepted_targets,
            canary_targets: BTreeMap::new(),
            ever_canary: BTreeSet::new(),
        };
        Self {
            fallback_catalog_ids,
            fallback_inference_ids,
            model_routes,
            canary_key_ids,
            require_initial_policy,
            allow_unlisted_fallback,
            usage_bindings: BTreeMap::new(),
            provider_feed,
            state: RwLock::new(initial),
        }
    }

    /// Enforce that every catalog entry matches an approved `usage.models`
    /// `(public_model -> served_models)` binding before it is accepted.
    #[must_use]
    pub fn with_usage_bindings(
        mut self,
        usage_bindings: BTreeMap<String, BTreeSet<String>>,
    ) -> Self {
        self.usage_bindings = usage_bindings;
        self
    }

    /// True when the catalog is ready to serve traffic: always true when no
    /// external catalog URL is configured, or once at least one valid catalog
    /// policy has loaded (subsequent poll failures keep last-good readiness).
    #[must_use]
    pub fn is_ready(&self) -> bool {
        if !self.require_initial_policy {
            return true;
        }
        self.state
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .policy
            .is_some()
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

    /// Return true when `requested` has at least one healthy callable target for
    /// `key_id` without consuming a random weight roll.
    #[must_use]
    pub fn accepts_model(&self, requested: &str, key_id: &str) -> bool {
        let guard = self
            .state
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if self.canary_key_ids.contains(key_id)
            && let Some(targets) = guard.canary_targets.get(requested)
            && targets.iter().any(|t| t.weight > 0)
        {
            return true;
        }
        guard
            .accepted_targets
            .get(requested)
            .is_some_and(|targets| targets.iter().any(|t| t.weight > 0))
    }

    /// Resolve a requested model ID (or alias) to the canonical public model ID
    /// and backend `--served-model-name` for `key_id`, applying weighted traffic
    /// splitting across healthy deployments. When `affinity_key` is provided
    /// (the gateway's conversation routing key), selection is sticky per
    /// conversation so multi-turn prefix caches stay hot. For keys in
    /// `canary_key_ids`, healthy `canary` deployments take precedence so canary
    /// keys can test a canary deployment even when the same model also has
    /// active deployments.
    #[must_use]
    pub fn resolve_inference_model(
        &self,
        requested: &str,
        key_id: &str,
        affinity_key: Option<&[u8]>,
    ) -> Option<ResolvedTarget> {
        let guard = self
            .state
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let from_endpoint = !self.allow_unlisted_fallback;
        if self.canary_key_ids.contains(key_id)
            && let Some(targets) = guard.canary_targets.get(requested)
            && let Some(chosen) = pick_weighted(targets, affinity_key, from_endpoint)
        {
            return Some(chosen);
        }
        if let Some(targets) = guard.accepted_targets.get(requested)
            && let Some(chosen) = pick_weighted(targets, affinity_key, from_endpoint)
        {
            return Some(chosen);
        }
        None
    }

    /// Apply a validated endpoint catalog / pricing response from Cloud or Admin.
    ///
    /// # Errors
    ///
    /// Returns a short static reason code if validation fails; leaves the
    /// current snapshot untouched.
    #[allow(clippy::too_many_lines)]
    pub fn apply_catalog(&self, response: &PricingFeedResponse) -> Result<usize, &'static str> {
        const MAX_CATALOG_ITEMS: usize = 256;
        if response.items.len() > MAX_CATALOG_ITEMS {
            return Err("too_many_items");
        }
        let mut policy = Vec::with_capacity(response.items.len());
        let mut seen_deployments = BTreeSet::new();
        let mut seen_legacy_models = BTreeSet::new();
        let mut public_models = BTreeSet::new();
        let mut seen_aliases = BTreeSet::new();
        let endpoint_mode = !self.allow_unlisted_fallback;
        // An endpoint catalog lists every model the gateway serves, so an
        // empty one would serve none. Cloud also sends one when it leaves out
        // its only deployment (one without a usable price), with no error.
        // Refusing it keeps the last good catalog, as for any refused poll;
        // a gateway that never had one stays not ready.
        if endpoint_mode && response.items.is_empty() {
            return Err("empty_catalog");
        }
        for item in &response.items {
            if item.id.is_empty() || item.id.len() > 256 || item.id.chars().any(char::is_control) {
                return Err("invalid_model_id");
            }
            if !endpoint_mode
                && (item.state.is_some()
                    || item.deployment_id.is_some()
                    || item.backend_model.is_some()
                    || item.traffic_percent.is_some())
            {
                return Err("rollout_state_requires_endpoint_catalog_mode");
            }
            if let Some(dep_id) = item.deployment_id.as_deref() {
                if dep_id.is_empty() || dep_id.len() > 256 || dep_id.chars().any(char::is_control) {
                    return Err("invalid_deployment_id");
                }
                if !seen_deployments.insert(dep_id.to_owned()) {
                    return Err("duplicate_deployment_id");
                }
            } else if endpoint_mode {
                return Err("missing_deployment_id");
            } else if !seen_legacy_models.insert(item.id.clone()) {
                return Err("duplicate_model_id");
            }
            let backend_model = match item.backend_model.as_deref() {
                Some(backend) => {
                    if backend.is_empty()
                        || backend.len() > 256
                        || backend.chars().any(char::is_control)
                    {
                        return Err("invalid_backend_model");
                    }
                    backend.to_owned()
                }
                None if endpoint_mode => return Err("missing_backend_model"),
                None => item.id.clone(),
            };
            let traffic_percent = match item.traffic_percent {
                Some(pct) if pct <= 100 => pct,
                Some(_) => return Err("invalid_traffic_percent"),
                None if endpoint_mode => return Err("missing_traffic_percent"),
                None => 100,
            };
            let mut item_aliases = BTreeSet::new();
            for alias in &item.aliases {
                if alias.is_empty()
                    || alias.len() > 256
                    || alias.chars().any(char::is_control)
                    || alias == &item.id
                    || !item_aliases.insert(alias.as_str())
                {
                    return Err("invalid_alias");
                }
                seen_aliases.insert(alias.clone());
            }
            let state = match item.state {
                Some(s) => s,
                None if !self.allow_unlisted_fallback => return Err("missing_state"),
                None => ModelRolloutState::Active,
            };
            public_models.insert(item.id.clone());
            policy.push(DeploymentPolicy {
                public_model: item.id.clone(),
                backend_model,
                state,
                explicit_state: item.state.is_some(),
                traffic_percent,
                aliases: item.aliases.clone(),
            });
        }
        for alias in &seen_aliases {
            if public_models.contains(alias) {
                return Err("alias_conflicts_with_model");
            }
        }
        // A canary deployment must target a distinct router destination from any
        // publicly callable (active/draining) deployment (expanding any explicit
        // `model_routes` entries and including implicit legacy fallback models);
        // otherwise sglang-router cannot isolate canary traffic from ordinary traffic.
        let mut public_backends: BTreeSet<&str> = BTreeSet::new();
        let mut canary_backends: BTreeSet<&str> = BTreeSet::new();
        let mut explicit_public_models: BTreeSet<&str> = BTreeSet::new();
        for entry in &policy {
            explicit_public_models.insert(entry.public_model.as_str());
            let effective_backend = if self.allow_unlisted_fallback {
                entry.public_model.as_str()
            } else {
                entry.backend_model.as_str()
            };
            let dest = match entry.state {
                ModelRolloutState::Active | ModelRolloutState::Draining => &mut public_backends,
                ModelRolloutState::Canary => &mut canary_backends,
            };
            dest.insert(effective_backend);
            if let Some(routed) = self.model_routes.get(effective_backend) {
                for target in routed {
                    dest.insert(target.as_str());
                }
            }
        }
        if self.allow_unlisted_fallback {
            let guard = self
                .state
                .read()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            for id in &self.fallback_inference_ids {
                if explicit_public_models.contains(id.as_str()) || guard.ever_canary.contains(id) {
                    continue;
                }
                public_backends.insert(id.as_str());
                if let Some(routed) = self.model_routes.get(id.as_str()) {
                    for target in routed {
                        public_backends.insert(target.as_str());
                    }
                }
            }
        }
        if canary_backends.iter().any(|b| public_backends.contains(b)) {
            return Err("canary_backend_conflicts_with_public");
        }
        if !self.allow_unlisted_fallback && !self.usage_bindings.is_empty() {
            for entry in &policy {
                let approved = self
                    .usage_bindings
                    .get(entry.public_model.as_str())
                    .is_some_and(|allowed| allowed.contains(entry.backend_model.as_str()));
                if !approved {
                    return Err("backend_model_mismatch_with_usage_binding");
                }
            }
        }
        if let Some(feed) = &self.provider_feed {
            feed.apply_pricing(response)?;
        }

        let count = policy.len();
        let ready_ids = {
            let mut guard = self
                .state
                .write()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let mut active_or_draining = BTreeSet::new();
            for entry in &mut policy {
                if entry.state == ModelRolloutState::Canary {
                    guard.ever_canary.insert(entry.public_model.clone());
                } else if entry.explicit_state {
                    active_or_draining.insert(entry.public_model.clone());
                } else if guard.ever_canary.contains(&entry.public_model) {
                    // Legacy state-free pricing update must never promote a
                    // previously-canary model to Active.
                    entry.state = ModelRolloutState::Canary;
                }
            }
            for id in active_or_draining {
                guard.ever_canary.remove(&id);
            }
            guard.policy = Some(policy);
            self.recompute(&mut guard);
            guard
                .advertised_ids
                .iter()
                .cloned()
                .collect::<BTreeSet<_>>()
        };
        if let Some(feed) = &self.provider_feed {
            feed.apply_readiness(&ready_ids);
        }
        Ok(count)
    }

    /// Apply a fresh set of healthy model IDs reported by the `SGLang` router.
    pub fn apply_upstream_models(&self, healthy: BTreeSet<String>) {
        let ready_ids = {
            let mut guard = self
                .state
                .write()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            guard.upstream_healthy = Some(healthy);
            self.recompute(&mut guard);
            guard
                .advertised_ids
                .iter()
                .cloned()
                .collect::<BTreeSet<_>>()
        };
        if let Some(feed) = &self.provider_feed {
            feed.apply_readiness(&ready_ids);
        }
    }

    fn is_healthy(&self, backend_id: &str, public_id: &str, healthy: &BTreeSet<String>) -> bool {
        if healthy.contains(backend_id) {
            return true;
        }
        if self.allow_unlisted_fallback
            && backend_id == public_id
            && let Some(backends) = self.model_routes.get(public_id)
        {
            return backends.iter().any(|b| healthy.contains(b));
        }
        false
    }

    #[allow(clippy::too_many_lines)]
    fn recompute(&self, snap: &mut CatalogSnapshot) {
        let mut advertised_set = BTreeSet::new();
        let mut active_targets: BTreeMap<String, Vec<WeightedTarget>> = BTreeMap::new();
        let mut draining_targets: BTreeMap<String, Vec<WeightedTarget>> = BTreeMap::new();
        let mut canary: BTreeMap<String, Vec<WeightedTarget>> = BTreeMap::new();

        // Build effective policy: in legacy state-free pricing mode, configured
        // fallback models omitted from a partial or empty pricing response
        // remain active unless previously marked `canary`. In rollout-aware
        // endpoint mode (`allow_unlisted_fallback == false`), omitted models
        // never auto-promote to active (even on the first response after restart).
        let effective_policy: Option<Vec<DeploymentPolicy>> = snap.policy.as_ref().map(|policy| {
            let fallback: BTreeSet<&str> = self
                .fallback_inference_ids
                .iter()
                .map(String::as_str)
                .collect();
            let mut merged: Vec<DeploymentPolicy> = if self.allow_unlisted_fallback {
                // In legacy pricing mode, keep fallback_inference_ids authoritative
                // so a pricing feed cannot admit unconfigured models or redirect
                // traffic to a different router backend.
                policy
                    .iter()
                    .filter(|p| fallback.contains(p.public_model.as_str()))
                    .map(|p| DeploymentPolicy {
                        backend_model: p.public_model.clone(),
                        ..p.clone()
                    })
                    .collect()
            } else {
                policy.clone()
            };
            if self.allow_unlisted_fallback {
                let present: BTreeSet<String> =
                    merged.iter().map(|p| p.public_model.clone()).collect();
                for id in &self.fallback_inference_ids {
                    if present.contains(id) || snap.ever_canary.contains(id) {
                        continue;
                    }
                    merged.push(DeploymentPolicy {
                        public_model: id.clone(),
                        backend_model: id.clone(),
                        state: ModelRolloutState::Active,
                        explicit_state: false,
                        traffic_percent: 100,
                        aliases: Vec::new(),
                    });
                }
            }
            merged
        });

        let mut push_policy = |p: &DeploymentPolicy| {
            let target = WeightedTarget {
                public_model: p.public_model.clone(),
                backend_model: p.backend_model.clone(),
                weight: p.traffic_percent,
            };
            match p.state {
                ModelRolloutState::Canary => {
                    let canary_target = WeightedTarget {
                        weight: p.traffic_percent.max(1),
                        ..target
                    };
                    canary
                        .entry(p.public_model.clone())
                        .or_default()
                        .push(canary_target.clone());
                    for alias in &p.aliases {
                        canary
                            .entry(alias.clone())
                            .or_default()
                            .push(canary_target.clone());
                    }
                }
                ModelRolloutState::Active => {
                    if p.traffic_percent > 0 {
                        active_targets
                            .entry(p.public_model.clone())
                            .or_default()
                            .push(target.clone());
                        advertised_set.insert(p.public_model.clone());
                        for alias in &p.aliases {
                            active_targets
                                .entry(alias.clone())
                                .or_default()
                                .push(target.clone());
                            advertised_set.insert(alias.clone());
                        }
                    }
                }
                ModelRolloutState::Draining => {
                    if p.traffic_percent > 0 {
                        draining_targets
                            .entry(p.public_model.clone())
                            .or_default()
                            .push(target.clone());
                        for alias in &p.aliases {
                            draining_targets
                                .entry(alias.clone())
                                .or_default()
                                .push(target.clone());
                        }
                    }
                }
            }
        };

        match (&snap.upstream_healthy, &effective_policy) {
            (Some(healthy), Some(policy)) => {
                // Full intersection: Cluster Reality ∩ Business Policy.
                for p in policy {
                    if !self.is_healthy(&p.backend_model, &p.public_model, healthy) {
                        continue;
                    }
                    push_policy(p);
                }
            }
            (Some(healthy), None) => {
                if !self.require_initial_policy {
                    // Only `SGLang` router health is active (no external catalog URL).
                    for id in &self.fallback_inference_ids {
                        if self.is_healthy(id, id, healthy) {
                            active_targets
                                .entry(id.clone())
                                .or_default()
                                .push(WeightedTarget {
                                    public_model: id.clone(),
                                    backend_model: id.clone(),
                                    weight: 100,
                                });
                        }
                    }
                    for id in &self.fallback_catalog_ids {
                        if self.is_healthy(id, id, healthy) {
                            advertised_set.insert(id.clone());
                        }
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
                for p in policy {
                    if !fallback.contains(p.public_model.as_str()) {
                        continue;
                    }
                    push_policy(p);
                }
            }
            (None, None) => {
                if !self.require_initial_policy {
                    for id in &self.fallback_catalog_ids {
                        advertised_set.insert(id.clone());
                    }
                    for id in &self.fallback_inference_ids {
                        active_targets
                            .entry(id.clone())
                            .or_default()
                            .push(WeightedTarget {
                                public_model: id.clone(),
                                backend_model: id.clone(),
                                weight: 100,
                            });
                    }
                }
            }
        }

        // Healthy `active` targets exclusively serve new ordinary traffic;
        // `draining` targets only serve a model/alias when no healthy `active`
        // target exists for it.
        let mut accepted = active_targets;
        for (model_or_alias, targets) in draining_targets {
            accepted.entry(model_or_alias).or_insert(targets);
        }

        snap.advertised_ids = advertised_set.into_iter().collect();
        snap.accepted_targets = accepted;
        snap.canary_targets = canary;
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
        if parsed.scheme() != "https" {
            return Err("invalid_scheme");
        }
        if !parsed.username().is_empty()
            || parsed.password().is_some()
            || parsed.query().is_some()
            || parsed.fragment().is_some()
        {
            return Err("invalid_url");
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
            let certificates = reqwest::Certificate::from_pem_bundle(pem.as_bytes())
                .map_err(|_| "invalid_ca_pem")?;
            if certificates.is_empty() {
                return Err("invalid_ca_pem");
            }
            builder = builder.tls_certs_only(certificates);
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

/// Maximum worker entries accepted from upstream `/workers`.
const MAX_UPSTREAM_WORKERS: usize = 1024;

#[derive(Deserialize)]
struct UpstreamWorkersResponse {
    workers: Vec<UpstreamWorkerEntry>,
}

#[derive(Deserialize)]
struct UpstreamWorkerEntry {
    model_id: String,
    is_healthy: bool,
    #[serde(default)]
    worker_type: Option<String>,
}

/// Fetch live healthy model IDs from the in-cluster `SGLang` router `/workers`.
///
/// Unlike `/v1/models` (which lists all registered workers even when they fail
/// `/health_generate`), `/workers` reports per-worker `is_healthy` status so
/// failing deployments are excluded immediately.
///
/// # Errors
///
/// Returns a short static reason code on transport, HTTP, or JSON error.
pub async fn fetch_upstream_models(
    http: &reqwest::Client,
    upstream_base_url: &str,
) -> Result<BTreeSet<String>, &'static str> {
    let url = format!("{}/workers", upstream_base_url.trim_end_matches('/'));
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
    let parsed: UpstreamWorkersResponse =
        serde_json::from_slice(&bytes).map_err(|_| "invalid_body")?;
    if parsed.workers.len() > MAX_UPSTREAM_WORKERS {
        return Err("too_many_workers");
    }
    let mut ids = BTreeSet::new();
    let mut healthy_prefill = BTreeSet::new();
    let mut healthy_decode = BTreeSet::new();
    for worker in parsed.workers {
        if !worker.is_healthy {
            continue;
        }
        if worker.model_id.is_empty()
            || worker.model_id.len() > 256
            || worker.model_id.chars().any(char::is_control)
            || worker.model_id == "unknown"
        {
            continue;
        }
        match worker.worker_type.as_deref() {
            Some("prefill") => {
                healthy_prefill.insert(worker.model_id);
            }
            Some("decode") => {
                healthy_decode.insert(worker.model_id);
            }
            _ => {
                ids.insert(worker.model_id);
            }
        }
    }
    for model_id in healthy_prefill.intersection(&healthy_decode) {
        ids.insert(model_id.clone());
    }
    Ok(ids)
}

/// Poll the in-cluster `SGLang` router `/v1/models` every 15 s until shutdown.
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
                tracing::warn!(reason, "upstream models health poll failed");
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
#[allow(clippy::expect_used, clippy::unwrap_used)]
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
            deployment_id: Some(format!("dep-{id}")),
            id: id.to_owned(),
            backend_model: Some(id.to_owned()),
            name: None,
            price: sample_price(),
            next_price: None,
            state,
            traffic_percent: Some(100),
            aliases: aliases.iter().map(|s| (*s).to_owned()).collect(),
        }
    }

    fn deployment_item(
        dep_id: &str,
        id: &str,
        backend: &str,
        state: ModelRolloutState,
        traffic_percent: u8,
        aliases: &[&str],
    ) -> PricingFeedItem {
        PricingFeedItem {
            deployment_id: Some(dep_id.to_owned()),
            id: id.to_owned(),
            backend_model: Some(backend.to_owned()),
            name: None,
            price: sample_price(),
            next_price: None,
            state: Some(state),
            traffic_percent: Some(traffic_percent),
            aliases: aliases.iter().map(|s| (*s).to_owned()).collect(),
        }
    }

    #[test]
    fn canary_active_draining_and_unhealthy_intersection() {
        let catalog = LiveModelCatalog::with_routes_and_canary_keys(
            vec!["model-1017".to_owned(), "model-1214".to_owned()],
            vec!["model-1017".to_owned(), "model-1214".to_owned()],
            BTreeMap::from([("model-1214".to_owned(), vec!["backend-1214".to_owned()])]),
            BTreeSet::from(["key-canary".to_owned()]),
            true,
            false,
            None,
        );
        // Fail closed before initial catalog policy loads, even if upstream is healthy.
        catalog.apply_upstream_models(BTreeSet::from([
            "model-1017".to_owned(),
            "model-1214".to_owned(),
        ]));
        assert!(catalog.advertised_model_ids().is_empty());
        assert_eq!(
            catalog.resolve_inference_model("model-1214", "key-customer", None),
            None
        );
        catalog
            .apply_catalog(&PricingFeedResponse {
                items: vec![
                    item("model-1017", Some(ModelRolloutState::Draining), &[]),
                    deployment_item(
                        "dep-1214",
                        "model-1214",
                        "backend-1214",
                        ModelRolloutState::Canary,
                        0,
                        &["flash"],
                    ),
                    item("model-down", Some(ModelRolloutState::Active), &[]),
                ],
            })
            .expect("valid catalog");
        // SGLang reports 1017 and backend-1214 healthy, but NOT model-down.
        catalog.apply_upstream_models(BTreeSet::from([
            "model-1017".to_owned(),
            "backend-1214".to_owned(),
        ]));

        // Neither draining nor canary nor unhealthy is advertised on /v1/models.
        assert!(catalog.advertised_model_ids().is_empty());
        // Draining (1017) is accepted for any key.
        assert_eq!(
            catalog
                .resolve_inference_model("model-1017", "key-customer", None)
                .map(|r| r.public_model)
                .as_deref(),
            Some("model-1017")
        );
        // Canary (1214 + alias "flash") is REJECTED for ordinary customer keys,
        // and ACCEPTED for entitled canary keys.
        assert_eq!(
            catalog.resolve_inference_model("model-1214", "key-customer", None),
            None
        );
        assert_eq!(
            catalog.resolve_inference_model("flash", "key-customer", None),
            None
        );
        assert_eq!(
            catalog
                .resolve_inference_model("model-1214", "key-canary", None)
                .map(|r| r.public_model)
                .as_deref(),
            Some("model-1214")
        );
        assert_eq!(
            catalog
                .resolve_inference_model("flash", "key-canary", None)
                .map(|r| r.public_model)
                .as_deref(),
            Some("model-1214")
        );
        // Unhealthy model is rejected even for canary keys.
        assert_eq!(
            catalog.resolve_inference_model("model-down", "key-canary", None),
            None
        );

        // Flip 1214 to active -> now 1214 and its alias appear on /v1/models
        // and are accepted for ordinary customer keys.
        catalog
            .apply_catalog(&PricingFeedResponse {
                items: vec![
                    item("model-1017", Some(ModelRolloutState::Draining), &[]),
                    deployment_item(
                        "dep-1214",
                        "model-1214",
                        "backend-1214",
                        ModelRolloutState::Active,
                        100,
                        &["flash"],
                    ),
                ],
            })
            .expect("valid catalog flip");
        assert_eq!(
            catalog.advertised_model_ids(),
            vec!["flash".to_owned(), "model-1214".to_owned()]
        );
        assert_eq!(
            catalog
                .resolve_inference_model("flash", "key-customer", None)
                .map(|r| r.public_model)
                .as_deref(),
            Some("model-1214")
        );
    }

    #[test]
    fn weighted_traffic_split_across_same_model_deployments() {
        let catalog = LiveModelCatalog::with_routes_and_canary_keys(
            vec!["model-1214".to_owned()],
            vec!["model-1214".to_owned()],
            BTreeMap::new(),
            BTreeSet::from(["key-canary".to_owned()]),
            true,
            false,
            None,
        );
        catalog.apply_upstream_models(BTreeSet::from([
            "1214-old".to_owned(),
            "1214-new".to_owned(),
        ]));
        catalog
            .apply_catalog(&PricingFeedResponse {
                items: vec![
                    deployment_item(
                        "dep-old",
                        "model-1214",
                        "1214-old",
                        ModelRolloutState::Active,
                        90,
                        &["flash"],
                    ),
                    deployment_item(
                        "dep-new",
                        "model-1214",
                        "1214-new",
                        ModelRolloutState::Active,
                        10,
                        &["flash"],
                    ),
                ],
            })
            .expect("two deployments for same model");

        assert_eq!(
            catalog.advertised_model_ids(),
            vec!["flash".to_owned(), "model-1214".to_owned()]
        );
        let mut old_hits = 0usize;
        let mut new_hits = 0usize;
        for _ in 0..1000 {
            let r = catalog
                .resolve_inference_model("model-1214", "key-customer", None)
                .expect("resolved");
            assert_eq!(r.public_model, "model-1214");
            match r.backend_model.as_str() {
                "1214-old" => old_hits += 1,
                "1214-new" => new_hits += 1,
                other => panic!("unexpected backend {other}"),
            }
        }
        assert!(
            old_hits > 750 && new_hits > 30,
            "old={old_hits} new={new_hits}"
        );

        // If the 90% deployment becomes unhealthy, 100% of traffic shifts to 1214-new.
        catalog.apply_upstream_models(BTreeSet::from(["1214-new".to_owned()]));
        for _ in 0..20 {
            let r = catalog
                .resolve_inference_model("flash", "key-customer", None)
                .expect("failover");
            assert_eq!(r.public_model, "model-1214");
            assert_eq!(r.backend_model, "1214-new");
        }
    }

    #[test]
    fn empty_catalog_keeps_fallback_models_active() {
        let catalog = LiveModelCatalog::new(
            vec!["model-1017".to_owned()],
            vec!["model-1017".to_owned()],
            None,
        );
        catalog.apply_upstream_models(BTreeSet::from(["model-1017".to_owned()]));
        catalog
            .apply_catalog(&PricingFeedResponse { items: vec![] })
            .expect("empty catalog allowed");
        assert_eq!(catalog.advertised_model_ids(), vec!["model-1017"]);
        assert_eq!(
            catalog
                .resolve_inference_model("model-1017", "key-customer", None)
                .map(|r| r.public_model)
                .as_deref(),
            Some("model-1017")
        );
    }

    #[test]
    fn invalid_catalog_preserves_last_good_snapshot() {
        let catalog = LiveModelCatalog::with_routes_and_canary_keys(
            vec!["model-1017".to_owned()],
            vec!["model-1017".to_owned()],
            BTreeMap::new(),
            BTreeSet::new(),
            true,
            false,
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
        assert_eq!(err, Err("duplicate_deployment_id"));
        assert_eq!(catalog.advertised_model_ids(), vec!["model-1017"]);
    }

    #[tokio::test]
    async fn concurrent_reads_during_live_state_flips_never_stall_or_fail() {
        let catalog = Arc::new(LiveModelCatalog::with_routes_and_canary_keys(
            vec!["model-1017".to_owned()],
            vec!["model-1017".to_owned()],
            BTreeMap::new(),
            BTreeSet::from(["key-canary".to_owned()]),
            false,
            false,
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
                        c.resolve_inference_model("model-1017", "key-customer", None)
                            .map(|r| r.public_model)
                            .as_deref(),
                        Some("model-1017")
                    );
                    assert_eq!(
                        c.resolve_inference_model("flash", "key-canary", None)
                            .map(|r| r.public_model)
                            .as_deref(),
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

    #[test]
    fn readiness_and_canary_omission_never_auto_promote() {
        // Rollout-aware catalog mode: first response omitting model-1214 after a
        // restart must keep model-1214 non-active (neither advertised nor callable).
        let catalog = LiveModelCatalog::with_routes_and_canary_keys(
            vec!["model-1017".to_owned(), "model-1214".to_owned()],
            vec!["model-1017".to_owned(), "model-1214".to_owned()],
            BTreeMap::new(),
            BTreeSet::from(["key-canary".to_owned()]),
            true,
            false,
            None,
        );
        assert!(!catalog.is_ready());
        catalog.apply_upstream_models(BTreeSet::from([
            "model-1017".to_owned(),
            "model-1214".to_owned(),
        ]));
        assert!(!catalog.is_ready());
        catalog
            .apply_catalog(&PricingFeedResponse {
                items: vec![item("model-1017", Some(ModelRolloutState::Active), &[])],
            })
            .expect("first policy omitting model-1214");
        assert!(catalog.is_ready());
        assert_eq!(
            catalog.advertised_model_ids(),
            vec!["model-1017".to_owned()]
        );
        assert_eq!(
            catalog.resolve_inference_model("model-1214", "key-customer", None),
            None
        );
        assert_eq!(
            catalog
                .resolve_inference_model("model-1017", "key-customer", None)
                .map(|r| r.public_model)
                .as_deref(),
            Some("model-1017")
        );

        // Legacy state-free pricing mode rejects rollout state fields so it can
        // never honor canary states after failing open at startup.
        let legacy = LiveModelCatalog::with_routes_and_canary_keys(
            vec!["model-1017".to_owned(), "model-1214".to_owned()],
            vec!["model-1017".to_owned(), "model-1214".to_owned()],
            BTreeMap::new(),
            BTreeSet::from(["key-canary".to_owned()]),
            false,
            true,
            None,
        );
        legacy.apply_upstream_models(BTreeSet::from([
            "model-1017".to_owned(),
            "model-1214".to_owned(),
        ]));
        assert_eq!(
            legacy.apply_catalog(&PricingFeedResponse {
                items: vec![
                    item("model-1017", Some(ModelRolloutState::Active), &[]),
                    item("model-1214", Some(ModelRolloutState::Canary), &[]),
                ],
            }),
            Err("rollout_state_requires_endpoint_catalog_mode")
        );
        // State-free pricing updates still work in legacy mode.
        legacy
            .apply_catalog(&PricingFeedResponse {
                items: vec![PricingFeedItem {
                    deployment_id: None,
                    id: "model-1017".to_owned(),
                    backend_model: None,
                    name: None,
                    price: sample_price(),
                    next_price: None,
                    state: None,
                    traffic_percent: None,
                    aliases: vec![],
                }],
            })
            .expect("state-free legacy pricing update");
        assert_eq!(
            legacy
                .resolve_inference_model("model-1017", "key-customer", None)
                .map(|r| r.public_model)
                .as_deref(),
            Some("model-1017")
        );
    }

    #[test]
    fn legacy_mode_rejects_backend_model_override() {
        let catalog = LiveModelCatalog::with_routes_and_canary_keys(
            vec!["model-1017".to_owned()],
            vec!["model-1017".to_owned()],
            BTreeMap::new(),
            BTreeSet::from(["key-canary".to_owned()]),
            false,
            true,
            None,
        );
        catalog.apply_upstream_models(BTreeSet::from([
            "model-1017".to_owned(),
            "canary-backend".to_owned(),
        ]));
        assert_eq!(
            catalog.apply_catalog(&PricingFeedResponse {
                items: vec![deployment_item(
                    "dep-redirect",
                    "model-1017",
                    "canary-backend",
                    ModelRolloutState::Active,
                    100,
                    &[],
                )],
            }),
            Err("rollout_state_requires_endpoint_catalog_mode")
        );
        let resolved = catalog
            .resolve_inference_model("model-1017", "key-customer", None)
            .expect("resolved");
        assert_eq!(resolved.public_model, "model-1017");
        assert_eq!(resolved.backend_model, "model-1017");
    }

    #[test]
    fn canary_and_active_sharing_backend_model_is_rejected() {
        let catalog = LiveModelCatalog::with_routes_and_canary_keys(
            vec!["model-1214".to_owned()],
            vec!["model-1214".to_owned()],
            BTreeMap::new(),
            BTreeSet::from(["key-canary".to_owned()]),
            false,
            false,
            None,
        );
        catalog.apply_upstream_models(BTreeSet::from([
            "model-1214".to_owned(),
            "model-1214-v2".to_owned(),
        ]));
        // Valid snapshot with distinct backends succeeds.
        catalog
            .apply_catalog(&PricingFeedResponse {
                items: vec![
                    deployment_item(
                        "dep-active",
                        "model-1214",
                        "model-1214",
                        ModelRolloutState::Active,
                        100,
                        &[],
                    ),
                    deployment_item(
                        "dep-canary",
                        "model-1214",
                        "model-1214-v2",
                        ModelRolloutState::Canary,
                        0,
                        &[],
                    ),
                ],
            })
            .expect("distinct backends succeed");

        // Conflicting snapshot where canary shares active's backend is rejected
        // and preserves the last valid snapshot.
        let err = catalog
            .apply_catalog(&PricingFeedResponse {
                items: vec![
                    deployment_item(
                        "dep-active",
                        "model-1214",
                        "model-1214",
                        ModelRolloutState::Active,
                        100,
                        &[],
                    ),
                    deployment_item(
                        "dep-canary",
                        "model-1214",
                        "model-1214",
                        ModelRolloutState::Canary,
                        0,
                        &[],
                    ),
                ],
            })
            .expect_err("overlapping backend must fail");
        assert_eq!(err, "canary_backend_conflicts_with_public");

        // Previous valid snapshot remains intact.
        assert_eq!(
            catalog
                .resolve_inference_model("model-1214", "key-canary", None)
                .map(|r| r.backend_model)
                .as_deref(),
            Some("model-1214-v2")
        );
    }

    #[test]
    fn draining_never_receives_traffic_when_active_is_healthy_and_endpoint_requires_fields() {
        let catalog = LiveModelCatalog::with_routes_and_canary_keys(
            vec!["model-1214".to_owned()],
            vec!["model-1214".to_owned()],
            BTreeMap::new(),
            BTreeSet::new(),
            true,
            false,
            None,
        );
        // Endpoint mode rejects omitted deployment_id / backend_model / traffic_percent.
        let missing = PricingFeedItem {
            deployment_id: None,
            id: "model-1214".to_owned(),
            backend_model: None,
            name: None,
            price: sample_price(),
            next_price: None,
            state: Some(ModelRolloutState::Active),
            traffic_percent: None,
            aliases: vec![],
        };
        assert_eq!(
            catalog.apply_catalog(&PricingFeedResponse {
                items: vec![missing]
            }),
            Err("missing_deployment_id")
        );

        catalog.apply_upstream_models(BTreeSet::from([
            "model-1214-old".to_owned(),
            "model-1214-new".to_owned(),
        ]));
        catalog
            .apply_catalog(&PricingFeedResponse {
                items: vec![
                    deployment_item(
                        "dep-old",
                        "model-1214",
                        "model-1214-old",
                        ModelRolloutState::Draining,
                        100,
                        &[],
                    ),
                    deployment_item(
                        "dep-new",
                        "model-1214",
                        "model-1214-new",
                        ModelRolloutState::Active,
                        100,
                        &[],
                    ),
                ],
            })
            .expect("apply draining + active");

        // All 100 ordinary requests must go exclusively to the healthy active target.
        for _ in 0..100 {
            let resolved = catalog
                .resolve_inference_model("model-1214", "key-customer", None)
                .expect("active resolved");
            assert_eq!(resolved.backend_model, "model-1214-new");
        }
    }

    #[test]
    fn catalog_client_requires_plain_https() {
        for bad in [
            "http://api.example.com/v1/catalog",
            "https://user:pass@api.example.com/v1/catalog",
            "https://api.example.com/v1/catalog?foo=bar",
            "https://api.example.com/v1/catalog#frag",
        ] {
            let err = CatalogClient::new(&CatalogClientConfig {
                url: bad.to_owned(),
                token: Some("tok".to_owned()),
                api_version: None,
                connect_address: None,
                tls_ca_pem: None,
            })
            .err();
            assert!(err.is_some(), "expected {bad} to fail");
        }
        assert!(
            CatalogClient::new(&CatalogClientConfig {
                url: "https://api.example.com/v1/inference-endpoints/ep-1/catalog".to_owned(),
                token: Some("tok".to_owned()),
                api_version: Some("2026-10-15".to_owned()),
                connect_address: None,
                tls_ca_pem: None,
            })
            .is_ok()
        );
    }

    #[test]
    fn catalog_client_refuses_a_ca_without_certificates() {
        for bad in ["not-a-pem", "   "] {
            let client = CatalogClient::new(&CatalogClientConfig {
                url: "https://admin.example.com/pricing".to_owned(),
                token: None,
                api_version: None,
                connect_address: None,
                tls_ca_pem: Some(bad.to_owned()),
            });
            assert_eq!(client.err(), Some("invalid_ca_pem"), "CA {bad:?}");
        }
    }

    #[test]
    fn sticky_affinity_and_multi_backend_usage_and_forward_compat_json() {
        // Unknown fields in Cloud's catalog JSON are ignored for forward compatibility.
        let parsed: PricingFeedResponse = serde_json::from_str(
            r#"{
                "futureTopField": true,
                "items": [
                    {
                        "deploymentId": "dep-1017",
                        "id": "deepseek-v4-flash",
                        "backendModel": "deepseek-v4-flash-1017",
                        "state": "active",
                        "trafficPercent": 50,
                        "futureItemField": "ok",
                        "price": {
                            "currency": "USD",
                            "inputPerMillionTokens": "0.30",
                            "cachedInputPerMillionTokens": "0.03",
                            "outputPerMillionTokens": "1.20",
                            "futurePriceField": 42
                        }
                    },
                    {
                        "deploymentId": "dep-1214",
                        "id": "deepseek-v4-flash",
                        "backendModel": "deepseek-v4-flash-1214",
                        "state": "active",
                        "trafficPercent": 50,
                        "price": {
                            "currency": "USD",
                            "inputPerMillionTokens": "0.30",
                            "cachedInputPerMillionTokens": "0.03",
                            "outputPerMillionTokens": "1.20"
                        }
                    }
                ]
            }"#,
        )
        .expect("unknown fields must deserialize cleanly");

        let usage_bindings = BTreeMap::from([(
            "deepseek-v4-flash".to_owned(),
            BTreeSet::from([
                "deepseek-v4-flash-1017".to_owned(),
                "deepseek-v4-flash-1214".to_owned(),
            ]),
        )]);
        let catalog = LiveModelCatalog::with_routes_and_canary_keys(
            vec!["deepseek-v4-flash".to_owned()],
            vec!["deepseek-v4-flash".to_owned()],
            BTreeMap::new(),
            BTreeSet::new(),
            true,
            false,
            None,
        )
        .with_usage_bindings(usage_bindings);
        catalog.apply_upstream_models(BTreeSet::from([
            "deepseek-v4-flash-1017".to_owned(),
            "deepseek-v4-flash-1214".to_owned(),
        ]));
        catalog
            .apply_catalog(&parsed)
            .expect("multi-backend usage binding accepted");

        // Same conversation affinity key always lands on the same deployment.
        let first = catalog
            .resolve_inference_model("deepseek-v4-flash", "key-customer", Some(b"conv-key-abc"))
            .expect("resolved");
        for _ in 0..50 {
            let next = catalog
                .resolve_inference_model("deepseek-v4-flash", "key-customer", Some(b"conv-key-abc"))
                .expect("resolved");
            assert_eq!(next.backend_model, first.backend_model);
        }

        // Distinct conversations distribute across both deployments.
        let mut seen = BTreeSet::new();
        for i in 0..50 {
            let key = format!("conv-key-{i}");
            let chosen = catalog
                .resolve_inference_model("deepseek-v4-flash", "key-customer", Some(key.as_bytes()))
                .expect("resolved");
            seen.insert(chosen.backend_model);
        }
        assert_eq!(seen.len(), 2);

        // Unapproved backend is still rejected.
        let bad = PricingFeedResponse {
            items: vec![deployment_item(
                "dep-evil",
                "deepseek-v4-flash",
                "unapproved-backend",
                ModelRolloutState::Active,
                100,
                &[],
            )],
        };
        assert_eq!(
            catalog.apply_catalog(&bad),
            Err("backend_model_mismatch_with_usage_binding")
        );
    }

    #[tokio::test]
    async fn fetch_upstream_models_uses_workers_health() {
        use axum::{Router, routing::get};
        let app = Router::new().route(
            "/workers",
            get(|| async {
                axum::Json(serde_json::json!({
                    "workers": [
                        {"id": "w1", "url": "http://10.0.0.1:8040", "model_id": "model-ok", "worker_type": "regular", "is_healthy": true, "extraField": 1},
                        {"id": "w2", "url": "http://10.0.0.2:8040", "model_id": "model-broken", "worker_type": "regular", "is_healthy": false},
                        {"id": "w3", "url": "http://10.0.0.3:8040", "model_id": "model-pd-ok", "worker_type": "prefill", "is_healthy": true},
                        {"id": "w4", "url": "http://10.0.0.4:8040", "model_id": "model-pd-ok", "worker_type": "decode", "is_healthy": true},
                        {"id": "w5", "url": "http://10.0.0.5:8040", "model_id": "model-pd-half", "worker_type": "prefill", "is_healthy": true},
                        {"id": "w6", "url": "http://10.0.0.6:8040", "model_id": "model-pd-half", "worker_type": "decode", "is_healthy": false},
                        {"id": "w7", "url": "http://10.0.0.7:8040", "model_id": "unknown", "worker_type": "regular", "is_healthy": true}
                    ],
                    "total": 7
                }))
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let addr = listener.local_addr().expect("addr");
        let server = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        let http = reqwest::Client::new();
        let healthy = fetch_upstream_models(&http, &format!("http://{addr}"))
            .await
            .expect("workers fetched");
        server.abort();
        assert_eq!(
            healthy,
            BTreeSet::from(["model-ok".to_owned(), "model-pd-ok".to_owned()])
        );
    }
    #[test]
    fn an_empty_endpoint_catalog_never_makes_a_new_gateway_ready() {
        let catalog = LiveModelCatalog::with_routes_and_canary_keys(
            vec!["model-1214".to_owned()],
            vec!["model-1214".to_owned()],
            BTreeMap::new(),
            BTreeSet::new(),
            true,
            false,
            None,
        );
        catalog.apply_upstream_models(BTreeSet::from(["model-1214".to_owned()]));
        assert_eq!(
            catalog.apply_catalog(&PricingFeedResponse { items: vec![] }),
            Err("empty_catalog")
        );
        assert!(!catalog.is_ready());
        assert!(catalog.advertised_model_ids().is_empty());
    }

    #[test]
    fn the_last_model_is_withdrawn_on_purpose_by_draining_it_at_no_traffic() {
        // An empty catalog is refused, so an operator takes the last model out
        // of service in Cloud's record: its deployment `draining` with
        // `trafficPercent` 0, which Cloud accepts and still lists with its
        // price. Or the router stops serving its backend model.
        let catalog_of = |state: &str, traffic: u8| -> PricingFeedResponse {
            serde_json::from_str(&format!(
                r#"{{"items": [{{"deploymentId": "dep-7hd2m4x9qk3a", "id": "deepseek-v4-flash", "backendModel": "deepseek-v4-flash", "state": "{state}", "trafficPercent": {traffic}, "aliases": ["deepseek-flash"], "price": {{"currency": "USD", "startsOn": "2026-01-01", "inputPerMillionTokens": "0.30", "cachedInputPerMillionTokens": "0.03", "outputPerMillionTokens": "1.20"}}}}]}}"#
            ))
            .expect("the endpoint catalog parses")
        };
        let catalog = LiveModelCatalog::with_routes_and_canary_keys(
            vec!["deepseek-v4-flash".to_owned()],
            vec!["deepseek-v4-flash".to_owned()],
            BTreeMap::new(),
            BTreeSet::new(),
            true,
            false,
            None,
        );
        catalog.apply_upstream_models(BTreeSet::from(["deepseek-v4-flash".to_owned()]));
        assert_eq!(catalog.apply_catalog(&catalog_of("active", 100)), Ok(1));
        let callable = |requested: &str| {
            catalog.accepts_model(requested, "key-customer")
                && catalog
                    .resolve_inference_model(requested, "key-customer", None)
                    .is_some()
        };
        assert!(callable("deepseek-v4-flash") && callable("deepseek-flash"));
        // Draining at no traffic: accepted, so nothing stale is kept, and
        // the model and its alias are neither advertised nor callable.
        assert_eq!(catalog.apply_catalog(&catalog_of("draining", 0)), Ok(1));
        assert!(catalog.is_ready());
        assert!(catalog.advertised_model_ids().is_empty());
        assert!(!callable("deepseek-v4-flash") && !callable("deepseek-flash"));
        // Back in service.
        assert_eq!(catalog.apply_catalog(&catalog_of("active", 100)), Ok(1));
        assert!(callable("deepseek-v4-flash"));
        // The router no longer serving the backend model withdraws it too.
        catalog.apply_upstream_models(BTreeSet::new());
        assert!(!callable("deepseek-v4-flash") && !callable("deepseek-flash"));
        assert!(catalog.advertised_model_ids().is_empty());
    }

    #[test]
    fn cloud_endpoint_catalog_is_the_feed_and_its_price_list_is_not() {
        // Cloud's documented answers (cloud api/openapi.yaml examples): the
        // endpoint catalog, GET /v1/inference-endpoints/{id}/catalog, and the
        // price list, GET /v1/models, which names no deployment.
        let endpoint_catalog: PricingFeedResponse = serde_json::from_str(
            r#"{"items": [{"deploymentId": "dep-7hd2m4x9qk3a", "id": "deepseek-v4-flash", "backendModel": "deepseek-v4-flash", "name": "DeepSeek V4 Flash", "state": "active", "trafficPercent": 100, "aliases": ["deepseek-flash"], "price": {"currency": "USD", "startsOn": "2026-01-01", "inputPerMillionTokens": "0.30", "cachedInputPerMillionTokens": "0.03", "outputPerMillionTokens": "1.20"}, "nextPrice": {"currency": "USD", "startsOn": "2027-01-01", "inputPerMillionTokens": "0.25", "cachedInputPerMillionTokens": "0.025", "outputPerMillionTokens": "1.00"}}]}"#,
        )
        .expect("the endpoint catalog parses");
        assert_eq!(endpoint_catalog.items[0].aliases, ["deepseek-flash"]);
        assert!(endpoint_catalog.items[0].next_price.is_some());
        let price_list: PricingFeedResponse = serde_json::from_str(
            r#"{"items": [{"id": "example/model-70b", "name": "Example 70B", "price": {"currency": "USD", "startsOn": "2026-12-01", "inputPerMillionTokens": "0.30", "cachedInputPerMillionTokens": "0.03", "outputPerMillionTokens": "1.20"}}]}"#,
        )
        .expect("the price list parses");
        // A gateway with a catalog token is in endpoint mode, with the usage
        // binding of its served model.
        let catalog = LiveModelCatalog::with_routes_and_canary_keys(
            vec!["deepseek-v4-flash".to_owned()],
            vec!["deepseek-v4-flash".to_owned()],
            BTreeMap::new(),
            BTreeSet::new(),
            true,
            false,
            None,
        )
        .with_usage_bindings(BTreeMap::from([(
            "deepseek-v4-flash".to_owned(),
            BTreeSet::from(["deepseek-v4-flash".to_owned()]),
        )]));
        catalog.apply_upstream_models(BTreeSet::from(["deepseek-v4-flash".to_owned()]));
        assert_eq!(
            catalog.apply_catalog(&price_list),
            Err("missing_deployment_id")
        );
        assert!(!catalog.is_ready());
        assert_eq!(catalog.apply_catalog(&endpoint_catalog), Ok(1));
        assert!(catalog.is_ready());
        assert_eq!(
            catalog
                .resolve_inference_model("deepseek-flash", "key-customer", None)
                .map(|r| r.backend_model)
                .as_deref(),
            Some("deepseek-v4-flash")
        );
        // Cloud leaves out a deployment without a usable price, with no
        // error, so its list can be empty: refused, and the last good
        // catalog keeps serving; a good one after it applies again.
        let empty = PricingFeedResponse { items: vec![] };
        assert_eq!(catalog.apply_catalog(&empty), Err("empty_catalog"));
        assert!(catalog.is_ready());
        assert_eq!(
            catalog.advertised_model_ids(),
            ["deepseek-flash", "deepseek-v4-flash"]
        );
        assert_eq!(catalog.apply_catalog(&endpoint_catalog), Ok(1));
        assert!(catalog.is_ready());
        // A served_model that is not the catalog's backendModel is refused.
        let mismatched = LiveModelCatalog::with_routes_and_canary_keys(
            vec!["deepseek-v4-flash".to_owned()],
            vec!["deepseek-v4-flash".to_owned()],
            BTreeMap::new(),
            BTreeSet::new(),
            true,
            false,
            None,
        )
        .with_usage_bindings(BTreeMap::from([(
            "deepseek-v4-flash".to_owned(),
            BTreeSet::from(["deepseek-v4-flash-1017".to_owned()]),
        )]));
        assert!(mismatched.apply_catalog(&endpoint_catalog).is_err());
    }
}
