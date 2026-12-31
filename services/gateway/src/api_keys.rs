//! The gateway's API keys: an in-memory copy of the admin key registry.
//!
//! With the admin key source, the admin registry is the only key store. The gateway holds the latest
//! snapshot in memory and never writes key material to disk. It gets the
//! snapshot in two ways (`crate::admin_client`): it pulls it from the admin
//! at startup and every 30 s, and the admin may push it through
//! `PUT /admin/v1/api-keys/snapshot` as a fast path. Both go through
//! [`KeyStore::apply`], so both follow the same contract and revision rule
//! (`crate::key_registry`).
//!
//! A restarted gateway holds no keys until the first snapshot: it is not
//! ready, and inference answers 503 `key_registry_not_ready`.
//!
//! The store also holds the per-key limits of the snapshot
//! (`crate::key_limits`).
//!
//! With Confidential Cloud keys ([`KeyStore::with_cloud`],
//! `gateway.keySource: cloud`) none of the above applies: there is no
//! snapshot, the store is ready at once, Cloud answers for each key
//! (`crate::cloud_keys`), and limits are enforced per organization (`orgId`),
//! starting from one default policy and overridden per field by optional
//! `whoami` `limits`.

use std::{
    collections::{HashMap, HashSet},
    hash::{Hash, Hasher},
    sync::{Arc, RwLock},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use axum::{
    Json, Router,
    extract::State,
    http::StatusCode,
    response::{IntoResponse, Response},
    routing::{get, put},
};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use hmac::{Hmac, Mac};
use serde::Serialize;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use tokio::sync::watch;

use futures_util::future::BoxFuture;

use crate::{
    ApiKeyVerifier, AuthStatus, AuthenticatedKey, BearerStatus, NoAnswer,
    cloud_keys::CloudKeys,
    key_limits::{KeyLimits, KeyPolicy, LimitRejection, ParsedTokenUsage, TokenUsage},
    key_registry::{
        KeyHashAlgorithm, RevisionDecision, SnapshotError, SnapshotPush, SnapshotPushResult,
        revision_decision, validate_push,
    },
    metrics::GatewayMetrics,
};

type HmacSha256 = Hmac<Sha256>;
const MINIMUM_PEPPER_BYTES: usize = 32;
const PEPPER_FINGERPRINT_CONTEXT: &[u8] = b"confidential.ai/gateway-pepper-fingerprint/v1";
/// How many characters of a pepper fingerprint an error detail prints.
const FINGERPRINT_PREFIX_CHARACTERS: usize = 12;
/// Default maximum age in seconds of a pulled key snapshot before inference
/// answers 503 `key_registry_stale`.
pub const DEFAULT_SNAPSHOT_MAX_AGE_SECONDS: u64 = 300;
/// Lower bound for `GATEWAY_KEY_SNAPSHOT_MAX_AGE_SECONDS`.
pub const MIN_SNAPSHOT_MAX_AGE_SECONDS: u64 = 60;
/// Upper bound for `GATEWAY_KEY_SNAPSHOT_MAX_AGE_SECONDS`.
pub const MAX_SNAPSHOT_MAX_AGE_SECONDS: u64 = 86_400;

// Keep comparisons of candidate digests constant-time. The hash table
// itself uses the standard randomized hasher and has expected O(1) lookup.
#[derive(Eq)]
struct KeyDigest([u8; 32]);

impl PartialEq for KeyDigest {
    fn eq(&self, other: &Self) -> bool {
        bool::from(self.0.ct_eq(&other.0))
    }
}

impl Hash for KeyDigest {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.0.hash(state);
    }
}

struct CachedKey {
    row: usize,
    id: String,
}

#[derive(Default)]
struct KeyIndex {
    peppered: HashMap<KeyDigest, CachedKey>,
    plain: HashMap<KeyDigest, CachedKey>,
}

impl KeyIndex {
    fn find_digests(
        &self,
        peppered_digest: Option<&KeyDigest>,
        plain_digest: Option<&KeyDigest>,
    ) -> Option<String> {
        let peppered = peppered_digest.and_then(|digest| self.peppered.get(digest));
        let plain = plain_digest.and_then(|digest| self.plain.get(digest));
        // Preserve the first matching row even during algorithm migrations.
        peppered
            .into_iter()
            .chain(plain)
            .min_by_key(|key| key.row)
            .map(|key| key.id.clone())
    }

    fn find(&self, value: &[u8], mac: &HmacSha256) -> Option<String> {
        let peppered = (!self.peppered.is_empty()).then(|| {
            let mut mac = mac.clone();
            mac.update(value);
            KeyDigest(mac.finalize().into_bytes().into())
        });
        let plain = (!self.plain.is_empty()).then(|| KeyDigest(Sha256::digest(value).into()));
        self.find_digests(peppered.as_ref(), plain.as_ref())
    }
}

struct Snapshot {
    revision: i64,
    applied_at_unix: i64,
    /// Monotonic time of the last confirmed admin pull (or of the initial
    /// snapshot before a pull completes). Pushes carry this value forward so
    /// only a successful pull refreshes snapshot freshness.
    pulled_at: tokio::time::Instant,
    active: KeyIndex,
    revoked: KeyIndex,
    active_key_ids: HashSet<String>,
    row_count: usize,
    pepper_mismatch_count: i64,
}

/// The key snapshot this gateway serves from.
pub struct KeyStore {
    pepper_mac: HmacSha256,
    pepper_fingerprint: String,
    environment: String,
    max_age: Duration,
    metrics: Option<Arc<GatewayMetrics>>,
    snapshot: RwLock<Option<Snapshot>>,
    snapshot_version: watch::Sender<u64>,
    limits: Arc<KeyLimits>,
    cloud: Option<CloudKeys>,
}

/// The body of `GET /admin/v1/api-keys/source`.
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SourceStatus {
    cached_revision: Option<i64>,
    #[serde(rename = "lastSuccessUnix")]
    last_success_unix: Option<i64>,
    stale_seconds: Option<i64>,
    row_count: usize,
    pepper_mismatch_count: i64,
    /// The fingerprint of the pepper this gateway holds. The admin compares
    /// it with the snapshot it would serve, so a pepper change shows up as
    /// drift.
    pepper_fingerprint: String,
}

impl KeyStore {
    /// Create an empty store for one environment. An empty environment
    /// accepts a snapshot of any environment (unit tests only).
    ///
    /// # Errors
    ///
    /// Returns `SnapshotError::Invalid` for a pepper shorter than 32 bytes.
    #[allow(clippy::needless_pass_by_value)] // Preserve the public constructor and consume the secret.
    pub fn new(pepper: Vec<u8>, environment: &str) -> Result<Self, SnapshotError> {
        if pepper.len() < MINIMUM_PEPPER_BYTES {
            return Err(SnapshotError::Invalid);
        }
        Ok(Self {
            pepper_fingerprint: pepper_fingerprint(&pepper),
            pepper_mac: HmacSha256::new_from_slice(&pepper).map_err(|_| SnapshotError::Invalid)?,
            environment: environment.to_owned(),
            max_age: Duration::from_secs(DEFAULT_SNAPSHOT_MAX_AGE_SECONDS),
            metrics: None,
            snapshot: RwLock::new(None),
            snapshot_version: watch::Sender::new(0),
            limits: Arc::new(KeyLimits::new()),
            cloud: None,
        })
    }

    /// Take the keys from Confidential Cloud instead of a snapshot, each
    /// with the limits of `policy` (`crate::cloud_keys`).
    #[must_use]
    pub fn with_cloud(mut self, cloud: CloudKeys, policy: KeyPolicy) -> Self {
        self.limits.set_default(policy);
        self.cloud = Some(cloud.with_key_limits(Arc::clone(&self.limits)));
        self
    }

    #[must_use]
    pub fn with_metrics(mut self, metrics: Arc<GatewayMetrics>) -> Self {
        self.metrics = Some(metrics);
        self
    }

    /// Set the maximum monotonic age allowed since the last confirmed pull
    /// before inference refuses requests with 503 `key_registry_stale`.
    #[must_use]
    pub fn with_max_age(mut self, max_age: Duration) -> Self {
        self.max_age = max_age;
        self
    }

    /// The revision this gateway holds, if any snapshot was applied.
    #[must_use]
    pub fn cached_revision(&self) -> Option<i64> {
        self.read().as_ref().map(|snapshot| snapshot.revision)
    }

    /// Monotonic seconds since the last confirmed pull (or initial snapshot).
    #[must_use]
    pub fn stale_seconds(&self) -> Option<i64> {
        self.read().as_ref().map(|snapshot| {
            i64::try_from(snapshot.pulled_at.elapsed().as_secs()).unwrap_or(i64::MAX)
        })
    }

    /// Mark the currently held snapshot as freshly confirmed by a pull from
    /// the admin service. Called by [`crate::admin_client::sync_keys_once`]
    /// only when [`Self::apply`] succeeds.
    pub fn confirm_pull(&self) {
        let mut guard = self
            .snapshot
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(snapshot) = guard.as_mut() {
            snapshot.pulled_at = tokio::time::Instant::now();
            snapshot.applied_at_unix = unix_time();
        }
        drop(guard);
        if let Some(metrics) = &self.metrics {
            metrics.set_key_registry_stale_seconds(0.0);
        }
    }

    /// True when a snapshot is held and its monotonic age since the last
    /// confirmed pull exceeds `max_age`.
    #[must_use]
    pub fn is_stale(&self) -> bool {
        self.read()
            .as_ref()
            .is_some_and(|snapshot| snapshot.pulled_at.elapsed() > self.max_age)
    }

    /// True when `key_id` is currently active (present and not revoked) in the
    /// held snapshot.
    #[must_use]
    pub fn is_key_active(&self, key_id: &str) -> bool {
        self.read()
            .as_ref()
            .is_some_and(|snapshot| snapshot.active_key_ids.contains(key_id))
    }

    /// Subscribe to notifications emitted whenever a new snapshot replaces the
    /// key set.
    #[must_use]
    pub fn subscribe_key_updates(&self) -> watch::Receiver<u64> {
        self.snapshot_version.subscribe()
    }

    /// Apply one snapshot, pulled or pushed, after the contract check, the
    /// pepper check and the revision rule.
    ///
    /// A strictly higher revision replaces the whole cache. The revision
    /// the gateway already holds is an acknowledgement and changes nothing.
    /// A lower revision or excessive forward jump is refused.
    ///
    /// # Errors
    ///
    /// Returns the reason for a refused snapshot. The cache is unchanged.
    pub fn apply(&self, push: &SnapshotPush) -> Result<SnapshotPushResult, SnapshotError> {
        let result = self.apply_inner(push);
        if let Some(metrics) = &self.metrics {
            match &result {
                Ok(_) => {
                    metrics.set_key_registry_revision(push.revision);
                    if let Some(seconds) = self.stale_seconds() {
                        #[allow(clippy::cast_precision_loss)]
                        metrics.set_key_registry_stale_seconds(seconds as f64);
                    }
                }
                Err(error) => metrics.record_key_registry_push_rejection(error.code()),
            }
        }
        result
    }

    fn apply_inner(&self, push: &SnapshotPush) -> Result<SnapshotPushResult, SnapshotError> {
        validate_push(push, &self.environment)?;
        self.check_snapshot_pepper(push)?;
        let usage = push.token_usage.as_ref().map(parse_usage).transpose()?;
        // Parse outside the snapshot write lock so a 10k-key refresh does not
        // pause concurrent authentication lookups.
        let initial_decision = {
            let guard = self.read();
            let cached = guard.as_ref().map(|s| s.revision);
            match revision_decision(cached, push.revision) {
                RevisionDecision::Refuse => {
                    return if cached.is_some_and(|current| push.revision < current) {
                        Err(SnapshotError::StaleRevision)
                    } else {
                        Err(SnapshotError::Invalid)
                    };
                }
                other => other,
            }
        };
        let parsed = match initial_decision {
            RevisionDecision::Refuse => unreachable!(),
            RevisionDecision::AlreadyHeld => None,
            RevisionDecision::Apply => Some(self.parse(push)?),
        };
        let (result, old_snapshot) = {
            let mut guard = self
                .snapshot
                .write()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let cached = guard.as_ref().map(|snapshot| snapshot.revision);
            match revision_decision(cached, push.revision) {
                RevisionDecision::Refuse => {
                    return if cached.is_some_and(|current| push.revision < current) {
                        Err(SnapshotError::StaleRevision)
                    } else {
                        Err(SnapshotError::Invalid)
                    };
                }
                RevisionDecision::AlreadyHeld => {
                    if let Some(snapshot) = guard.as_mut() {
                        snapshot.applied_at_unix = unix_time();
                    }
                    if let Some(usage) = &usage {
                        self.limits.apply_usage(usage);
                    }
                    (
                        SnapshotPushResult {
                            revision: push.revision,
                            cached_revision: push.revision,
                            accepted: 0,
                            skipped_pepper_mismatch: 0,
                            applied: false,
                        },
                        None,
                    )
                }
                RevisionDecision::Apply => {
                    let (mut snapshot, policies) = match parsed {
                        Some(parsed) => parsed,
                        None => self.parse(push)?,
                    };
                    if let Some(previous) = guard.as_ref() {
                        snapshot.pulled_at = previous.pulled_at;
                    }
                    let accepted = i64::try_from(snapshot.row_count).unwrap_or(i64::MAX);
                    let skipped = snapshot.pepper_mismatch_count;
                    let old = guard.replace(snapshot);
                    self.limits.replace_policies(policies);
                    if let Some(usage) = &usage {
                        self.limits.apply_usage(usage);
                    }
                    (
                        SnapshotPushResult {
                            revision: push.revision,
                            cached_revision: push.revision,
                            accepted,
                            skipped_pepper_mismatch: skipped,
                            applied: true,
                        },
                        old,
                    )
                }
            }
        };
        // Drop the replaced hash maps and notify subscribers outside the write lock.
        drop(old_snapshot);
        if result.applied {
            self.snapshot_version
                .send_modify(|version| *version = version.wrapping_add(1));
            if let Some(metrics) = &self.metrics {
                metrics.set_key_registry_pepper_mismatch_rows(
                    u64::try_from(result.skipped_pepper_mismatch).unwrap_or(0),
                );
            }
            tracing::info!(
                revision = result.revision,
                accepted = result.accepted,
                skipped_pepper_mismatch = result.skipped_pepper_mismatch,
                "applied a key registry snapshot"
            );
        }
        Ok(result)
    }

    /// Parse every row before anything is replaced, so one bad row refuses
    /// the whole snapshot. An `hmac-sha256` row that names another pepper is
    /// skipped and counted: a rotation can leave one old row behind.
    fn parse(
        &self,
        push: &SnapshotPush,
    ) -> Result<(Snapshot, HashMap<String, KeyPolicy>), SnapshotError> {
        let active_hint = push
            .keys
            .iter()
            .filter(|key| key.revoked_at.is_none())
            .count();
        let revoked_hint = push.keys.len().saturating_sub(active_hint);
        let mut active = KeyIndex {
            peppered: HashMap::with_capacity(active_hint),
            plain: HashMap::new(),
        };
        let mut revoked = KeyIndex {
            peppered: HashMap::with_capacity(revoked_hint),
            plain: HashMap::new(),
        };
        let mut active_key_ids = HashSet::with_capacity(active_hint);
        let mut row_count = 0;
        let mut policies = HashMap::new();
        let mut pepper_mismatch_count = 0;
        for key in &push.keys {
            parse_timestamp(&key.created_at)?;
            if let Some(revoked_at) = &key.revoked_at {
                parse_timestamp(revoked_at)?;
            }
            let hash = URL_SAFE_NO_PAD
                .decode(&key.key_hash)
                .map_err(|_| SnapshotError::Invalid)?;
            let policy = KeyPolicy {
                rate_limit: key.rate_limit,
                token_budget: key.token_budget,
                concurrency: key.concurrency,
            };
            if !policy.is_valid() {
                return Err(SnapshotError::Invalid);
            }
            match key.hash_algorithm {
                KeyHashAlgorithm::HmacSha256 => {
                    if !bool::from(
                        self.pepper_fingerprint
                            .as_bytes()
                            .ct_eq(key.pepper_fingerprint.as_bytes()),
                    ) {
                        pepper_mismatch_count += 1;
                        continue;
                    }
                }
                // A digest made under no pepper names none.
                KeyHashAlgorithm::Sha256 => {
                    if !key.pepper_fingerprint.is_empty() {
                        return Err(SnapshotError::Invalid);
                    }
                }
            }
            let index = if key.revoked_at.is_none() {
                if !policy.is_unlimited() {
                    policies.insert(key.id.clone(), policy);
                }
                active_key_ids.insert(key.id.clone());
                &mut active
            } else {
                &mut revoked
            };
            row_count += 1;
            // Keep counting duplicate and wrong-length rows as before. Only
            // a full digest could ever match a presented key.
            if let Ok(bytes) = hash.try_into() {
                let table = match key.hash_algorithm {
                    KeyHashAlgorithm::HmacSha256 => &mut index.peppered,
                    KeyHashAlgorithm::Sha256 => &mut index.plain,
                };
                table.entry(KeyDigest(bytes)).or_insert_with(|| CachedKey {
                    row: row_count,
                    id: key.id.clone(),
                });
            }
        }
        Ok((
            Snapshot {
                revision: push.revision,
                applied_at_unix: unix_time(),
                pulled_at: tokio::time::Instant::now(),
                active,
                revoked,
                active_key_ids,
                row_count,
                pepper_mismatch_count,
            },
            policies,
        ))
    }

    /// The tokens `key_id` used in its current budget window, as this
    /// replica sees them. `None` for a key without a budget.
    #[must_use]
    pub fn spent_tokens(&self, key_id: &str) -> Option<u64> {
        self.limits.spent_tokens(key_id, crate::usage::now_ms())
    }

    /// Refuse a snapshot whose envelope names another pepper: none of its
    /// rows could ever match, so applying it would replace a working cache
    /// with rows that authenticate nothing. An empty envelope fingerprint
    /// states nothing and keeps the per-row rule.
    fn check_snapshot_pepper(&self, push: &SnapshotPush) -> Result<(), SnapshotError> {
        if push.pepper_fingerprint.is_empty() {
            return Ok(());
        }
        let matches = bool::from(
            self.pepper_fingerprint
                .as_bytes()
                .ct_eq(push.pepper_fingerprint.as_bytes()),
        );
        if let Some(metrics) = &self.metrics {
            metrics.set_key_registry_pepper_mismatch(!matches);
        }
        if matches {
            return Ok(());
        }
        tracing::error!(
            expected = fingerprint_prefix(&self.pepper_fingerprint),
            received = fingerprint_prefix(&push.pepper_fingerprint),
            "refused a key registry snapshot: the pepper does not match"
        );
        Err(SnapshotError::PepperMismatch {
            expected: self.pepper_fingerprint.clone(),
            received: push.pepper_fingerprint.clone(),
        })
    }

    #[must_use]
    pub fn verify(&self, value: &str) -> Option<String> {
        self.read()
            .as_ref()?
            .active
            .find(value.as_bytes(), &self.pepper_mac)
    }

    #[must_use]
    pub fn verify_revoked(&self, value: &str) -> Option<String> {
        self.read()
            .as_ref()?
            .revoked
            .find(value.as_bytes(), &self.pepper_mac)
    }

    /// Classify a bearer against one snapshot under one read lock, computing
    /// each required digest at most once.
    #[must_use]
    pub fn verify_status(&self, value: &str) -> BearerStatus {
        let guard = self.read();
        let Some(snapshot) = guard.as_ref() else {
            return BearerStatus::Invalid;
        };
        let bytes = value.as_bytes();
        let need_peppered =
            !snapshot.active.peppered.is_empty() || !snapshot.revoked.peppered.is_empty();
        let need_plain = !snapshot.active.plain.is_empty() || !snapshot.revoked.plain.is_empty();
        let peppered = need_peppered.then(|| {
            let mut mac = self.pepper_mac.clone();
            mac.update(bytes);
            KeyDigest(mac.finalize().into_bytes().into())
        });
        let plain = need_plain.then(|| KeyDigest(Sha256::digest(bytes).into()));
        if let Some(id) = snapshot
            .active
            .find_digests(peppered.as_ref(), plain.as_ref())
        {
            return BearerStatus::Active(id);
        }
        if let Some(id) = snapshot
            .revoked
            .find_digests(peppered.as_ref(), plain.as_ref())
        {
            return BearerStatus::Revoked(id);
        }
        BearerStatus::Invalid
    }

    #[must_use]
    pub fn source_status(&self) -> SourceStatus {
        let guard = self.read();
        let snapshot = guard.as_ref();
        SourceStatus {
            cached_revision: snapshot.map(|snapshot| snapshot.revision),
            last_success_unix: snapshot.map(|snapshot| snapshot.applied_at_unix),
            stale_seconds: snapshot.map(|snapshot| {
                i64::try_from(snapshot.pulled_at.elapsed().as_secs()).unwrap_or(i64::MAX)
            }),
            row_count: snapshot.map_or(0, |snapshot| snapshot.row_count),
            pepper_mismatch_count: snapshot.map_or(0, |snapshot| snapshot.pepper_mismatch_count),
            pepper_fingerprint: self.pepper_fingerprint.clone(),
        }
    }

    fn read(&self) -> std::sync::RwLockReadGuard<'_, Option<Snapshot>> {
        self.snapshot
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}

impl ApiKeyVerifier for KeyStore {
    fn verify_bearer(&self, bearer: &str) -> Option<String> {
        self.verify(bearer)
    }

    fn verify_revoked_bearer(&self, bearer: &str) -> Option<String> {
        self.verify_revoked(bearer)
    }

    fn lookup<'a>(&'a self, bearer: &'a str) -> BoxFuture<'a, Result<Option<String>, NoAnswer>> {
        match &self.cloud {
            Some(cloud) => Box::pin(async move {
                Ok(cloud.lookup_with_limits(bearer).await?.map(|key| {
                    let limit_key = key.limit_key();
                    self.limits
                        .set_org_policy(&limit_key, key.limits, key.observed_at);
                    key.key_id
                }))
            }),
            None => Box::pin(std::future::ready(Ok(self.verify(bearer)))),
        }
    }

    fn authenticate_bearer<'a>(
        &'a self,
        bearer: &'a str,
    ) -> BoxFuture<'a, Result<BearerStatus, NoAnswer>> {
        match &self.cloud {
            Some(cloud) => Box::pin(async move {
                Ok(match cloud.lookup_with_limits(bearer).await? {
                    Some(key) => {
                        let limit_key = key.limit_key();
                        self.limits
                            .set_org_policy(&limit_key, key.limits, key.observed_at);
                        BearerStatus::Active(key.key_id)
                    }
                    None => BearerStatus::Invalid,
                })
            }),
            None => Box::pin(std::future::ready(Ok(self.verify_status(bearer)))),
        }
    }

    fn authenticate_with_limit_key<'a>(
        &'a self,
        bearer: &'a str,
    ) -> BoxFuture<'a, Result<AuthStatus, NoAnswer>> {
        match &self.cloud {
            Some(cloud) => Box::pin(async move {
                Ok(match cloud.lookup_with_limits(bearer).await? {
                    Some(key) => {
                        let limit_key = key.limit_key();
                        self.limits
                            .set_org_policy(&limit_key, key.limits, key.observed_at);
                        AuthStatus::Active(AuthenticatedKey {
                            key_id: key.key_id,
                            limit_key,
                        })
                    }
                    None => AuthStatus::Invalid,
                })
            }),
            None => Box::pin(std::future::ready(Ok(match self.verify_status(bearer) {
                BearerStatus::Active(key_id) => AuthStatus::Active(AuthenticatedKey {
                    limit_key: key_id.clone(),
                    key_id,
                }),
                BearerStatus::Revoked(key_id) => AuthStatus::Revoked(key_id),
                BearerStatus::Invalid => AuthStatus::Invalid,
            }))),
        }
    }

    fn is_ready(&self) -> bool {
        self.cloud.is_some() || self.cached_revision().is_some()
    }

    fn is_stale(&self) -> bool {
        KeyStore::is_stale(self)
    }

    fn subscribe_key_updates(&self) -> Option<watch::Receiver<u64>> {
        // Cloud keys have no snapshot, so no stream could find its key active.
        self.cloud
            .is_none()
            .then(|| KeyStore::subscribe_key_updates(self))
    }

    fn is_key_active(&self, key_id: &str) -> bool {
        KeyStore::is_key_active(self, key_id)
    }

    fn admit(&self, key_id: &str) -> Result<(), LimitRejection> {
        self.limits.admit(key_id, crate::usage::now_ms())
    }

    fn has_token_budget(&self, key_id: &str) -> bool {
        self.limits.has_token_budget(key_id)
    }

    fn record_tokens(&self, key_id: &str, tokens: u64) {
        self.limits
            .record_tokens(key_id, tokens, crate::usage::now_ms());
    }

    fn record_unreported_tokens(&self, key_id: &str, tokens: u64) {
        self.limits
            .record_unreported_tokens(key_id, tokens, crate::usage::now_ms());
    }

    fn concurrency(&self, key_id: &str) -> Option<usize> {
        self.limits
            .concurrency(key_id)
            .and_then(|limit| usize::try_from(limit).ok())
    }
}

/// The admin routes of the key store. They must be wrapped in the gateway's
/// admin request check (`crate::admin_auth`).
pub fn admin_router(store: Arc<KeyStore>) -> Router {
    Router::new()
        .route("/admin/v1/health", get(admin_health))
        .route("/admin/v1/api-keys/source", get(key_source))
        .route("/admin/v1/api-keys/snapshot", put(push_snapshot))
        .with_state(store)
}

async fn push_snapshot(
    State(store): State<Arc<KeyStore>>,
    Json(push): Json<SnapshotPush>,
) -> Response {
    match store.apply(&push) {
        Ok(result) => (StatusCode::OK, Json(result)).into_response(),
        Err(error) => error_response(&error),
    }
}

async fn key_source(State(store): State<Arc<KeyStore>>) -> Response {
    (StatusCode::OK, Json(store.source_status())).into_response()
}

async fn admin_health(State(store): State<Arc<KeyStore>>) -> impl IntoResponse {
    Json(serde_json::json!({
        "status": if store.is_ready() { "ready" } else { "key_registry_not_ready" },
        "cachedRevision": store.cached_revision(),
    }))
}

fn error_response(error: &SnapshotError) -> Response {
    let (status, message, detail) = match error {
        SnapshotError::Invalid => (StatusCode::BAD_REQUEST, "The request is invalid.", None),
        SnapshotError::StaleRevision => (
            StatusCode::CONFLICT,
            "The pushed snapshot revision is lower than the cached revision.",
            None,
        ),
        SnapshotError::PepperMismatch { expected, received } => (
            StatusCode::CONFLICT,
            "The pushed snapshot names a different pepper than the gateway holds.",
            Some(format!(
                "the gateway holds pepper {}, the snapshot names pepper {}",
                fingerprint_prefix(expected),
                fingerprint_prefix(received),
            )),
        ),
    };
    let mut body = serde_json::json!({"code": error.code(), "message": message});
    if let Some(detail) = detail {
        body["detail"] = serde_json::Value::String(detail);
    }
    (status, Json(body)).into_response()
}

/// The first 12 characters of a pepper fingerprint: enough to tell two
/// peppers apart in a log line, and the length the operator tools print.
fn fingerprint_prefix(fingerprint: &str) -> &str {
    let end = fingerprint
        .char_indices()
        .nth(FINGERPRINT_PREFIX_CHARACTERS)
        .map_or(fingerprint.len(), |(index, _)| index);
    &fingerprint[..end]
}

/// Parse the admin spend before anything changes, so a bad value refuses
/// the whole snapshot.
fn parse_usage(usage: &TokenUsage) -> Result<ParsedTokenUsage, SnapshotError> {
    let keys = usage
        .keys
        .iter()
        .map(|key| {
            Ok((
                key.id.clone(),
                parse_timestamp(&key.window_start)?,
                key.tokens,
            ))
        })
        .collect::<Result<_, SnapshotError>>()?;
    Ok(ParsedTokenUsage {
        as_of_unix: parse_timestamp(&usage.as_of)?,
        keys,
    })
}

fn parse_timestamp(value: &str) -> Result<i64, SnapshotError> {
    time::OffsetDateTime::parse(value, &time::format_description::well_known::Rfc3339)
        .map(time::OffsetDateTime::unix_timestamp)
        .map_err(|_| SnapshotError::Invalid)
}

fn pepper_fingerprint(pepper: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(PEPPER_FINGERPRINT_CONTEXT);
    hasher.update(pepper);
    hex::encode(hasher.finalize())
}

fn unix_time() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|duration| i64::try_from(duration.as_secs()).ok())
        .unwrap_or(0)
}
