//! API keys that Confidential Cloud keeps (`gateway.keySource: cloud`).
//!
//! The gateway asks Confidential Cloud's `GET /inference/whoami`, with the
//! key as the bearer token, which key record and org the key belongs to, and
//! serves only the keys of `allowed_orgs`, or of every org with `all_orgs`
//! (and of `monitoring_key_ids`). The key store (`crate::api_keys`) holds no snapshot then;
//! its limits apply the chart's per-key default to every key.
//!
//! - Only a string of an inference key's form (`ci_` and 43 base64url
//!   characters) is sent.
//! - An answer is kept for [`ANSWER_TTL`] under the key's SHA-256, so a
//!   revoked key stops within it; a key is never served past the `expiresAt`
//!   that Confidential Cloud answered.
//! - When Confidential Cloud gives no answer (not a `429`), a key it answered
//!   live within [`STALE_TTL`] stays live. Any other key gets no answer: `503`, not
//!   `401`, since the key may be fine.
//! - Credits pay for tokens. A gateway that serves only some orgs and reports
//!   no usage asks with `checkCredits=false` for every key, a monitoring key
//!   too, so none needs credits, and no billing system has to answer. Any
//!   other asks for them.
//! - `401` and `402` (a prepaid org out of credits) are refusals, as is a
//!   live key of an org that is not allowed, unless its record ID is one of
//!   `monitoring_key_ids` (the operator's monitoring keys). A `429` is no answer, and the
//!   stale answer is not used then, since a caller can cause it.
//! - Live answers of one key are ordered by when their check started. A
//!   refusal takes effect when it is kept: only a `200` from a check that
//!   started after that replaces it, so a `200` Cloud gave before a
//!   revocation cannot restore the key (one from a check that began before
//!   the refusal was kept is discarded).

use std::{
    collections::HashMap,
    net::IpAddr,
    sync::{Arc, Mutex},
    time::{Duration, Instant, SystemTime},
};

use reqwest::StatusCode;
use serde::Deserialize;
use sha2::{Digest, Sha256};
use tokio::sync::watch;

use crate::{
    NoAnswer,
    key_limits::{KeyPolicy, RateLimit},
};

pub const WHOAMI_PATH: &str = "/inference/whoami";
/// How long an answer is used without asking again.
pub const ANSWER_TTL: Duration = Duration::from_secs(60);
/// How long a live answer is used while Confidential Cloud gives none.
pub const STALE_TTL: Duration = Duration::from_secs(600);
/// A full cache is cleared.
const MAX_KEPT: usize = 100_000;
/// The largest whoami answer read; a larger one is no answer.
const MAX_ANSWER_BYTES: usize = 4_096;

/// The chart's `gateway.cloud`, in `GATEWAY_RUNTIME_CONFIG`.
#[derive(Clone, Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Config {
    /// Confidential Cloud's API origin, such as `https://api.example.com`.
    pub origin: String,
    /// The orgs whose keys are served: 1 to 64, or none with `all_orgs`.
    #[serde(default)]
    pub allowed_orgs: Vec<String>,
    /// Serve every org's live keys, as the shared endpoint does; each org is
    /// billed for its own keys' requests. Never with `allowed_orgs`, and only
    /// with a `rate_limit`, so no one key takes the whole shared capacity.
    #[serde(default)]
    pub all_orgs: bool,
    /// Keys served whatever their org: the operator's monitoring keys, by
    /// Cloud record ID (`ik-...`).
    #[serde(default)]
    pub monitoring_key_ids: Vec<String>,
    /// The limits of every key (`crate::key_limits`).
    #[serde(default)]
    pub rate_limit: Option<RateLimit>,
    #[serde(default)]
    pub concurrency: Option<u32>,
    /// Where usage reports go, and the location they name
    /// (`crate::cloud_usage`), when usage events are on.
    #[serde(default)]
    pub usage_url: Option<String>,
    #[serde(default)]
    pub location: Option<String>,
}

impl Config {
    #[must_use]
    pub fn policy(&self) -> KeyPolicy {
        KeyPolicy {
            rate_limit: self.rate_limit,
            token_budget: None,
            concurrency: self.concurrency,
        }
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Whoami {
    key_id: String,
    #[serde(default)]
    org_id: Option<String>,
    #[serde(default)]
    expires_at: Option<String>,
}

/// One kept answer: a live key's record ID and expiry, or `None` for a
/// refusal.
struct Answer {
    asked: Instant,
    key: Option<(String, Option<SystemTime>)>,
}

type RefreshResult = Result<Option<String>, NoAnswer>;
type InFlightMap = HashMap<[u8; 32], watch::Receiver<Option<RefreshResult>>>;

struct CloudKeysInner {
    http: reqwest::Client,
    whoami_url: url::Url,
    allowed_orgs: Vec<String>,
    all_orgs: bool,
    monitoring_key_ids: Vec<String>,
    answers: Mutex<HashMap<[u8; 32], Answer>>,
    in_flight: Mutex<InFlightMap>,
    /// When a full cache was last cleared. Taken only under the `answers`
    /// lock.
    cleared_at: Mutex<Option<Instant>>,
    /// When the newest `429` was seen. A live answer from a check that
    /// started no later is never used stale.
    limited_at: Mutex<Option<Instant>>,
    answer_ttl: Duration,
    stale_ttl: Duration,
}

pub struct CloudKeys {
    inner: Arc<CloudKeysInner>,
}

/// Removes an in-flight singleflight slot on drop (including cancellation).
struct InFlightGuard {
    inner: Arc<CloudKeysInner>,
    digest: [u8; 32],
}

impl Drop for InFlightGuard {
    fn drop(&mut self) {
        let mut map = self
            .inner
            .in_flight
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        map.remove(&self.digest);
    }
}

impl CloudKeys {
    /// `tls_ca_pem` and `connect_address` are for tests.
    ///
    /// # Errors
    ///
    /// Returns an error for an origin that is not `https`, no allowed org, an
    /// invalid limit, or an invalid CA.
    pub fn new(
        config: &Config,
        tls_ca_pem: Option<&str>,
        connect_address: Option<IpAddr>,
    ) -> Result<Self, String> {
        let mut whoami_url =
            url::Url::parse(&config.origin).map_err(|_| "invalid Confidential Cloud origin")?;
        let unique = |ids: &[String]| {
            ids.iter().collect::<std::collections::HashSet<_>>().len() == ids.len()
        };
        if whoami_url.scheme() != "https"
            || config.all_orgs != config.allowed_orgs.is_empty()
            || (config.all_orgs && config.rate_limit.is_none())
            || config.allowed_orgs.len() > 64
            || config.monitoring_key_ids.len() > 16
            || !unique(&config.allowed_orgs)
            || !unique(&config.monitoring_key_ids)
            || !config.policy().is_valid()
        {
            return Err(
                "Confidential Cloud keys need an https origin, 1 to 64 unique allowed orgs or all orgs, at most 16 unique monitoring keys and valid limits, and all orgs a per-key rate limit"
                    .into(),
            );
        }
        whoami_url.set_path(WHOAMI_PATH);
        if !config.all_orgs && config.usage_url.is_none() {
            whoami_url.set_query(Some("checkCredits=false"));
        }
        Ok(Self {
            inner: Arc::new(CloudKeysInner {
                http: crate::admin_client::https_client(
                    &whoami_url,
                    tls_ca_pem,
                    connect_address,
                    // 5 s to connect, 10 s in all (`https_client` doubles it):
                    // the bound on how long a check holds a request's permits.
                    Duration::from_secs(5),
                    None,
                )?,
                whoami_url,
                allowed_orgs: config.allowed_orgs.clone(),
                all_orgs: config.all_orgs,
                monitoring_key_ids: config.monitoring_key_ids.clone(),
                answers: Mutex::new(HashMap::new()),
                in_flight: Mutex::new(HashMap::new()),
                cleared_at: Mutex::new(None),
                limited_at: Mutex::new(None),
                answer_ttl: ANSWER_TTL,
                stale_ttl: STALE_TTL,
            }),
        })
    }

    /// Shorter answer times, for tests.
    #[must_use]
    pub fn with_ttls(mut self, answer_ttl: Duration, stale_ttl: Duration) -> Self {
        if let Some(inner) = Arc::get_mut(&mut self.inner) {
            inner.answer_ttl = answer_ttl;
            inner.stale_ttl = stale_ttl;
        }
        self
    }

    /// The record ID of a live key of an allowed org, or `None` for any
    /// other key.
    ///
    /// # Errors
    ///
    /// Returns [`NoAnswer`] when Confidential Cloud gives none.
    pub async fn lookup(&self, bearer: &str) -> Result<Option<String>, NoAnswer> {
        if !is_inference_key(bearer) {
            return Ok(None);
        }
        let digest: [u8; 32] = Sha256::digest(bearer.as_bytes()).into();
        if let Ok((kept, elapsed, is_live)) =
            self.inner.kept_meta(&digest, self.inner.answer_ttl, false)
        {
            // Proactively refresh active live keys in the last quarter of their
            // TTL so callers do not pay a synchronous whoami RTT on TTFT.
            if is_live && elapsed.saturating_mul(4) >= self.inner.answer_ttl.saturating_mul(3) {
                self.spawn_refresh(digest, bearer);
            }
            return Ok(kept);
        }
        // Coalesce concurrent refreshes for previously cached keys to prevent a
        // thundering herd at TTL expiry. Cold misses proceed independently so
        // an in-flight revocation never waits behind an older slow 200.
        if self.inner.has_entry(&digest) {
            enum Slot {
                Leader(watch::Sender<Option<RefreshResult>>, InFlightGuard),
                Follower(watch::Receiver<Option<RefreshResult>>),
            }
            let slot = {
                let mut map = self
                    .inner
                    .in_flight
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                if let Some(rx) = map.get(&digest) {
                    Slot::Follower(rx.clone())
                } else {
                    let (tx, rx) = watch::channel(None);
                    map.insert(digest, rx);
                    Slot::Leader(
                        tx,
                        InFlightGuard {
                            inner: Arc::clone(&self.inner),
                            digest,
                        },
                    )
                }
            };
            match slot {
                Slot::Follower(mut rx) => {
                    if let Ok(done) = rx.wait_for(Option::is_some).await
                        && let Some(result) = done.clone()
                    {
                        return result;
                    }
                    // Leader dropped before finishing; re-check cache or fall through.
                    if let Ok(kept) = self.kept(&digest, self.inner.answer_ttl, false) {
                        return Ok(kept);
                    }
                }
                Slot::Leader(tx, _guard) => {
                    let result = self.inner.fetch_and_store(digest, bearer).await;
                    let _ = tx.send(Some(result.clone()));
                    return result;
                }
            }
        }
        self.inner.fetch_and_store(digest, bearer).await
    }

    fn spawn_refresh(&self, digest: [u8; 32], bearer: &str) {
        let tx = {
            let mut map = self
                .inner
                .in_flight
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if map.contains_key(&digest) {
                return;
            }
            let (tx, rx) = watch::channel(None);
            map.insert(digest, rx);
            tx
        };
        let inner = Arc::clone(&self.inner);
        let bearer = bearer.to_owned();
        let guard = InFlightGuard {
            inner: Arc::clone(&inner),
            digest,
        };
        tokio::spawn(async move {
            let _guard = guard;
            let result = inner.fetch_and_store(digest, &bearer).await;
            let _ = tx.send(Some(result));
        });
    }

    #[cfg(test)]
    fn mark_limited(&self, at: Instant) {
        self.inner.mark_limited(at);
    }

    #[cfg(test)]
    fn stale(&self, digest: &[u8; 32]) -> Result<Option<String>, NoAnswer> {
        self.inner.stale(digest)
    }

    #[cfg(test)]
    fn complete(&self, digest: [u8; 32], answer: Answer) -> Result<Option<String>, NoAnswer> {
        self.inner.complete(digest, answer)
    }

    fn kept(
        &self,
        digest: &[u8; 32],
        age: Duration,
        live_only: bool,
    ) -> Result<Option<String>, NoAnswer> {
        self.inner.kept(digest, age, live_only)
    }

    #[cfg(test)]
    fn lock(&self) -> std::sync::MutexGuard<'_, HashMap<[u8; 32], Answer>> {
        self.inner.lock()
    }
}

impl CloudKeysInner {
    async fn fetch_and_store(
        &self,
        digest: [u8; 32],
        bearer: &str,
    ) -> Result<Option<String>, NoAnswer> {
        let asked = Instant::now();
        match self.ask(bearer).await {
            Ok(key) => self.complete(digest, Answer { asked, key }),
            Err(Unanswered::Down) => self.stale(&digest),
            // Cloud limits the gateway's address after refused keys, which a
            // caller can cause: no stale answer then, or a revoked key could
            // be kept alive, and none from before it later either.
            Err(Unanswered::Limited) => {
                // When the 429 is seen, not when its check began: a check
                // that started later may already have kept a 200 by now.
                self.mark_limited(Instant::now());
                Err(NoAnswer)
            }
        }
    }

    fn has_entry(&self, digest: &[u8; 32]) -> bool {
        self.lock().contains_key(digest)
    }

    /// Note a `429` seen at `at`.
    fn mark_limited(&self, at: Instant) {
        let mut limited_at = self
            .limited_at
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        *limited_at = Some(limited_at.map_or(at, |kept| kept.max(at)));
    }

    /// A kept live answer within the stale time, unless it comes from a
    /// check that started no later than a `429`: an older `200` that
    /// completes after the `429` must not outlive its minute.
    fn stale(&self, digest: &[u8; 32]) -> Result<Option<String>, NoAnswer> {
        let limited_at = *self
            .limited_at
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let asked = self.lock().get(digest).map(|kept| kept.asked);
        if asked.is_some_and(|asked| limited_at.is_some_and(|at| asked <= at)) {
            return Err(NoAnswer);
        }
        self.kept(digest, self.stale_ttl, true)
    }

    /// Keep a completed check's answer and return the decision. Live answers
    /// are ordered by when their check started. A refusal counts from when it
    /// is kept: only a 200 from a check that started after that replaces it,
    /// so a 200 that Cloud gave before a revocation cannot undo it. A full
    /// cache is cleared, which may drop a refusal: a live answer from a check
    /// that started before the clear is no answer (503).
    fn complete(&self, digest: [u8; 32], mut answer: Answer) -> Result<Option<String>, NoAnswer> {
        if answer.key.is_none() {
            answer.asked = Instant::now();
        }
        let mut answers = self.lock();
        let mut cleared_at = self
            .cleared_at
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let decision = live(&answer);
        if decision.is_some() && cleared_at.is_some_and(|at| answer.asked <= at) {
            return Err(NoAnswer);
        }
        if let Some(kept) = answers.get_mut(&digest) {
            if kept.asked < answer.asked {
                *kept = answer;
            }
            return Ok(live(kept));
        }
        if answers.len() >= MAX_KEPT {
            answers.clear();
            *cleared_at = Some(Instant::now());
        }
        answers.insert(digest, answer);
        Ok(decision)
    }

    fn kept(
        &self,
        digest: &[u8; 32],
        age: Duration,
        live_only: bool,
    ) -> Result<Option<String>, NoAnswer> {
        self.kept_meta(digest, age, live_only)
            .map(|(decision, _, _)| decision)
    }

    fn kept_meta(
        &self,
        digest: &[u8; 32],
        age: Duration,
        live_only: bool,
    ) -> Result<(Option<String>, Duration, bool), NoAnswer> {
        let answers = self.lock();
        // A kept live answer whose key has expired since is a refusal, also
        // in the stale window: the key is known to be expired (401, not 503).
        answers
            .get(digest)
            .and_then(|answer| {
                let elapsed = answer.asked.elapsed();
                if elapsed >= age || (live_only && answer.key.is_none()) {
                    return None;
                }
                let decision = live(answer);
                let is_live = decision.is_some();
                Some((decision, elapsed, is_live))
            })
            .ok_or(NoAnswer)
    }

    async fn ask(&self, bearer: &str) -> Result<Option<(String, Option<SystemTime>)>, Unanswered> {
        let response = self
            .http
            .get(self.whoami_url.clone())
            .bearer_auth(bearer)
            .send()
            .await
            .map_err(|_| Unanswered::Down)?;
        match response.status() {
            StatusCode::OK => {}
            StatusCode::UNAUTHORIZED | StatusCode::PAYMENT_REQUIRED => {
                return Ok(None);
            }
            StatusCode::TOO_MANY_REQUESTS => return Err(Unanswered::Limited),
            _ => return Err(Unanswered::Down),
        }
        let body = crate::admin_client::bounded_body(response, MAX_ANSWER_BYTES)
            .await
            .map_err(|_| Unanswered::Down)?;
        let whoami: Whoami = serde_json::from_slice(&body).map_err(|_| Unanswered::Down)?;
        // The record ID keys limits and log pseudonyms: a malformed one is
        // no answer, not a shared identity.
        if whoami.key_id.is_empty()
            || whoami.key_id.len() > 128
            || !whoami
                .key_id
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
        {
            return Err(Unanswered::Down);
        }
        let allowed = whoami.org_id.is_some_and(|org| {
            !org.is_empty() && (self.all_orgs || self.allowed_orgs.contains(&org))
        }) || self.monitoring_key_ids.contains(&whoami.key_id);
        let expires_at = match whoami.expires_at {
            Some(at) => Some(SystemTime::from(
                time::OffsetDateTime::parse(&at, &time::format_description::well_known::Rfc3339)
                    .map_err(|_| Unanswered::Down)?,
            )),
            None => None,
        };
        Ok(allowed.then_some((whoami.key_id, expires_at)))
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, HashMap<[u8; 32], Answer>> {
        self.answers
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}

/// Why a check got no answer.
enum Unanswered {
    /// No answer, a `5xx`, or an answer that is not a whoami.
    Down,
    /// `429`: Cloud limits the gateway's address.
    Limited,
}

/// A kept answer as a decision: the record ID of a live key before its
/// expiry, `None` for a refusal or an expired key.
fn live(answer: &Answer) -> Option<String> {
    answer.key.as_ref().and_then(|(key_id, expires_at)| {
        expires_at
            .is_none_or(|at| SystemTime::now() < at)
            .then(|| key_id.clone())
    })
}

fn is_inference_key(bearer: &str) -> bool {
    bearer.strip_prefix("ci_").is_some_and(|body| {
        body.len() == 43
            && body
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn keys() -> CloudKeys {
        let config = Config {
            origin: "https://cloud.test".into(),
            allowed_orgs: vec!["org-tenant".into()],
            all_orgs: false,
            monitoring_key_ids: Vec::new(),
            rate_limit: None,
            concurrency: None,
            usage_url: None,
            location: None,
        };
        CloudKeys::new(&config, None, None).unwrap_or_else(|_| unreachable!())
    }

    #[test]
    fn a_200_from_a_check_begun_before_a_refusal_was_kept_cannot_undo_it() {
        let keys = keys();
        let before = Instant::now()
            .checked_sub(Duration::from_millis(10))
            .unwrap_or_else(Instant::now);
        // The refused check began after the other one but its 401 came first.
        let refusal = Answer {
            asked: before + Duration::from_millis(1),
            key: None,
        };
        assert_eq!(keys.complete([1; 32], refusal), Ok(None));
        let delayed = Answer {
            asked: before + Duration::from_millis(2),
            key: Some(("ik-live".to_owned(), None)),
        };
        assert_eq!(keys.complete([1; 32], delayed), Ok(None));
        std::thread::sleep(Duration::from_millis(5));
        let later = Answer {
            asked: Instant::now(),
            key: Some(("ik-live".to_owned(), None)),
        };
        assert_eq!(keys.complete([1; 32], later), Ok(Some("ik-live".into())));
    }

    #[test]
    fn an_expired_key_is_refused_in_the_stale_window() {
        let keys = keys();
        let asked = Instant::now()
            .checked_sub(ANSWER_TTL + Duration::from_secs(1))
            .unwrap_or_else(Instant::now);
        let expired = SystemTime::now()
            .checked_sub(Duration::from_secs(1))
            .unwrap_or(SystemTime::UNIX_EPOCH);
        keys.lock().insert(
            [1; 32],
            Answer {
                asked,
                key: Some(("ik-live".to_owned(), Some(expired))),
            },
        );
        assert_eq!(keys.stale(&[1; 32]), Ok(None));
        assert_eq!(keys.stale(&[2; 32]), Err(NoAnswer));
    }

    fn fill(keys: &CloudKeys, asked: Instant, count: usize) {
        let mut answers = keys.lock();
        for (_, n) in (0..count).zip(0_u64..) {
            let mut digest = [0xff; 32];
            digest[..8].copy_from_slice(&n.to_be_bytes());
            answers.insert(digest, Answer { asked, key: None });
        }
    }

    #[test]
    fn the_org_and_monitoring_key_lists_are_bounded_and_unique() {
        let config = |orgs: usize, monitors: usize, repeat: bool| Config {
            origin: "https://cloud.test".into(),
            allowed_orgs: (0..orgs)
                .map(|n| format!("org-{}", if repeat { 0 } else { n }))
                .collect(),
            all_orgs: false,
            monitoring_key_ids: (0..monitors).map(|n| format!("ik-{n}")).collect(),
            rate_limit: None,
            concurrency: None,
            usage_url: None,
            location: None,
        };
        assert!(CloudKeys::new(&config(64, 16, false), None, None).is_ok());
        let all = |orgs| Config {
            all_orgs: true,
            rate_limit: Some(RateLimit {
                requests_per_minute: 60,
                burst: None,
            }),
            ..config(orgs, 0, false)
        };
        assert!(CloudKeys::new(&all(0), None, None).is_ok());
        assert!(CloudKeys::new(&all(1), None, None).is_err());
        // Every org's keys only with a limit per key.
        let unlimited = Config {
            rate_limit: None,
            ..all(0)
        };
        assert!(CloudKeys::new(&unlimited, None, None).is_err());
        for bad in [
            config(0, 0, false),
            config(65, 0, false),
            config(1, 17, false),
            config(2, 0, true),
        ] {
            assert!(CloudKeys::new(&bad, None, None).is_err());
        }
    }

    #[test]
    fn only_a_gateway_of_some_orgs_without_usage_reports_asks_for_no_credits() {
        let asks = |all_orgs: bool, usage: bool| {
            let config = Config {
                origin: "https://cloud.test".into(),
                allowed_orgs: if all_orgs {
                    Vec::new()
                } else {
                    vec!["org-tenant".into()]
                },
                all_orgs,
                monitoring_key_ids: Vec::new(),
                rate_limit: Some(RateLimit {
                    requests_per_minute: 60,
                    burst: None,
                }),
                concurrency: None,
                usage_url: usage.then(|| "https://usage.test/inference/usage".into()),
                location: usage.then(|| "here".into()),
            };
            let keys = CloudKeys::new(&config, None, None).unwrap_or_else(|_| unreachable!());
            keys.inner.whoami_url.to_string()
        };
        let whoami = "https://cloud.test/inference/whoami";
        assert_eq!(asks(false, false), format!("{whoami}?checkCredits=false"));
        assert_eq!(asks(false, true), whoami);
        assert_eq!(asks(true, false), whoami);
        assert_eq!(asks(true, true), whoami);
    }

    #[test]
    fn an_older_200_that_completes_after_a_429_is_never_used_stale() {
        // Explicit instants, no sleeps: the stale check reads only `asked`.
        let keys = keys();
        let ago = |ms| {
            Instant::now()
                .checked_sub(Duration::from_millis(ms))
                .unwrap_or_else(Instant::now)
        };
        let live = || Some(("ik-live".to_owned(), None));
        keys.mark_limited(ago(50));
        let older = Answer {
            asked: ago(100),
            key: live(),
        };
        assert_eq!(keys.complete([1; 32], older), Ok(Some("ik-live".into())));
        assert_eq!(keys.stale(&[1; 32]), Err(NoAnswer));
        // A check that started after the 429 is used stale again.
        let newer = Answer {
            asked: ago(20),
            key: live(),
        };
        assert_eq!(keys.complete([1; 32], newer), Ok(Some("ik-live".into())));
        assert_eq!(keys.stale(&[1; 32]), Ok(Some("ik-live".into())));
    }

    #[test]
    fn an_older_200_never_undoes_a_newer_refusal() {
        let live_key = || Some(("ik-live".to_owned(), None));
        let keys = keys();
        // Explicit offsets: consecutive Instant::now() calls can be equal.
        let earlier = Instant::now()
            .checked_sub(Duration::from_millis(10))
            .unwrap_or_else(Instant::now);
        let refusal = Answer {
            asked: Instant::now(),
            key: None,
        };
        assert_eq!(keys.complete([1; 32], refusal), Ok(None));
        let older = Answer {
            asked: earlier,
            key: live_key(),
        };
        assert_eq!(keys.complete([1; 32], older), Ok(None));
        // A full cache is cleared, refusal included: a 200 from a check that
        // started before the clear is no answer; a later check decides.
        fill(&keys, Instant::now(), MAX_KEPT);
        let other = Answer {
            asked: Instant::now(),
            key: None,
        };
        assert_eq!(keys.complete([2; 32], other), Ok(None));
        assert_eq!(keys.lock().len(), 1);
        let older = Answer {
            asked: earlier,
            key: live_key(),
        };
        assert_eq!(keys.complete([1; 32], older), Err(NoAnswer));
        let newer = Answer {
            asked: Instant::now() + Duration::from_millis(1),
            key: live_key(),
        };
        assert_eq!(keys.complete([1; 32], newer), Ok(Some("ik-live".into())));
    }

    #[test]
    fn a_newer_refusal_replaces_a_kept_live_answer() {
        let keys = keys();
        let live = Answer {
            asked: Instant::now()
                .checked_sub(Duration::from_millis(10))
                .unwrap_or_else(Instant::now),
            key: Some(("ik-live".to_owned(), None)),
        };
        assert_eq!(keys.complete([1; 32], live), Ok(Some("ik-live".into())));
        let refusal = Answer {
            asked: Instant::now(),
            key: None,
        };
        assert_eq!(keys.complete([1; 32], refusal), Ok(None));
        assert_eq!(keys.kept(&[1; 32], ANSWER_TTL, false), Ok(None));
    }
}
