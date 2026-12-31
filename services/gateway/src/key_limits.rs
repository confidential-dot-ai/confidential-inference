//! Per-key request rate limits and token budgets.
//!
//! The admin sets both limits on one key row of the key snapshot
//! (`crate::key_registry`). An absent or `null` limit means "no limit", so a
//! snapshot from an older admin keeps every key unlimited.
//!
//! ## Request rate limit (`rateLimit`)
//!
//! A token bucket per key: it holds at most `burst` requests (default:
//! `requestsPerMinute`) and refills at `requestsPerMinute / 60` requests per
//! second. Each gateway replica holds its own buckets in memory. The gateway
//! has no shared state, so `N` replicas admit up to `N` times the limit. A
//! restart refills the bucket.
//!
//! ## Concurrency (`concurrency`)
//!
//! The largest number of requests of the key in flight on each gateway
//! replica, counted from before the body is read. It replaces the
//! deployment's `perKeyConcurrency` for this key, higher or lower, so one
//! high-volume key can get more room than the others. A full key gets
//! `429 inference_capacity` with `Retry-After`, like any other full slot
//! (`crate::protection`).
//!
//! ## Token budget (`tokenBudget`)
//!
//! The largest number of tokens (input plus output, as the usage events
//! report them) one key may use in one UTC calendar window (`day` or
//! `month`). The gateway refuses a new request when the key has used the
//! whole budget. It does not stop a request in flight, so the last requests
//! of a window can go over the budget.
//!
//! The gateway learns the spend from two sources:
//!
//! - The admin: the `tokenUsage` part of each snapshot holds, per key, the
//!   tokens of all usage events the admin stored for the current window at
//!   time `asOf`. This includes the events of all replicas and of earlier
//!   gateway processes, so the count survives restarts and is the same on
//!   every replica.
//! - This replica: the tokens of each request it finished, so the count
//!   moves between two pulls (30 s). After the gateway applies a newer
//!   `asOf`, it forgets its own tokens from before `asOf` minus
//!   [`USAGE_GRACE_SECONDS`]: the admin counts them now. The grace keeps
//!   events that were still in the usage queue at `asOf`. An event in both
//!   counts makes the spend too high for a short time, never too low.
//!   Tokens that no event carries (a response from an unapproved model,
//!   `crate::usage::Observation::model_mismatch`) stay until the window
//!   ends, the process restarts, or a snapshot removes the key's budget or
//!   changes its window.
//!
//! The spend of other replicas since the last pull is not visible. The
//! overshoot is at most the tokens all replicas use in one pull interval
//! plus one usage delivery interval, plus the requests in flight, plus the
//! unreported tokens this replica does not hold: other replicas never see
//! them, and a restart drops them.
//!
//! Without usage events (`GATEWAY_USAGE_ENABLED=false`) the admin has no
//! data and this replica counts nothing, so the gateway cannot enforce a
//! budget. It then refuses every request of a key with a budget
//! ([`LimitRejection::SpendNotRecorded`]); keys without a budget are served.

use std::{
    collections::{HashMap, VecDeque},
    sync::Mutex,
    time::Instant,
};

use serde::{Deserialize, Serialize};

/// The largest `requestsPerMinute` and `burst` the gateway accepts.
pub const MAX_REQUESTS_PER_MINUTE: u32 = 1_000_000;
/// The largest per-key `concurrency` the gateway accepts.
pub const MAX_KEY_CONCURRENCY: u32 = 65_536;
/// The largest token budget: it stays a safe integer in JavaScript.
pub const MAX_BUDGET_TOKENS: u64 = 1_000_000_000_000_000;
/// Local tokens recorded up to this many seconds before the admin's `asOf`
/// stay in the local count. The gateway sends usage every 5 s.
pub const USAGE_GRACE_SECONDS: i64 = 30;
/// At this many buckets, a new key first drops the refilled ones.
const MAX_BUCKETS: usize = 100_000;
/// At this many per-org override rows, a new Cloud org clears the map; each
/// request re-applies its org's cached limits before admission.
const MAX_POLICIES: usize = 100_000;
/// Local tokens older than this merge into one total per key.
const RECENT_SECONDS: i64 = 600;
const DAY_SECONDS: i64 = 86_400;

/// The request rate limit of one key.
#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct RateLimit {
    pub requests_per_minute: u32,
    /// The largest number of requests the key can send at once after an
    /// idle period. Absent: `requests_per_minute`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub burst: Option<u32>,
}

/// The calendar window of a token budget, in UTC.
#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum BudgetWindow {
    Day,
    Month,
}

/// The token budget of one key.
#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct TokenBudget {
    pub tokens: u64,
    pub window: BudgetWindow,
}

/// The spend the admin measured, in the snapshot envelope.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct TokenUsage {
    /// The admin's time of the count (RFC 3339).
    pub as_of: String,
    pub keys: Vec<KeyTokenUsage>,
}

/// The tokens one key used in its current budget window.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct KeyTokenUsage {
    pub id: String,
    /// The start of the window the count is for (RFC 3339).
    pub window_start: String,
    pub tokens: u64,
}

/// The limits of one key.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct KeyPolicy {
    pub rate_limit: Option<RateLimit>,
    pub token_budget: Option<TokenBudget>,
    pub concurrency: Option<u32>,
}

impl KeyPolicy {
    /// Check the value ranges.
    #[must_use]
    pub fn is_valid(&self) -> bool {
        let rate = self.rate_limit.is_none_or(|rate| {
            (1..=MAX_REQUESTS_PER_MINUTE).contains(&rate.requests_per_minute)
                && rate
                    .burst
                    .is_none_or(|burst| (1..=MAX_REQUESTS_PER_MINUTE).contains(&burst))
        });
        let budget = self
            .token_budget
            .is_none_or(|budget| (1..=MAX_BUDGET_TOKENS).contains(&budget.tokens));
        let concurrency = self
            .concurrency
            .is_none_or(|limit| (1..=MAX_KEY_CONCURRENCY).contains(&limit));
        rate && budget && concurrency
    }

    #[must_use]
    pub(crate) fn is_unlimited(&self) -> bool {
        self.rate_limit.is_none() && self.token_budget.is_none() && self.concurrency.is_none()
    }
}

/// The admin spend in a form the gateway can use.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParsedTokenUsage {
    pub as_of_unix: i64,
    pub keys: Vec<(String, i64, u64)>,
}

/// Why the gateway refused a request before it went upstream. Each answer
/// is `429`; all but [`Self::SpendNotRecorded`] carry `Retry-After`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LimitRejection {
    /// The request rate limit refused the request.
    RateLimited { retry_after_seconds: u64 },
    /// The key used its whole token budget for this window.
    TokenBudgetExhausted { retry_after_seconds: u64 },
    /// The key has a token budget, but the gateway records no usage, so it
    /// cannot count the spend.
    SpendNotRecorded,
}

struct Bucket {
    level: f64,
    updated_ms: u64,
}

#[derive(Default)]
struct LocalSpend {
    window_start: i64,
    /// Tokens per second, newest at the back.
    recent: VecDeque<(i64, u64)>,
    older: u64,
    older_until: i64,
    /// Tokens no usage event carries. The admin never counts them, so a
    /// newer `asOf` keeps them.
    unreported: u64,
}

impl LocalSpend {
    fn total(&self) -> u64 {
        self.recent.iter().fold(
            self.older.saturating_add(self.unreported),
            |sum, (_, tokens)| sum.saturating_add(*tokens),
        )
    }
}

#[derive(Default)]
struct Inner {
    policies: HashMap<String, KeyPolicy>,
    /// Monotonic time of the newest whoami check applied per Cloud org limiter
    /// key, so a warm cache hit from another key of the same org cannot revert
    /// a newer org limit update or clear.
    policy_observed_at: HashMap<String, Instant>,
    /// Monotonic floor set whenever the Cloud policy map clears at
    /// `MAX_POLICIES`, so pre-eviction warm cache hits cannot reinstate
    /// superseded overrides.
    min_observed_at: Option<Instant>,
    buckets: HashMap<String, Bucket>,
    local: HashMap<String, LocalSpend>,
    admin: HashMap<String, (i64, u64)>,
    usage_as_of: Option<i64>,
    /// The default limits of an org without an override (Confidential Cloud).
    default: KeyPolicy,
}

/// The limit state of one gateway replica.
#[derive(Default)]
pub struct KeyLimits {
    inner: Mutex<Inner>,
}

impl KeyLimits {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Set the limits of every key that has none of its own.
    pub fn set_default(&self, policy: KeyPolicy) {
        self.lock().default = policy;
    }

    /// Set or clear one org's Cloud limits (from `/inference/whoami` optional
    /// `limits`). Any omitted field falls back to the default policy. Updates
    /// are ordered by `observed_at` (when the whoami check started), so a warm
    /// cache hit on another key in the same org cannot revert a newer org
    /// limit update or clear. An org whose rate limit stays keeps its bucket
    /// level, capped at the new burst, so a refresh never refills a bucket.
    pub fn set_org_policy(&self, limit_key: &str, policy: Option<KeyPolicy>, observed_at: Instant) {
        let mut inner = self.lock();
        if inner
            .min_observed_at
            .is_some_and(|floor| observed_at < floor)
        {
            return;
        }
        if inner
            .policy_observed_at
            .get(limit_key)
            .is_some_and(|last_observed| observed_at < *last_observed)
        {
            return;
        }
        if inner.policy_observed_at.len() >= MAX_POLICIES
            && !inner.policy_observed_at.contains_key(limit_key)
        {
            inner.policy_observed_at.clear();
            inner.policies.clear();
            inner.min_observed_at = Some(Instant::now());
        }
        inner
            .policy_observed_at
            .insert(limit_key.to_owned(), observed_at);
        let effective = match policy {
            Some(override_policy) => KeyPolicy {
                rate_limit: override_policy.rate_limit.or(inner.default.rate_limit),
                token_budget: override_policy.token_budget.or(inner.default.token_budget),
                concurrency: override_policy.concurrency.or(inner.default.concurrency),
            },
            None => inner.default,
        };
        if effective == inner.default {
            if inner.policies.remove(limit_key).is_none() {
                return;
            }
        } else if inner.policies.get(limit_key) == Some(&effective) {
            return;
        } else {
            if inner.policies.len() >= MAX_POLICIES && !inner.policies.contains_key(limit_key) {
                inner.policies.clear();
                inner.policy_observed_at.clear();
                inner.min_observed_at = Some(Instant::now());
                inner
                    .policy_observed_at
                    .insert(limit_key.to_owned(), observed_at);
            }
            inner.policies.insert(limit_key.to_owned(), effective);
        }
        match effective.rate_limit {
            Some(rate) => {
                if let Some(bucket) = inner.buckets.get_mut(limit_key) {
                    bucket.level = bucket.level.min(capacity(rate));
                }
            }
            None => {
                inner.buckets.remove(limit_key);
            }
        }
    }

    /// Replace the limits of every key. Keys without limits are not kept.
    /// A key whose rate limit stays keeps its bucket level, capped at the
    /// new burst, so a new snapshot does not refill a bucket.
    pub fn replace_policies(&self, policies: HashMap<String, KeyPolicy>) {
        let mut inner = self.lock();
        let policies: HashMap<_, _> = policies
            .into_iter()
            .filter(|(_, policy)| !policy.is_unlimited())
            .collect();
        inner.buckets.retain(|id, bucket| {
            let Some(rate) = policies.get(id).and_then(|policy| policy.rate_limit) else {
                return false;
            };
            bucket.level = bucket.level.min(capacity(rate));
            true
        });
        inner
            .local
            .retain(|id, _| policies.get(id).is_some_and(|p| p.token_budget.is_some()));
        inner.policies = policies;
    }

    /// Apply the admin spend when it is newer than the spend held.
    /// Returns `false` for an older or equal `asOf`.
    pub fn apply_usage(&self, usage: &ParsedTokenUsage) -> bool {
        let mut inner = self.lock();
        if inner
            .usage_as_of
            .is_some_and(|held| held >= usage.as_of_unix)
        {
            return false;
        }
        inner.usage_as_of = Some(usage.as_of_unix);
        inner.admin = usage
            .keys
            .iter()
            .map(|(id, window_start, tokens)| (id.clone(), (*window_start, *tokens)))
            .collect();
        let cutoff = usage.as_of_unix - USAGE_GRACE_SECONDS;
        for spend in inner.local.values_mut() {
            spend.recent.retain(|(second, _)| *second >= cutoff);
            if spend.older_until < cutoff {
                spend.older = 0;
            }
        }
        true
    }

    /// Admit or refuse one request of `key_id` at `now_ms` (Unix ms).
    /// The budget is checked first, so a refused request takes no rate
    /// token.
    ///
    /// # Errors
    ///
    /// Returns the limit that refused the request.
    pub fn admit(&self, key_id: &str, now_ms: u64) -> Result<(), LimitRejection> {
        let mut inner = self.lock();
        let policy = inner.policies.get(key_id).copied().unwrap_or(inner.default);
        let now = i64::try_from(now_ms / 1_000).unwrap_or(i64::MAX);
        if let Some(budget) = policy.token_budget {
            let window_start = window_start(budget.window, now);
            if inner.spent(key_id, window_start) >= budget.tokens {
                let end = window_end(budget.window, now);
                return Err(LimitRejection::TokenBudgetExhausted {
                    retry_after_seconds: u64::try_from(end - now).unwrap_or(1).max(1),
                });
            }
        }
        if let Some(rate) = policy.rate_limit {
            if inner.buckets.len() >= MAX_BUCKETS && !inner.buckets.contains_key(key_id) {
                inner.drop_full_buckets(now_ms);
            }
            let capacity = capacity(rate);
            let per_ms = f64::from(rate.requests_per_minute) / 60_000.0;
            let bucket = if let Some(bucket) = inner.buckets.get_mut(key_id) {
                bucket
            } else {
                inner.buckets.entry(key_id.to_owned()).or_insert(Bucket {
                    level: capacity,
                    updated_ms: now_ms,
                })
            };
            #[allow(clippy::cast_precision_loss)]
            let elapsed = now_ms.saturating_sub(bucket.updated_ms) as f64;
            bucket.level = elapsed.mul_add(per_ms, bucket.level).min(capacity);
            bucket.updated_ms = bucket.updated_ms.max(now_ms);
            if bucket.level >= 1.0 {
                bucket.level -= 1.0;
            } else {
                let wait_ms = (1.0 - bucket.level) / per_ms;
                #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
                let seconds = (wait_ms / 1_000.0).ceil().max(1.0) as u64;
                return Err(LimitRejection::RateLimited {
                    retry_after_seconds: seconds,
                });
            }
        }
        Ok(())
    }

    /// Whether the row of `key_id` sets a token budget.
    #[must_use]
    pub fn has_token_budget(&self, key_id: &str) -> bool {
        self.lock()
            .policies
            .get(key_id)
            .is_some_and(|policy| policy.token_budget.is_some())
    }

    /// The concurrency of `key_id` when its row sets one.
    #[must_use]
    pub fn concurrency(&self, key_id: &str) -> Option<u32> {
        let inner = self.lock();
        inner
            .policies
            .get(key_id)
            .unwrap_or(&inner.default)
            .concurrency
    }

    /// Count the tokens of one finished request of `key_id`.
    pub fn record_tokens(&self, key_id: &str, tokens: u64, now_ms: u64) {
        self.charge(key_id, tokens, now_ms, true);
    }

    /// Count tokens of `key_id` that no usage event carries. A newer admin
    /// count keeps them; the window end, a restart, or a policy without a
    /// budget or with another window drops them.
    pub fn record_unreported_tokens(&self, key_id: &str, tokens: u64, now_ms: u64) {
        self.charge(key_id, tokens, now_ms, false);
    }

    fn charge(&self, key_id: &str, tokens: u64, now_ms: u64, reported: bool) {
        if tokens == 0 {
            return;
        }
        let mut inner = self.lock();
        let Some(budget) = inner
            .policies
            .get(key_id)
            .and_then(|policy| policy.token_budget)
        else {
            return;
        };
        let now = i64::try_from(now_ms / 1_000).unwrap_or(i64::MAX);
        let window_start = window_start(budget.window, now);
        let spend = inner.local.entry(key_id.to_owned()).or_default();
        if spend.window_start != window_start {
            *spend = LocalSpend {
                window_start,
                ..LocalSpend::default()
            };
        }
        if !reported {
            spend.unreported = spend.unreported.saturating_add(tokens);
            return;
        }
        match spend.recent.back_mut() {
            Some((second, value)) if *second == now => *value = value.saturating_add(tokens),
            _ => spend.recent.push_back((now, tokens)),
        }
        while let Some(&(second, value)) = spend.recent.front() {
            if second >= now - RECENT_SECONDS {
                break;
            }
            spend.recent.pop_front();
            spend.older = spend.older.saturating_add(value);
            spend.older_until = spend.older_until.max(second);
        }
    }

    /// The tokens `key_id` used in its current window, as this replica
    /// sees them.
    #[must_use]
    pub fn spent_tokens(&self, key_id: &str, now_ms: u64) -> Option<u64> {
        let inner = self.lock();
        let budget = inner.policies.get(key_id)?.token_budget?;
        let now = i64::try_from(now_ms / 1_000).unwrap_or(i64::MAX);
        Some(inner.spent(key_id, window_start(budget.window, now)))
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Inner> {
        self.inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}

impl Inner {
    /// Drop the buckets that have refilled: a full bucket is the state a new
    /// one starts in, so nothing is lost. Cloud keys have no snapshot that
    /// prunes the buckets of keys gone.
    fn drop_full_buckets(&mut self, now_ms: u64) {
        let Self {
            buckets,
            policies,
            default,
            ..
        } = self;
        buckets.retain(|id, bucket| {
            let Some(rate) = policies.get(id).unwrap_or(default).rate_limit else {
                return false;
            };
            #[allow(clippy::cast_precision_loss)]
            let elapsed = now_ms.saturating_sub(bucket.updated_ms) as f64;
            let per_ms = f64::from(rate.requests_per_minute) / 60_000.0;
            elapsed.mul_add(per_ms, bucket.level) < capacity(rate)
        });
    }

    fn spent(&self, key_id: &str, window_start: i64) -> u64 {
        let admin = self
            .admin
            .get(key_id)
            .filter(|(start, _)| *start == window_start)
            .map_or(0, |(_, tokens)| *tokens);
        let local = self
            .local
            .get(key_id)
            .filter(|spend| spend.window_start == window_start)
            .map_or(0, LocalSpend::total);
        admin.saturating_add(local)
    }
}

fn capacity(rate: RateLimit) -> f64 {
    f64::from(rate.burst.unwrap_or(rate.requests_per_minute))
}

/// The start of the UTC window that holds `unix` (seconds).
#[must_use]
pub fn window_start(window: BudgetWindow, unix: i64) -> i64 {
    match window {
        BudgetWindow::Day => unix.div_euclid(DAY_SECONDS) * DAY_SECONDS,
        BudgetWindow::Month => {
            let Ok(moment) = time::OffsetDateTime::from_unix_timestamp(unix) else {
                return unix;
            };
            time::Date::from_calendar_date(moment.year(), moment.month(), 1)
                .map_or(unix, |date| date.midnight().assume_utc().unix_timestamp())
        }
    }
}

/// The end of the UTC window that holds `unix` (seconds).
#[must_use]
pub fn window_end(window: BudgetWindow, unix: i64) -> i64 {
    match window {
        BudgetWindow::Day => window_start(window, unix) + DAY_SECONDS,
        BudgetWindow::Month => {
            let Ok(moment) = time::OffsetDateTime::from_unix_timestamp(unix) else {
                return unix + DAY_SECONDS;
            };
            let (year, month) = if moment.month() == time::Month::December {
                (moment.year() + 1, time::Month::January)
            } else {
                (moment.year(), moment.month().next())
            };
            time::Date::from_calendar_date(year, month, 1).map_or(unix + DAY_SECONDS, |date| {
                date.midnight().assume_utc().unix_timestamp()
            })
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const KEY: &str = "key_limited";
    /// 2026-11-13T12:00:00Z.
    const NOON: u64 = 1_794_571_200_000;

    fn limits(policy: KeyPolicy) -> KeyLimits {
        let limits = KeyLimits::new();
        limits.replace_policies(HashMap::from([(KEY.to_owned(), policy)]));
        limits
    }

    fn rate(requests_per_minute: u32, burst: Option<u32>) -> KeyPolicy {
        KeyPolicy {
            rate_limit: Some(RateLimit {
                requests_per_minute,
                burst,
            }),
            token_budget: None,
            concurrency: None,
        }
    }

    fn budget(tokens: u64, window: BudgetWindow) -> KeyPolicy {
        KeyPolicy {
            rate_limit: None,
            token_budget: Some(TokenBudget { tokens, window }),
            concurrency: None,
        }
    }

    #[test]
    fn a_concurrency_is_kept_and_checked() {
        let policy = KeyPolicy {
            concurrency: Some(512),
            ..KeyPolicy::default()
        };
        assert!(policy.is_valid());
        let limits = limits(policy);
        assert_eq!(limits.concurrency(KEY), Some(512));
        assert_eq!(limits.concurrency("key_other"), None);
        assert_eq!(limits.admit(KEY, NOON), Ok(()));
        for concurrency in [0, MAX_KEY_CONCURRENCY + 1] {
            assert!(
                !KeyPolicy {
                    concurrency: Some(concurrency),
                    ..KeyPolicy::default()
                }
                .is_valid()
            );
        }
    }

    #[test]
    fn only_a_key_with_a_budget_has_one() {
        let limits = KeyLimits::new();
        limits.replace_policies(HashMap::from([
            (KEY.to_owned(), budget(10, BudgetWindow::Day)),
            ("key_rate".to_owned(), rate(60, None)),
        ]));
        assert!(limits.has_token_budget(KEY));
        assert!(!limits.has_token_budget("key_rate"));
        assert!(!limits.has_token_budget("key_other"));
    }

    #[test]
    fn a_key_without_its_own_limits_gets_the_default() {
        let limits = limits(budget(1_000, BudgetWindow::Day));
        limits.set_default(KeyPolicy {
            concurrency: Some(8),
            ..rate(60, Some(1))
        });
        assert_eq!(limits.concurrency("key_other"), Some(8));
        assert_eq!(limits.admit("key_other", NOON), Ok(()));
        assert!(limits.admit("key_other", NOON).is_err());
        // A key with a row of its own keeps it.
        assert_eq!(limits.concurrency(KEY), None);
        assert_eq!(limits.admit(KEY, NOON), Ok(()));
        assert_eq!(limits.admit(KEY, NOON), Ok(()));
    }

    #[test]
    fn refilled_buckets_make_room_for_new_keys() {
        let limits = KeyLimits::new();
        limits.set_default(rate(60, Some(1)));
        for n in 0..MAX_BUCKETS {
            assert_eq!(limits.admit(&format!("key_{n}"), NOON), Ok(()));
        }
        // Every bucket is in use: a new key drops none.
        assert_eq!(limits.admit("key_new", NOON), Ok(()));
        assert_eq!(limits.lock().buckets.len(), MAX_BUCKETS + 1);
        // A minute later all have refilled, and a new key drops them.
        assert_eq!(limits.admit("key_later", NOON + 61_000), Ok(()));
        assert_eq!(limits.lock().buckets.len(), 1);
    }

    #[test]
    fn a_key_without_limits_is_always_admitted() {
        let limits = limits(KeyPolicy::default());
        for _ in 0..1_000 {
            assert_eq!(limits.admit(KEY, NOON), Ok(()));
        }
        assert_eq!(limits.admit("key_other", NOON), Ok(()));
    }

    #[test]
    fn the_bucket_admits_the_burst_then_refills_at_the_rate() {
        let limits = limits(rate(60, Some(3)));
        for _ in 0..3 {
            assert_eq!(limits.admit(KEY, NOON), Ok(()));
        }
        assert_eq!(
            limits.admit(KEY, NOON),
            Err(LimitRejection::RateLimited {
                retry_after_seconds: 1
            })
        );
        // 60 per minute is one per second.
        assert_eq!(limits.admit(KEY, NOON + 1_000), Ok(()));
        assert!(limits.admit(KEY, NOON + 1_000).is_err());
    }

    #[test]
    fn retry_after_is_the_time_to_the_next_token() {
        let limits = limits(rate(2, Some(1)));
        assert_eq!(limits.admit(KEY, NOON), Ok(()));
        assert_eq!(
            limits.admit(KEY, NOON),
            Err(LimitRejection::RateLimited {
                retry_after_seconds: 30
            })
        );
    }

    #[test]
    fn a_new_snapshot_does_not_refill_the_bucket() {
        let limits = limits(rate(1, None));
        assert_eq!(limits.admit(KEY, NOON), Ok(()));
        limits.replace_policies(HashMap::from([(KEY.to_owned(), rate(1, None))]));
        assert!(limits.admit(KEY, NOON).is_err());
        // A removed limit removes the bucket.
        limits.replace_policies(HashMap::new());
        assert_eq!(limits.admit(KEY, NOON), Ok(()));
    }

    #[test]
    fn the_budget_adds_admin_and_local_spend() {
        let limits = limits(budget(100, BudgetWindow::Day));
        let day = window_start(BudgetWindow::Day, 1_794_571_200);
        assert!(limits.apply_usage(&ParsedTokenUsage {
            as_of_unix: 1_794_571_200,
            keys: vec![(KEY.to_owned(), day, 90)],
        }));
        assert_eq!(limits.admit(KEY, NOON), Ok(()));
        limits.record_tokens(KEY, 9, NOON + 1_000);
        assert_eq!(limits.admit(KEY, NOON + 2_000), Ok(()));
        limits.record_tokens(KEY, 1, NOON + 2_000);
        assert_eq!(
            limits.admit(KEY, NOON + 2_000),
            Err(LimitRejection::TokenBudgetExhausted {
                retry_after_seconds: 12 * 3_600 - 2
            })
        );
        // The next UTC day starts with an empty budget.
        assert_eq!(limits.admit(KEY, NOON + 12 * 3_600_000), Ok(()));
    }

    #[test]
    fn newer_admin_spend_replaces_old_local_tokens_but_keeps_the_grace() {
        let limits = limits(budget(1_000, BudgetWindow::Month));
        let month = window_start(BudgetWindow::Month, 1_794_571_200);
        limits.record_tokens(KEY, 100, NOON);
        limits.record_tokens(KEY, 7, NOON + 100_000);
        assert_eq!(limits.spent_tokens(KEY, NOON + 100_000), Some(107));
        // The admin counted both requests at noon + 110 s. The newer one is
        // inside the grace and stays counted locally.
        assert!(limits.apply_usage(&ParsedTokenUsage {
            as_of_unix: 1_794_571_310,
            keys: vec![(KEY.to_owned(), month, 107)],
        }));
        assert_eq!(limits.spent_tokens(KEY, NOON + 110_000), Some(114));
        // An older or equal count changes nothing.
        assert!(!limits.apply_usage(&ParsedTokenUsage {
            as_of_unix: 1_794_571_310,
            keys: vec![],
        }));
        assert_eq!(limits.spent_tokens(KEY, NOON + 110_000), Some(114));
    }

    #[test]
    fn unreported_tokens_survive_a_newer_admin_count_until_the_window_ends() {
        let limits = limits(budget(100, BudgetWindow::Day));
        limits.record_unreported_tokens(KEY, 60, NOON);
        limits.record_tokens(KEY, 30, NOON);
        assert!(limits.apply_usage(&ParsedTokenUsage {
            as_of_unix: 1_794_571_200 + 3_600,
            keys: vec![],
        }));
        assert_eq!(limits.spent_tokens(KEY, NOON + 3_600_000), Some(60));
        limits.record_unreported_tokens(KEY, 40, NOON + 3_600_000);
        assert!(matches!(
            limits.admit(KEY, NOON + 3_600_000),
            Err(LimitRejection::TokenBudgetExhausted { .. })
        ));
        assert_eq!(limits.spent_tokens(KEY, NOON + 12 * 3_600_000), Some(0));
    }

    #[test]
    fn unreported_tokens_end_with_the_budget_of_the_key() {
        let limits = limits(budget(100, BudgetWindow::Day));
        limits.record_unreported_tokens(KEY, 60, NOON);
        limits.replace_policies(HashMap::from([(KEY.to_owned(), rate(60, None))]));
        limits.replace_policies(HashMap::from([(
            KEY.to_owned(),
            budget(100, BudgetWindow::Day),
        )]));
        assert_eq!(limits.spent_tokens(KEY, NOON), Some(0));
    }

    #[test]
    fn unreported_tokens_end_with_a_change_of_window() {
        let limits = limits(budget(100, BudgetWindow::Day));
        limits.record_unreported_tokens(KEY, 60, NOON);
        limits.replace_policies(HashMap::from([(
            KEY.to_owned(),
            budget(100, BudgetWindow::Month),
        )]));
        assert_eq!(limits.spent_tokens(KEY, NOON), Some(0));
    }

    #[test]
    fn admin_spend_of_another_window_counts_nothing() {
        let limits = limits(budget(10, BudgetWindow::Day));
        let yesterday = window_start(BudgetWindow::Day, 1_794_571_200) - DAY_SECONDS;
        limits.apply_usage(&ParsedTokenUsage {
            as_of_unix: 1_794_571_200,
            keys: vec![(KEY.to_owned(), yesterday, 1_000)],
        });
        assert_eq!(limits.admit(KEY, NOON), Ok(()));
    }

    #[test]
    fn a_refused_budget_takes_no_rate_token() {
        let limits = limits(KeyPolicy {
            rate_limit: Some(RateLimit {
                requests_per_minute: 1,
                burst: None,
            }),
            token_budget: Some(TokenBudget {
                tokens: 1,
                window: BudgetWindow::Day,
            }),
            concurrency: None,
        });
        limits.record_tokens(KEY, 5, NOON);
        assert!(matches!(
            limits.admit(KEY, NOON),
            Err(LimitRejection::TokenBudgetExhausted { .. })
        ));
        limits.replace_policies(HashMap::from([(KEY.to_owned(), rate(1, None))]));
        assert_eq!(limits.admit(KEY, NOON), Ok(()));
    }

    #[test]
    fn old_local_tokens_merge_and_stay_counted() {
        let limits = limits(budget(1_000_000, BudgetWindow::Month));
        for minute in 0..30 {
            limits.record_tokens(KEY, 10, NOON + minute * 60_000);
        }
        assert_eq!(limits.spent_tokens(KEY, NOON + 1_800_000), Some(300));
    }

    #[test]
    fn calendar_windows_are_utc_days_and_months() {
        // 2026-12-31T23:00:00Z.
        let late = 1_798_758_000;
        assert_eq!(window_start(BudgetWindow::Day, late), 1_798_675_200);
        assert_eq!(window_end(BudgetWindow::Day, late), 1_798_761_600);
        // 2026-12-01T00:00:00Z and 2027-01-01T00:00:00Z.
        assert_eq!(window_start(BudgetWindow::Month, late), 1_796_083_200);
        assert_eq!(window_end(BudgetWindow::Month, late), 1_798_761_600);
    }

    #[test]
    fn out_of_range_values_are_invalid() {
        assert!(rate(60, Some(10)).is_valid());
        assert!(!rate(0, None).is_valid());
        assert!(!rate(60, Some(0)).is_valid());
        assert!(!rate(MAX_REQUESTS_PER_MINUTE + 1, None).is_valid());
        assert!(budget(1, BudgetWindow::Day).is_valid());
        assert!(!budget(0, BudgetWindow::Day).is_valid());
        assert!(!budget(MAX_BUDGET_TOKENS + 1, BudgetWindow::Day).is_valid());
    }

    #[test]
    fn cloud_per_org_policy_overrides_defaults_per_field_and_preserves_buckets() {
        let limits = KeyLimits::new();
        limits.set_default(KeyPolicy {
            rate_limit: Some(RateLimit {
                requests_per_minute: 60,
                burst: Some(2),
            }),
            token_budget: None,
            concurrency: Some(4),
        });
        let t0 = Instant::now();
        let t1 = t0 + std::time::Duration::from_secs(1);
        let t2 = t0 + std::time::Duration::from_secs(2);

        // Partial override: rateLimit only keeps default concurrency.
        limits.set_org_policy(
            "org:org-a",
            Some(KeyPolicy {
                rate_limit: Some(RateLimit {
                    requests_per_minute: 120,
                    burst: Some(5),
                }),
                token_budget: None,
                concurrency: None,
            }),
            t0,
        );
        assert_eq!(limits.concurrency("org:org-a"), Some(4));
        for _ in 0..5 {
            assert_eq!(limits.admit("org:org-a", NOON), Ok(()));
        }
        assert!(limits.admit("org:org-a", NOON).is_err());

        // Re-applying the same policy does not refill the exhausted bucket.
        limits.set_org_policy(
            "org:org-a",
            Some(KeyPolicy {
                rate_limit: Some(RateLimit {
                    requests_per_minute: 120,
                    burst: Some(5),
                }),
                token_budget: None,
                concurrency: None,
            }),
            t1,
        );
        assert!(limits.admit("org:org-a", NOON).is_err());

        // Partial override: concurrency only falls back to default rateLimit.
        limits.set_org_policy(
            "org:org-conc",
            Some(KeyPolicy {
                rate_limit: None,
                token_budget: None,
                concurrency: Some(32),
            }),
            t0,
        );
        assert_eq!(limits.concurrency("org:org-conc"), Some(32));
        assert_eq!(limits.admit("org:org-conc", NOON), Ok(()));
        assert_eq!(limits.admit("org:org-conc", NOON), Ok(()));
        assert!(limits.admit("org:org-conc", NOON).is_err());

        // Clearing the override reverts to default and caps any higher bucket.
        limits.set_org_policy(
            "org:org-shrink",
            Some(KeyPolicy {
                rate_limit: Some(RateLimit {
                    requests_per_minute: 600,
                    burst: Some(10),
                }),
                token_budget: None,
                concurrency: Some(16),
            }),
            t0,
        );
        assert_eq!(limits.admit("org:org-shrink", NOON), Ok(()));
        // Bucket level is now 9.0; clearing reverts to default burst 2.
        limits.set_org_policy("org:org-shrink", None, t1);
        assert_eq!(limits.concurrency("org:org-shrink"), Some(4));
        assert_eq!(limits.admit("org:org-shrink", NOON), Ok(()));
        assert_eq!(limits.admit("org:org-shrink", NOON), Ok(()));
        assert!(limits.admit("org:org-shrink", NOON).is_err());

        // An older check (e.g., warm cache hit on another key of the same org)
        // must not overwrite a newer clear or update.
        limits.set_org_policy(
            "org:org-shrink",
            Some(KeyPolicy {
                rate_limit: Some(RateLimit {
                    requests_per_minute: 600,
                    burst: Some(10),
                }),
                token_budget: None,
                concurrency: Some(16),
            }),
            t0,
        );
        assert_eq!(limits.concurrency("org:org-shrink"), Some(4));

        // A newer check updates cleanly.
        limits.set_org_policy(
            "org:org-shrink",
            Some(KeyPolicy {
                rate_limit: None,
                token_budget: None,
                concurrency: Some(8),
            }),
            t2,
        );
        assert_eq!(limits.concurrency("org:org-shrink"), Some(8));
    }

    #[test]
    fn clearing_override_with_unlimited_default_removes_bucket() {
        let limits = KeyLimits::new();
        let t0 = Instant::now();
        let t1 = t0 + std::time::Duration::from_secs(1);
        limits.set_org_policy("org:org-a", Some(rate(60, Some(1))), t0);
        assert_eq!(limits.admit("org:org-a", NOON), Ok(()));
        assert!(limits.admit("org:org-a", NOON).is_err());
        limits.set_org_policy("org:org-a", None, t1);
        assert_eq!(limits.admit("org:org-a", NOON), Ok(()));
        assert_eq!(limits.admit("org:org-a", NOON), Ok(()));
    }

    #[test]
    fn eviction_floor_blocks_pre_eviction_cached_credentials_from_reinstating_override() {
        let limits = KeyLimits::new();
        limits.set_default(KeyPolicy {
            rate_limit: None,
            token_budget: None,
            concurrency: Some(1),
        });
        let t0 = Instant::now()
            .checked_sub(std::time::Duration::from_secs(10))
            .unwrap_or_else(Instant::now);
        let t1 = t0 + std::time::Duration::from_secs(1);

        // High-limit override at t0, then superseded back to default at t1.
        limits.set_org_policy(
            "org:target",
            Some(KeyPolicy {
                rate_limit: None,
                token_budget: None,
                concurrency: Some(50),
            }),
            t0,
        );
        assert_eq!(limits.concurrency("org:target"), Some(50));
        limits.set_org_policy("org:target", None, t1);
        assert_eq!(limits.concurrency("org:target"), Some(1));

        // Fill policy_observed_at to MAX_POLICIES and trigger eviction.
        {
            let mut inner = limits.lock();
            for index in 0..MAX_POLICIES {
                inner
                    .policy_observed_at
                    .insert(format!("org:fill-{index}"), t1);
            }
        }
        let trigger_time = Instant::now();
        limits.set_org_policy("org:trigger", None, trigger_time);

        // Pre-eviction warm cached credential at t0 must not reinstate concurrency 50.
        limits.set_org_policy(
            "org:target",
            Some(KeyPolicy {
                rate_limit: None,
                token_budget: None,
                concurrency: Some(50),
            }),
            t0,
        );
        assert_eq!(limits.concurrency("org:target"), Some(1));

        // Fresh post-eviction observation updates cleanly.
        let post_eviction = Instant::now() + std::time::Duration::from_secs(1);
        limits.set_org_policy(
            "org:target",
            Some(KeyPolicy {
                rate_limit: None,
                token_budget: None,
                concurrency: Some(8),
            }),
            post_eviction,
        );
        assert_eq!(limits.concurrency("org:target"), Some(8));
    }
}
