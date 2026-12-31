//! Usage reports to Confidential Cloud (`gateway.keySource: cloud` with
//! usage events on): the sink of the usage recorder (`crate::usage`).
//!
//! The gateway posts the requests it served to `<usage url>/inference/usage`
//! with a TLS client certificate of its reporter key, an Ed25519 key that
//! the Cloud seed binds to a reporter name. The key is derived from an
//! operator-written C8s secret, so every replica holds the same key; the
//! gateway serves its public key at [`PUBLIC_KEY_PATH`] for the binding.
//! Cloud records each request once, by its id, so a report may be sent
//! again after any failure; until the key is bound it answers `401`, which is
//! retried like no answer.

use std::{net::IpAddr, sync::Arc, time::Duration};

use futures_util::future::BoxFuture;
use hmac::{Hmac, Mac};
use serde::Deserialize;
use serde_json::json;
use sha2::Sha256;

use crate::{
    admin_client::SendError,
    metrics::GatewayMetrics,
    usage::{Event, UsageSink},
};

pub const USAGE_PATH: &str = "/inference/usage";
pub const PUBLIC_KEY_PATH: &str = "/usage-reporter-key";
/// The largest answer read: a refusal of each of 500 events fits.
const MAX_ANSWER_BYTES: usize = 256 * 1024;
/// The derivation label of the reporter key: a new label is a new key.
const KEY_LABEL: &[u8] = b"confidential.ai/gateway-usage-reporter-key/v1";
/// PKCS #8 v1 of an Ed25519 seed (RFC 8410), before its 32 bytes.
const PKCS8_PREFIX: [u8; 16] = [
    0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20,
];

/// The reporter key: its certificate and private key (PEM, the TLS client
/// identity) and its public key (PEM, as the Cloud seed binds it).
pub struct ReporterKey {
    pub identity_pem: String,
    pub public_key_pem: String,
}

impl ReporterKey {
    /// # Errors
    ///
    /// Returns an error for a secret under 32 bytes.
    pub fn from_secret(secret: &[u8]) -> Result<Self, String> {
        if secret.len() < 32 {
            return Err("the usage reporter secret needs at least 32 bytes".into());
        }
        let mut mac = Hmac::<Sha256>::new_from_slice(secret)
            .unwrap_or_else(|_| unreachable!("HMAC accepts a key of any length"));
        mac.update(KEY_LABEL);
        let pkcs8 = [PKCS8_PREFIX.as_slice(), &mac.finalize().into_bytes()].concat();
        let key = rcgen::KeyPair::try_from(pkcs8.as_slice())
            .map_err(|_| "the usage reporter key failed to load")?;
        // A client certificate: a TLS terminator that checks its use finds
        // digitalSignature and clientAuth.
        let certificate = rcgen::CertificateParams::new(vec!["usage-reporter".to_owned()])
            .and_then(|mut params| {
                params.key_usages = vec![rcgen::KeyUsagePurpose::DigitalSignature];
                params.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::ClientAuth];
                params.self_signed(&key)
            })
            .map_err(|_| "the usage reporter certificate failed to build")?;
        Ok(Self {
            identity_pem: format!("{}{}", certificate.pem(), key.serialize_pem()),
            public_key_pem: key.public_key_pem(),
        })
    }
}

/// Cloud's answer to a report: always a `refused` list, empty when every
/// request was recorded.
#[derive(Deserialize)]
struct Answer {
    refused: Vec<serde_json::Value>,
}

/// The route that serves the reporter's public key (PEM `PUBLIC KEY`) for
/// its binding in Cloud's seed.
pub fn public_key_routes(key: &ReporterKey) -> axum::Router {
    let public_key = key.public_key_pem.clone();
    axum::Router::new().route(
        PUBLIC_KEY_PATH,
        axum::routing::get(move || std::future::ready(public_key.clone())),
    )
}

pub struct CloudUsage {
    http: reqwest::Client,
    url: url::Url,
    location: String,
    metrics: Arc<GatewayMetrics>,
}

impl CloudUsage {
    /// `tls_ca_pem` and `connect_address` are for tests.
    ///
    /// # Errors
    ///
    /// Returns an error for a URL that is not `https`, an empty location or
    /// an invalid identity or CA.
    pub fn new(
        usage_url: &str,
        location: &str,
        key: &ReporterKey,
        metrics: Arc<GatewayMetrics>,
        tls_ca_pem: Option<&str>,
        connect_address: Option<IpAddr>,
    ) -> Result<Self, String> {
        let mut url =
            url::Url::parse(usage_url).map_err(|_| "gateway.cloud.usageUrl is not a URL")?;
        if url.scheme() != "https" || location.is_empty() {
            return Err(
                "usage reports need gateway.cloud.usageUrl (https) and gateway.cloud.location"
                    .into(),
            );
        }
        url.set_path(USAGE_PATH);
        let identity = reqwest::Identity::from_pem(key.identity_pem.as_bytes())
            .map_err(|_| "the usage reporter identity is invalid")?;
        Ok(Self {
            http: crate::admin_client::https_client(
                &url,
                tls_ca_pem,
                connect_address,
                Duration::from_secs(10),
                Some(identity),
            )?,
            url,
            location: location.to_owned(),
            metrics,
        })
    }

    async fn report(&self, events: &[Event]) -> Result<(), SendError> {
        // Cloud refuses a request that used no tokens, so it is acknowledged
        // without a report; its input excludes the cached input.
        let requests: Vec<_> = events
            .iter()
            .filter_map(|event| {
                let cached = event.cached_input_tokens.unwrap_or(0);
                let input = event.input_tokens.unwrap_or(0).saturating_sub(cached);
                let output = event.output_tokens.unwrap_or(0);
                (input + cached + output > 0).then(|| {
                    json!({
                        "id": event.request_id,
                        "key": event.key_id,
                        "model": event.requested_model,
                        "location": self.location,
                        "startedAt": rfc3339(event.started_at_ms),
                        "finishedAt": rfc3339(event.ended_at_ms),
                        "inputTokens": input,
                        "cachedInputTokens": cached,
                        "outputTokens": output,
                    })
                })
            })
            .collect();
        if requests.is_empty() {
            return Ok(());
        }
        let response = self
            .http
            .post(self.url.clone())
            .json(&json!({ "requests": requests }))
            .send()
            .await
            .map_err(|_| SendError::Retry("unreachable"))?;
        // Any 2xx delivers the batch, as with the admin.
        match response.status().as_u16() {
            200..=299 => {}
            400 | 413 | 422 => return Err(SendError::Rejected(response.status().as_u16())),
            401 => return Err(SendError::Retry("unauthorized")),
            _ => return Err(SendError::Retry("http_status")),
        }
        // The status delivered the batch; the answer only says which
        // requests Cloud refused. An answer that is not Cloud's (no
        // `refused` list, empty, too large, not JSON) is counted and logged,
        // not retried, or the same batch would block the queue. A 204 has no
        // body by definition.
        let no_content = response.status() == reqwest::StatusCode::NO_CONTENT;
        let refused = match crate::admin_client::bounded_body(response, MAX_ANSWER_BYTES).await {
            Ok(body) if body.is_empty() && no_content => Some(0),
            Ok(body) => serde_json::from_slice::<Answer>(&body)
                .ok()
                .map(|answer| answer.refused.len()),
            Err(_) => None,
        };
        match refused {
            Some(0) => {}
            Some(refused) => {
                // Counted per request under status 200, beside the batches
                // the sink refused by status.
                for _ in 0..refused {
                    self.metrics.record_usage_event_rejected(200);
                }
                tracing::error!(
                    refused,
                    sent = requests.len(),
                    "the usage reports had refused requests"
                );
            }
            None => {
                // Counted, so the usage alerts see a Cloud that answers 2xx
                // with something else (a mis-served host, a proxy page).
                self.metrics.record_usage_send_failure("unreadable_answer");
                tracing::warn!(
                    sent = requests.len(),
                    "the usage report answer was unreadable"
                );
            }
        }
        Ok(())
    }
}

impl UsageSink for CloudUsage {
    fn send<'a>(&'a self, events: &'a [Event]) -> BoxFuture<'a, Result<(), SendError>> {
        Box::pin(self.report(events))
    }
}

/// RFC 3339 in UTC with exactly three fraction digits, also on an exact
/// second (the well-known format leaves a zero fraction out).
fn rfc3339(unix_ms: u64) -> String {
    let Ok(seconds) = i64::try_from(unix_ms / 1000) else {
        return String::new();
    };
    time::OffsetDateTime::from_unix_timestamp(seconds)
        .ok()
        .and_then(|moment| {
            moment
                .format(&time::format_description::well_known::Rfc3339)
                .ok()
        })
        .and_then(|whole| {
            whole
                .strip_suffix('Z')
                .map(|whole| format!("{whole}.{:03}Z", unix_ms % 1000))
        })
        .unwrap_or_default()
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn one_secret_gives_one_key_and_a_short_one_is_refused() {
        let first = ReporterKey::from_secret(&[7; 32]).unwrap();
        assert_eq!(
            first.public_key_pem,
            ReporterKey::from_secret(&[7; 32]).unwrap().public_key_pem
        );
        assert_ne!(
            first.public_key_pem,
            ReporterKey::from_secret(&[8; 32]).unwrap().public_key_pem
        );
        assert!(
            first
                .public_key_pem
                .starts_with("-----BEGIN PUBLIC KEY-----")
        );
        assert!(first.identity_pem.contains("BEGIN CERTIFICATE"));
        assert!(ReporterKey::from_secret(&[7; 31]).is_err());
    }

    #[test]
    fn times_are_rfc3339() {
        assert_eq!(rfc3339(1_794_571_200_123), "2026-11-13T12:00:00.123Z");
        assert_eq!(rfc3339(1_794_571_200_000), "2026-11-13T12:00:00.000Z");
        assert_eq!(rfc3339(1_794_571_200_007), "2026-11-13T12:00:00.007Z");
    }
}
