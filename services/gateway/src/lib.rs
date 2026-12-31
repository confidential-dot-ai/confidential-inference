//! The public confidential inference gateway.

use std::{
    pin::Pin,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    task::{Context, Poll},
    time::{Duration, Instant},
};

use axum::{
    Json, Router,
    body::Body,
    extract::{Request, State},
    http::{HeaderMap, HeaderValue, Response, StatusCode, header},
    middleware::{self, Next},
    response::IntoResponse,
    routing::{get, post},
};
use futures_util::{StreamExt, future::BoxFuture};
use hmac::{Hmac, Mac};
use serde::Serialize;
use serde_json::{Value, json};
use sha2::Sha256;
use tower_http::{
    cors::{AllowHeaders, Any, CorsLayer},
    limit::RequestBodyLimitLayer,
};
use uuid::Uuid;

pub mod admin_auth;
pub mod admin_client;
pub mod api_keys;
pub mod cloud_keys;
pub mod cloud_usage;
mod inference_api;
pub mod key_limits;
pub mod key_registry;
pub mod live_catalog;
pub mod log_privacy;
mod messages;
pub mod metrics;
mod model_response;
pub mod protection;
pub mod provider_feed;
pub mod request_body;
mod response_metrics;
mod responses;
pub mod routing_key;
pub mod settings;
pub mod usage;

use inference_api::Api;
use metrics::GatewayMetrics;
use protection::{ProtectionConfig, ProtectionState};
use response_metrics::ResponseMetrics;

/// A key source that gave no answer: the request is refused with `503`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NoAnswer;

/// Outcome of classifying one bearer token against the key source.
#[derive(Debug, PartialEq, Eq)]
pub enum BearerStatus {
    Active(String),
    Revoked(String),
    Invalid,
}

/// Authenticated identity for an active bearer token.
#[derive(Debug, PartialEq, Eq)]
pub struct AuthenticatedKey {
    /// Stable key record ID used for audit logs, metrics, usage reports, and routing.
    pub key_id: String,
    /// Limiter identity that keys rate limits and concurrency (`key_id` in
    /// admin mode, `org:<org_id>` in Confidential Cloud mode).
    pub limit_key: String,
}

/// Outcome of authenticating one bearer token, including its limiter key.
#[derive(Debug, PartialEq, Eq)]
pub enum AuthStatus {
    Active(AuthenticatedKey),
    Revoked(String),
    Invalid,
}

pub trait ApiKeyVerifier: Send + Sync + 'static {
    fn verify_bearer(&self, bearer: &str) -> Option<String>;

    /// The record ID of a live key, from a source that may not answer
    /// (`crate::cloud_keys`).
    fn lookup<'a>(&'a self, bearer: &'a str) -> BoxFuture<'a, Result<Option<String>, NoAnswer>> {
        Box::pin(std::future::ready(Ok(self.verify_bearer(bearer))))
    }

    /// Return the stable record ID only when the supplied key is revoked.
    fn verify_revoked_bearer(&self, _bearer: &str) -> Option<String> {
        None
    }

    /// Classify a bearer as active, revoked, or invalid in one step.
    fn authenticate_bearer<'a>(
        &'a self,
        bearer: &'a str,
    ) -> BoxFuture<'a, Result<BearerStatus, NoAnswer>> {
        Box::pin(async move {
            if let Some(key_id) = self.lookup(bearer).await? {
                Ok(BearerStatus::Active(key_id))
            } else if let Some(key_id) = self.verify_revoked_bearer(bearer) {
                Ok(BearerStatus::Revoked(key_id))
            } else {
                Ok(BearerStatus::Invalid)
            }
        })
    }

    /// Classify a bearer as active (with its key ID and limiter key), revoked,
    /// or invalid in one step.
    ///
    /// Default delegates to [`Self::authenticate_bearer`] and uses `key_id` as
    /// the limiter key (admin mode and test verifiers).
    fn authenticate_with_limit_key<'a>(
        &'a self,
        bearer: &'a str,
    ) -> BoxFuture<'a, Result<AuthStatus, NoAnswer>> {
        Box::pin(async move {
            Ok(match self.authenticate_bearer(bearer).await? {
                BearerStatus::Active(key_id) => AuthStatus::Active(AuthenticatedKey {
                    limit_key: key_id.clone(),
                    key_id,
                }),
                BearerStatus::Revoked(key_id) => AuthStatus::Revoked(key_id),
                BearerStatus::Invalid => AuthStatus::Invalid,
            })
        })
    }

    /// Return whether this verifier can authenticate a request right now.
    ///
    /// The key store is not ready before its first snapshot: it holds no
    /// key material yet, so the gateway refuses every request rather than
    /// reject every key as invalid, and `/ready` fails.
    fn is_ready(&self) -> bool {
        true
    }

    /// Return whether the held key snapshot is older than the configured
    /// freshness bound. When true, inference routes answer 503
    /// `key_registry_stale` while `/ready` and `/health` stay 200.
    fn is_stale(&self) -> bool {
        false
    }

    /// Subscribe to notifications emitted whenever the key snapshot updates,
    /// so open streams can re-check whether their key is still active.
    fn subscribe_key_updates(&self) -> Option<tokio::sync::watch::Receiver<u64>> {
        None
    }

    /// Return whether `key_id` is currently active in the verifier.
    fn is_key_active(&self, _key_id: &str) -> bool {
        true
    }

    /// Admit or refuse one request of an authenticated key before it goes
    /// upstream (`crate::key_limits`). The default has no limits.
    ///
    /// # Errors
    ///
    /// Returns the limit that refused the request.
    fn admit(&self, _key_id: &str) -> Result<(), key_limits::LimitRejection> {
        Ok(())
    }

    /// Whether the key has a token budget. The default has none.
    fn has_token_budget(&self, _key_id: &str) -> bool {
        false
    }

    /// Count the tokens of one finished request against the key's budget.
    fn record_tokens(&self, _key_id: &str, _tokens: u64) {}

    /// Like [`Self::record_tokens`], for tokens no usage event carries, so
    /// the admin's spend never includes them.
    fn record_unreported_tokens(&self, _key_id: &str, _tokens: u64) {}

    /// The key's own limit of requests in flight, in place of
    /// `perKeyConcurrency`. The default has none.
    fn concurrency(&self, _key_id: &str) -> Option<usize> {
        None
    }
}

pub trait AuditSink: Send + Sync + 'static {
    fn record(&self, event: AuditEvent);
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct AuditEvent {
    pub request_id: String,
    pub route: &'static str,
    pub status: u16,
    pub key_id: Option<String>,
}

/// The audit sink of the running gateway: one log record per request.
///
/// The record holds only the fields below. Each value is a fixed route, a
/// status code, a gateway-made UUID, or a key pseudonym. The raw key record
/// ID never goes into a log record (`crate::log_privacy::KeyPseudonyms`).
pub struct TracingAuditSink {
    pseudonyms: log_privacy::KeyPseudonyms,
}

impl TracingAuditSink {
    #[must_use]
    pub fn new(pseudonyms: log_privacy::KeyPseudonyms) -> Self {
        Self { pseudonyms }
    }
}

impl AuditSink for TracingAuditSink {
    fn record(&self, event: AuditEvent) {
        // The collector clears log attributes. Put only the reviewed audit
        // fields in the body so the safe correlation metadata reaches it.
        let record = json!({
            "event": "gateway_request_completed",
            "request_id": event.request_id,
            "route": event.route,
            "status": event.status,
            "key_ref": event.key_id.as_deref().map(|key_id| self.pseudonyms.pseudonym(key_id)),
        });
        tracing::info!("{record}");
    }
}

#[derive(Clone)]
pub struct GatewayConfig {
    pub catalog_model_ids: Vec<String>,
    pub inference_model_ids: Vec<String>,
    pub upstream_base_url: String,
    pub maximum_body_bytes: usize,
    pub upstream_timeout: Duration,
    pub protection: ProtectionConfig,
    /// The request parameter allowlist the served model supports
    /// (`GATEWAY_RUNTIME_CONFIG` `supportedParameters`). Empty uses
    /// `settings::DEFAULT_SUPPORTED_PARAMETER_NAMES`.
    pub supported_parameters: Vec<settings::SupportedParameter>,
    /// Live provider models feed for `GET /v1/provider/models`
    /// (`crate::provider_feed`). `None`: the route answers 404.
    pub provider_feed: Option<Arc<provider_feed::LiveProviderFeed>>,
}

#[derive(Clone)]
struct AppState {
    config: GatewayConfig,
    live_catalog: Arc<live_catalog::LiveModelCatalog>,
    router_label: String,
    http: reqwest::Client,
    keys: Arc<dyn ApiKeyVerifier>,
    audit: Arc<dyn AuditSink>,
    metrics: Arc<GatewayMetrics>,
    protection: Arc<ProtectionState>,
    usage: Option<Arc<usage::Recorder>>,
    routing_keys: Option<Arc<routing_key::RoutingKeys>>,
}

/// The largest `maximum_body_bytes` a deployment can configure: 64 MiB.
///
/// A 1M-token (1,048,576-token) text request needs about 12 MiB of JSON in a
/// realistic worst case, and the recommended limit for a 1M-token context is
/// 32 MiB. The 64 MiB ceiling leaves headroom for larger multi-part text
/// payloads (non-text modalities are rejected at the gateway with 400
/// `unsupported_modality`). A request can use about four times its body size in
/// gateway memory, so size the memory before you raise the limit. See
/// `docs/request-body-limit.md`.
pub const MAXIMUM_BODY_BYTES_CEILING: usize = 64 * 1024 * 1024;

/// The client for `GATEWAY_INFERENCE_URL`, which may be an `https` URL in
/// direct-router mode.
///
/// The connection to the router runs over HTTP/2 so an in-flight request
/// survives on an HTTP/2 keep-alive ping. A force-killed router pod sends no
/// RST, and the hop is an L4 ratls-mesh tunnel, so a TCP keep-alive on the
/// local mesh socket would answer from the live node mesh and never see the
/// dead router. The HTTP/2 ping travels end to end to the router, which serves
/// cleartext h2c, and goes unanswered once the pod is gone, so an in-flight
/// request fails in seconds with a retryable status instead of waiting out the
/// request timeout. A cleartext upstream (the mesh carries RA-TLS under it)
/// takes HTTP/2 by prior knowledge; an `https` upstream negotiates it over ALPN.
///
/// The failure takes one of two shapes. A non-streaming request, or a
/// streaming one with `stream_header_wait` zero, is still waiting for the
/// router's headers and fails with a retryable 503 (unreachable) or 504
/// (timed out) and a closed connection. A streaming request that has already
/// answered 200 after a non-zero `stream_header_wait` (the default 5 s;
/// `early_stream`, or `relay_stream` once headers arrive) ends its SSE body
/// with a `type` `server_error` event, `code` `upstream_timeout` for a
/// timed-out send or `upstream_error` for a dropped connection (`early_stream`
/// records the metric reason `timeout` or `upstream_unreachable`), and closes
/// the stream. A connect or transport failure, or a 503 from the router, sets
/// `upstream_reachable` false; a timed-out send does not, since it returns 504.
///
/// `http2_keep_alive_while_idle` also pings a pooled connection with no
/// in-flight request; a failed ping discards that connection, so the next
/// request re-dials within `connect_timeout` rather than reusing a dead one.
///
/// # Errors
///
/// Returns an error when reqwest cannot build the client.
pub fn inference_client(timeout: Duration, upstream_url: &str) -> reqwest::Result<reqwest::Client> {
    let builder = reqwest::Client::builder()
        .connect_timeout(Duration::from_secs(10))
        .timeout(timeout)
        .redirect(reqwest::redirect::Policy::none())
        .tcp_keepalive(Duration::from_secs(10))
        .http2_keep_alive_interval(Duration::from_secs(10))
        .http2_keep_alive_timeout(Duration::from_secs(10))
        .http2_keep_alive_while_idle(true);
    let builder = if upstream_url.starts_with("http://") {
        builder.http2_prior_knowledge()
    } else {
        builder
    };
    builder.build()
}

pub fn router(
    config: GatewayConfig,
    keys: Arc<dyn ApiKeyVerifier>,
    audit: Arc<dyn AuditSink>,
    metrics: Arc<GatewayMetrics>,
    http: reqwest::Client,
) -> Router {
    router_with_usage(config, keys, audit, metrics, http, None)
}

pub fn router_with_usage(
    config: GatewayConfig,
    keys: Arc<dyn ApiKeyVerifier>,
    audit: Arc<dyn AuditSink>,
    metrics: Arc<GatewayMetrics>,
    http: reqwest::Client,
    usage: Option<Arc<usage::Recorder>>,
) -> Router {
    router_with_admin(config, keys, audit, metrics, http, usage, Router::new())
}

/// Build the gateway with admin routes that share the public request limits.
/// The admin router must already enforce admin authentication.
pub fn router_with_admin(
    config: GatewayConfig,
    keys: Arc<dyn ApiKeyVerifier>,
    audit: Arc<dyn AuditSink>,
    metrics: Arc<GatewayMetrics>,
    http: reqwest::Client,
    usage: Option<Arc<usage::Recorder>>,
    admin: Router,
) -> Router {
    let live_catalog = Arc::new(live_catalog::LiveModelCatalog::new(
        config.catalog_model_ids.clone(),
        config.inference_model_ids.clone(),
        config.provider_feed.clone(),
    ));
    router_with_admin_and_catalog(
        config,
        live_catalog,
        keys,
        audit,
        metrics,
        http,
        usage,
        admin,
    )
}

/// Build the gateway with an externally shared `LiveModelCatalog` updated by
/// background pollers (in-cluster `SGLang` `/v1/models` and external catalog).
#[allow(clippy::too_many_arguments)]
pub fn router_with_admin_and_catalog(
    config: GatewayConfig,
    live_catalog: Arc<live_catalog::LiveModelCatalog>,
    keys: Arc<dyn ApiKeyVerifier>,
    audit: Arc<dyn AuditSink>,
    metrics: Arc<GatewayMetrics>,
    http: reqwest::Client,
    usage: Option<Arc<usage::Recorder>>,
    admin: Router,
) -> Router {
    let protection = Arc::new(ProtectionState::new(config.protection.clone()));
    let limits =
        middleware::from_fn_with_state(protection.clone(), protection::enforce_public_limits);
    let router_label = url::Url::parse(&config.upstream_base_url)
        .ok()
        .and_then(|url| url.host_str().map(str::to_owned))
        .unwrap_or_else(|| "fixed-router".into());
    let routing_keys = routing_key::RoutingKeys::generate()
        .inspect_err(|error| {
            tracing::error!(%error, "no routing key secret: the router routes requests at random");
        })
        .ok()
        .map(Arc::new);
    let state = Arc::new(AppState {
        config,
        live_catalog,
        router_label,
        http,
        keys,
        audit,
        metrics,
        protection: protection.clone(),
        usage,
        routing_keys,
    });
    let inference = Router::new()
        .route("/v1/chat/completions", post(chat_completions))
        .route("/v1/completions", post(completions))
        .route("/v1/responses", post(responses))
        .route("/v1/messages", post(messages))
        .layer(middleware::from_fn(no_store));
    Router::new()
        .route("/health", get(health))
        .route("/ready", get(ready))
        .route("/v1/models", get(models))
        .route("/v1/provider/models", get(provider_models))
        .merge(inference)
        // The handler enforces the configured limit with the API error body.
        // This layer only bounds the largest limit the settings accept.
        .layer(RequestBodyLimitLayer::new(MAXIMUM_BODY_BYTES_CEILING))
        .layer(limits.clone())
        .layer(middleware::from_fn(messages_errors))
        .layer(middleware::from_fn(request_id))
        .layer(
            CorsLayer::new()
                .allow_origin(Any)
                .allow_methods([http::Method::GET, http::Method::POST])
                .expose_headers([http::HeaderName::from_static("x-ci-request-id")])
                .allow_headers(AllowHeaders::list([
                    header::AUTHORIZATION,
                    header::CONTENT_TYPE,
                    header::ACCEPT,
                    header::HeaderName::from_static("x-api-key"),
                    header::HeaderName::from_static("anthropic-version"),
                    header::HeaderName::from_static("anthropic-beta"),
                    header::HeaderName::from_static("anthropic-dangerous-direct-browser-access"),
                    routing_key::HEADER.clone(),
                ])),
        )
        .with_state(state)
        .merge(
            admin
                .layer(limits)
                .layer(middleware::from_fn(protection::mark_admin_route)),
        )
}

/// Keep intermediaries from storing any inference answer, errors included.
async fn no_store(request: Request, next: Next) -> Response<Body> {
    let mut response = next.run(request).await;
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}

async fn request_id(mut request: Request, next: Next) -> Response<Body> {
    let response_id = request
        .headers()
        .get("x-request-id")
        .and_then(|value| value.to_str().ok())
        .filter(|value| valid_request_id(value))
        .map_or_else(|| Uuid::new_v4().to_string(), ToOwned::to_owned);
    // Caller IDs can contain customer text. Preserve the response contract,
    // but mint a separate ID for audit records and internal worker requests.
    let request_id = Uuid::new_v4().to_string();
    if let Ok(value) = HeaderValue::from_str(&request_id) {
        request.headers_mut().insert("x-request-id", value);
    }
    request.extensions_mut().insert(request_id.clone());
    let mut response = next.run(request).await;
    if let Ok(value) = HeaderValue::from_str(&response_id) {
        response.headers_mut().insert("x-request-id", value);
    }
    if let Ok(value) = HeaderValue::from_str(&request_id) {
        response.headers_mut().insert("x-ci-request-id", value);
    }
    response
}

fn valid_request_id(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 128
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b':' | b'-'))
}

async fn health() -> impl IntoResponse {
    Json(json!({"status":"ok"}))
}

async fn ready(State(state): State<Arc<AppState>>) -> Response<Body> {
    if !state.keys.is_ready() {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(json!({"status":"key_registry_not_ready"})),
        )
            .into_response();
    }
    if !state.live_catalog.is_ready() {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(json!({"status":"catalog_not_ready"})),
        )
            .into_response();
    }
    (StatusCode::OK, Json(json!({"status":"ready"}))).into_response()
}

async fn models(State(state): State<Arc<AppState>>, headers: HeaderMap) -> Response<Body> {
    let models: Vec<_> = state
        .live_catalog
        .advertised_model_ids()
        .into_iter()
        .map(|id| json!({"id":id,"object":"model","owned_by":"confidential.ai"}))
        .collect();
    state.audit.record(AuditEvent {
        request_id: request_id_from(&headers),
        route: "/v1/models",
        status: 200,
        key_id: None,
    });
    (StatusCode::OK, Json(json!({"object":"list","data":models}))).into_response()
}

async fn provider_models(State(state): State<Arc<AppState>>, headers: HeaderMap) -> Response<Body> {
    let Some(feed) = &state.config.provider_feed else {
        return client_error(StatusCode::NOT_FOUND, "not_found");
    };
    state.audit.record(AuditEvent {
        request_id: request_id_from(&headers),
        route: "/v1/provider/models",
        status: 200,
        key_id: None,
    });
    (StatusCode::OK, Json(feed.document())).into_response()
}

async fn chat_completions(State(state): State<Arc<AppState>>, request: Request) -> Response<Body> {
    proxy_inference(state, request, Api::ChatCompletions).await
}

async fn completions(State(state): State<Arc<AppState>>, request: Request) -> Response<Body> {
    proxy_inference(state, request, Api::Completions).await
}

/// The `OpenAI` Responses API, translated at the gateway boundary to Chat
/// Completions. The gateway keeps no response state, so it accepts only
/// stateless requests (`responses::request`).
async fn responses(State(state): State<Arc<AppState>>, request: Request) -> Response<Body> {
    responses::complete_json(proxy_inference(state, request, Api::Responses).await).await
}

async fn messages(State(state): State<Arc<AppState>>, mut request: Request) -> Response<Body> {
    // An explicit Authorization header takes precedence, even if invalid.
    if !request.headers().contains_key(header::AUTHORIZATION)
        && let Some(key) = request
            .headers()
            .get("x-api-key")
            .and_then(|v| v.to_str().ok())
        && let Ok(value) = HeaderValue::from_str(&format!("Bearer {key}"))
    {
        request.headers_mut().insert(header::AUTHORIZATION, value);
    }
    messages::complete_json(proxy_inference(state, request, Api::Messages).await).await
}

/// Also render errors raised before the handler, such as address limits.
async fn messages_errors(request: Request, next: Next) -> Response<Body> {
    let messages =
        request.method() == http::Method::POST && request.uri().path() == Api::Messages.route();
    let response = next.run(request).await;
    if messages && !response.status().is_success() {
        messages::error_response(response)
    } else {
        response
    }
}

#[allow(clippy::too_many_lines)]
async fn proxy_inference(state: Arc<AppState>, request: Request, api: Api) -> Response<Body> {
    let started_at_ms = usage::now_ms();
    let route = api.route();
    let config = &state.config;
    let request_id = request
        .extensions()
        .get::<String>()
        .cloned()
        .unwrap_or_else(|| Uuid::new_v4().to_string());
    // A key source with no answer is refused like one that is not ready.
    // The request keeps its capacity permits while Confidential Cloud
    // answers, so the global and per-address limits bound the checks.
    let authentication = if state.keys.is_ready() {
        authenticate(&state, request.headers()).await
    } else {
        None
    };
    let Some(authentication) = authentication else {
        state.metrics.record_rejection("key_registry_not_ready");
        let refusal = client_error(StatusCode::SERVICE_UNAVAILABLE, "key_registry_not_ready");
        release_capacity(&request);
        return protection::refuse_unread(
            &state.protection,
            config.protection.body_timeout,
            request,
            refusal,
        )
        .await;
    };
    if state.keys.is_stale() {
        state.metrics.record_rejection("key_registry_stale");
        let mut refusal = client_error(StatusCode::SERVICE_UNAVAILABLE, "key_registry_stale");
        refusal
            .headers_mut()
            .insert(header::RETRY_AFTER, HeaderValue::from_static("5"));
        release_capacity(&request);
        return protection::refuse_unread(
            &state.protection,
            config.protection.body_timeout,
            request,
            refusal,
        )
        .await;
    }
    let (key_id, limit_key, salt) = match authentication {
        Authentication::Active {
            key_id,
            limit_key,
            salt,
        } => (key_id, limit_key, salt),
        Authentication::Revoked(key_id) => return revoked_key(&state, &key_id),
        Authentication::Invalid => return unauthorized(&state),
    };
    let key_updates = state.keys.subscribe_key_updates();
    // Without usage recording no request is charged, so a budget never
    // trips: refuse the key instead of serving it without a limit.
    let admitted = if state.usage.is_none() && state.keys.has_token_budget(&limit_key) {
        Err(key_limits::LimitRejection::SpendNotRecorded)
    } else {
        state.keys.admit(&limit_key)
    };
    if let Err(rejection) = admitted {
        // The handler, not the middleware, refuses a per-key limit after the
        // middleware admitted the request, so it drains the body itself (same
        // as the middleware) to keep the connection and the router's pool
        // healthy. It releases the capacity slots first so the drain of a slow
        // refused upload does not hold a global or per-address slot.
        let refusal = limit_rejected(&state, &key_id, rejection);
        release_capacity(&request);
        return protection::refuse_unread(
            &state.protection,
            config.protection.body_timeout,
            request,
            refusal,
        )
        .await;
    }
    let started = Instant::now();
    let router_request = state.metrics.router_request(&state.router_label);
    let declared = request
        .headers()
        .get(header::CONTENT_LENGTH)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.parse::<usize>().ok());
    if declared.is_some_and(|length| length > config.maximum_body_bytes) {
        // The body is refused before it is read. Drain a body that is only
        // somewhat over the cap first, so the client receives the JSON 413
        // instead of a reset (`protection::refuse_oversize`); the front door
        // otherwise serves a bare 502 (OR-TRAFFIC-TESTS T5).
        let refusal = client_error(StatusCode::PAYLOAD_TOO_LARGE, "request_too_large");
        // Release the capacity slots first (same as the other handler
        // refusals) so draining a slow oversize upload holds no global or
        // per-address slot.
        release_capacity(&request);
        return protection::refuse_oversize(
            &state.protection,
            config.protection.body_timeout,
            config.maximum_body_bytes,
            request,
            refusal,
        )
        .await;
    }
    // The limiter's slot (per-key in admin mode, per-org in Cloud mode) is
    // taken before the body is read, so one key or org cannot hold more global
    // and per-address slots in the body read than its limit.
    let Ok(key_slot) = state
        .protection
        .key_slot(&limit_key, state.keys.concurrency(&limit_key))
    else {
        state
            .metrics
            .record_key_rejection("inference_capacity", &key_id);
        release_capacity(&request);
        return protection::refuse_unread(
            &state.protection,
            config.protection.body_timeout,
            request,
            protection::overload("inference_capacity"),
        )
        .await;
    };
    // The body's share of the memory budget, held until the router answers
    // (`crate::request_body`).
    let body_memory = &state.protection.body_memory;
    let mut body_reservation = match body_memory
        .reserve(
            request_body::read_cost(declared.unwrap_or(config.maximum_body_bytes)),
            config.protection.queue_timeout,
        )
        .await
    {
        Ok(reservation) => reservation,
        Err(error) => {
            let refusal = body_memory_refused(&state, &error);
            release_capacity(&request);
            drop(key_slot);
            return protection::refuse_unread(
                &state.protection,
                config.protection.body_timeout,
                request,
                refusal,
            )
            .await;
        }
    };
    let body = match tokio::time::timeout(
        config.protection.body_timeout,
        request_body::read(request.into_body(), declared, config.maximum_body_bytes),
    )
    .await
    {
        Ok(Ok(body)) => body,
        Ok(Err(request_body::ReadError::TooLarge)) => {
            return client_error(StatusCode::PAYLOAD_TOO_LARGE, "request_too_large");
        }
        Ok(Err(request_body::ReadError::Failed)) => {
            return client_error(StatusCode::BAD_REQUEST, "request_body_failed");
        }
        Err(_) => return client_error(StatusCode::REQUEST_TIMEOUT, "request_body_timeout"),
    };
    if let Err(error) = body_reservation.resize(
        request_body::parse_cost(body.len(), request_body::shape(&body)),
        body_memory,
    ) {
        return body_memory_refused(&state, &error);
    }
    let mut payload: Value = match serde_json::from_slice(&body) {
        Ok(payload) => payload,
        Err(_) => return client_error(StatusCode::BAD_REQUEST, "invalid_json"),
    };
    let Some(model) = payload
        .get("model")
        .and_then(Value::as_str)
        .map(str::to_owned)
    else {
        return client_error(StatusCode::BAD_REQUEST, "model_required");
    };
    if !state.live_catalog.accepts_model(&model, &key_id) {
        state
            .metrics
            .record_key_rejection("model_not_found", &key_id);
        // The served models are the same for every key: an unknown model is
        // not found, not an authorization failure of the key.
        return client_error(StatusCode::NOT_FOUND, "model_not_found");
    }
    if let Some(fields) = payload.as_object_mut() {
        fields.remove("cache_salt");
    }
    let salt = derive_cache_salt(&salt, cache_partition_key(api, &payload));
    let prepared = match api.prepare(&mut payload) {
        Ok(prepared) => prepared,
        Err(error) => {
            state.metrics.record_key_rejection(error.code(), &key_id);
            return error.response();
        }
    };
    let exclude_reasoning = prepared.exclude_reasoning;
    // The worker would refuse these only after it tokenizes the whole
    // prompt, or (`n` > 1 on a pair) never answer. The upstream body is
    // checked, so a field the API translation drops is not refused.
    if let Some(name) =
        inference_api::sanitize_parameters(&mut payload, &config.supported_parameters)
    {
        state
            .metrics
            .record_key_rejection("unsupported_parameter", &key_id);
        return inference_api::unsupported_parameter_response(&name);
    }
    let routing_key = state
        .routing_keys
        .as_ref()
        .and_then(|keys| keys.derive(&key_id, api.upstream_route(), &payload));
    let Some(resolved) = state.live_catalog.resolve_inference_model(
        &model,
        &key_id,
        routing_key.as_ref().map(HeaderValue::as_bytes),
    ) else {
        state
            .metrics
            .record_key_rejection("model_not_found", &key_id);
        return client_error(StatusCode::NOT_FOUND, "model_not_found");
    };
    if resolved.backend_model != model {
        payload["model"] = Value::String(resolved.backend_model.clone());
    }
    let model = resolved.public_model.as_str();
    payload["cache_salt"] = Value::String(salt);
    let mut usage_request = match &state.usage {
        Some(recorder) => {
            let Some(guard) = recorder.reserve(&key_id, model) else {
                state
                    .metrics
                    .record_key_rejection("usage_capacity", &key_id);
                return protection::overload("usage_capacity");
            };
            Some(
                guard
                    .charge_to(state.keys.clone())
                    .started_at(started_at_ms),
            )
        }
        None => None,
    };
    let internal_stream_usage = api.stream_usage(&payload, usage_request.is_some());
    let hide_final_usage = api.hide_usage(&payload, internal_stream_usage);
    // Usage in every chunk keeps the observation current when the client
    // closes the stream before the final usage frame.
    let continuous_usage = internal_stream_usage && usage_request.is_some();
    let intermediate_usage = api.intermediate_usage(&payload, continuous_usage);
    // `n: 2.0` passes the parameter checks, which compare numbers as floats.
    #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
    let choices_per_prompt = payload
        .get("n")
        .and_then(Value::as_f64)
        .filter(|n| n.fract() == 0.0 && *n >= 1.0)
        .map_or(1, |n| n as u64);
    // A text completion of several prompts has `n` choices for each. Other
    // APIs have one prompt, whatever their body's `prompt` field holds.
    let prompts = match payload.get("prompt").and_then(Value::as_array) {
        Some(prompts)
            if matches!(api, Api::Completions) && !prompts.iter().all(Value::is_number) =>
        {
            prompts.len() as u64
        }
        _ => 1,
    };
    let expected_choices = choices_per_prompt.saturating_mul(prompts);
    if internal_stream_usage {
        if !payload.get("stream_options").is_some_and(Value::is_object) {
            payload["stream_options"] = json!({});
        }
        payload["stream_options"]["include_usage"] = json!(true);
        if continuous_usage {
            payload["stream_options"]["continuous_usage_stats"] = json!(true);
        }
    }
    // Drop the read body before serialization. The parsed value holds the text.
    let capacity = body.len().saturating_add(256);
    drop(body);
    let mut written = Vec::with_capacity(capacity);
    if serde_json::to_writer(&mut written, &payload).is_err() {
        return client_error(StatusCode::BAD_REQUEST, "invalid_json");
    }
    let body = axum::body::Bytes::from(written);
    // The front door ends a request with no data after an hour. A stream
    // sends keep-alives; a non-streaming response has no bytes before it is
    // whole, so it gets its own, shorter limit.
    let streaming = payload.get("stream").and_then(Value::as_bool) == Some(true);
    let upstream_timeout = if streaming {
        config.upstream_timeout
    } else {
        config
            .upstream_timeout
            .min(config.protection.non_stream_timeout)
    };
    // Only the body to send stays: the parsed value goes before the queue.
    drop(payload);
    // A shrink cannot fail. A body that grew in the rewrite keeps the parse
    // share, which is larger than it.
    let _ = body_reservation.resize(body.len(), body_memory);
    let queue_started = Instant::now();
    state.metrics.enter_queue();
    let permits = state.protection.inference_permits(key_slot).await;
    state
        .metrics
        .leave_queue(queue_started.elapsed().as_secs_f64());
    let Ok(permits) = permits else {
        if let Some(usage) = &mut usage_request {
            usage.finish(usage::Outcome::Failed);
        }
        state
            .metrics
            .record_key_rejection("inference_capacity", &key_id);
        return protection::overload("inference_capacity");
    };
    let active_request = state.metrics.active_request();
    let mut upstream = state
        .http
        .post(format!(
            "{}{}",
            config.upstream_base_url,
            api.upstream_route()
        ))
        .timeout(upstream_timeout)
        .header(header::CONTENT_TYPE, "application/json")
        .header("x-request-id", &request_id);
    if let Some(value) = routing_key {
        upstream = upstream.header(routing_key::HEADER.clone(), value);
    }
    let mut send = Box::pin(upstream.body(body).send());
    let read_on = Arc::new(ReadOn::default());
    let header_wait = config.protection.stream_header_wait;
    let upstream = if streaming && !header_wait.is_zero() {
        let waited = tokio::time::timeout(header_wait, &mut send).await;
        // The router has not answered yet: answer 200 now and send
        // keep-alives, so the client and the proxies before it do not time
        // out a silent request.
        let Ok(upstream) = waited else {
            let relay = Relay {
                usage_request,
                metrics: Arc::clone(&state.metrics),
                keys: Arc::clone(&state.keys),
                key_updates,
                model: model.to_owned(),
                expected_backend_model: (resolved.from_endpoint_catalog
                    || resolved.backend_model != resolved.public_model)
                    .then_some(resolved.backend_model.clone()),
                key_id: key_id.clone(),
                started,
                api,
                exclude_reasoning,
                hide_final_usage,
                intermediate_usage,
                choices_per_prompt,
                expected_choices,
                first_token_timeout: config.protection.first_token_timeout,
                idle_timeout: config.protection.stream_idle_timeout,
                keep_alive: config.protection.stream_keep_alive,
                read_on: Arc::clone(&read_on),
            };
            let held = (permits, active_request, router_request);
            let mut response = Response::builder()
                .status(StatusCode::OK)
                .body(Body::from_stream(ClientBody::new(
                    early_stream(send, body_reservation, relay, held),
                    read_on,
                    &state.metrics,
                )))
                .unwrap_or_else(|_| Response::new(Body::empty()));
            response.headers_mut().insert(
                header::CONTENT_TYPE,
                HeaderValue::from_static("text/event-stream"),
            );
            state.metrics.record_request(model, &key_id, 200);
            state
                .metrics
                .observe_request_duration(model, 200, started.elapsed().as_secs_f64());
            state.audit.record(AuditEvent {
                request_id,
                route,
                status: 200,
                key_id: Some(key_id),
            });
            return response;
        };
        upstream
    } else {
        send.await
    };
    // The router has the whole body once it answers.
    drop(body_reservation);
    let upstream = match upstream {
        Ok(upstream) => upstream,
        Err(error) => {
            if let Some(usage) = &mut usage_request {
                usage.finish(usage::Outcome::Failed);
            }
            // A request that ran out of time after it connected reached the
            // router; a connect timeout is an unreachable router.
            let timed_out = error.is_timeout() && !error.is_connect();
            let status = if timed_out {
                StatusCode::GATEWAY_TIMEOUT
            } else {
                state.metrics.set_upstream_reachable(false);
                StatusCode::SERVICE_UNAVAILABLE
            };
            state
                .metrics
                .record_request(model, &key_id, status.as_u16());
            state.metrics.observe_request_duration(
                model,
                status.as_u16(),
                started.elapsed().as_secs_f64(),
            );
            state.audit.record(AuditEvent {
                request_id,
                route,
                status: status.as_u16(),
                key_id: Some(key_id),
            });
            return if timed_out {
                client_error(status, "upstream_timeout")
            } else {
                inference_unavailable()
            };
        }
    };
    state.metrics.set_upstream_reachable(true);
    let status = upstream.status();
    if status == StatusCode::SERVICE_UNAVAILABLE {
        if let Some(usage) = &mut usage_request {
            usage.finish(usage::Outcome::Failed);
        }
        state.metrics.set_upstream_reachable(false);
        state.metrics.record_request(model, &key_id, 503);
        state
            .metrics
            .observe_request_duration(model, 503, started.elapsed().as_secs_f64());
        state.audit.record(AuditEvent {
            request_id,
            route,
            status: 503,
            key_id: Some(key_id),
        });
        return inference_unavailable();
    }
    if !status.is_success() {
        // An error body of the inference server can quote the request, for
        // example a validation error with the offending input. The gateway
        // never reads, logs, or forwards it: the caller gets the status and a
        // fixed error body.
        if let Some(usage) = &mut usage_request {
            usage.finish(usage::Outcome::Failed);
        }
        let retry_after = safe_retry_after(upstream.headers());
        drop(upstream);
        state
            .metrics
            .record_request(model, &key_id, status.as_u16());
        state.metrics.observe_request_duration(
            model,
            status.as_u16(),
            started.elapsed().as_secs_f64(),
        );
        state.audit.record(AuditEvent {
            request_id,
            route,
            status: status.as_u16(),
            key_id: Some(key_id),
        });
        let mut response = upstream_error(status);
        if let Some(value) = retry_after {
            response.headers_mut().insert(header::RETRY_AFTER, value);
        }
        return response;
    }
    let content_type = upstream.headers().get(header::CONTENT_TYPE).cloned();
    let is_event_stream = content_type
        .as_ref()
        .and_then(|value| value.to_str().ok())
        .is_some_and(|value| value.starts_with("text/event-stream"));
    let rewrite_model = status.is_success()
        && (is_event_stream
            || content_type
                .as_ref()
                .and_then(|value| value.to_str().ok())
                .is_some_and(|value| value.starts_with("application/json")));
    let retry_after = safe_retry_after(upstream.headers());
    let relay = Relay {
        usage_request,
        metrics: Arc::clone(&state.metrics),
        keys: Arc::clone(&state.keys),
        key_updates,
        model: model.to_owned(),
        expected_backend_model: (resolved.from_endpoint_catalog
            || resolved.backend_model != resolved.public_model)
            .then_some(resolved.backend_model.clone()),
        key_id: key_id.clone(),
        started,
        api,
        exclude_reasoning,
        hide_final_usage,
        intermediate_usage,
        choices_per_prompt,
        expected_choices,
        first_token_timeout: config.protection.first_token_timeout,
        idle_timeout: config.protection.stream_idle_timeout,
        keep_alive: config.protection.stream_keep_alive,
        read_on: Arc::clone(&read_on),
    };
    let stream = relay_stream(
        upstream,
        status,
        is_event_stream,
        rewrite_model,
        relay,
        (permits, active_request, router_request),
    );
    let mut response = Response::builder()
        .status(status)
        .body(Body::from_stream(ClientBody::new(
            stream,
            read_on,
            &state.metrics,
        )))
        .unwrap_or_else(|_| Response::new(Body::empty()));
    if let Some(value) = content_type {
        response.headers_mut().insert(header::CONTENT_TYPE, value);
    }
    if let Some(value) = retry_after {
        response.headers_mut().insert(header::RETRY_AFTER, value);
    }
    state
        .metrics
        .record_request(model, &key_id, status.as_u16());
    state
        .metrics
        .observe_request_duration(model, status.as_u16(), started.elapsed().as_secs_f64());
    state.audit.record(AuditEvent {
        request_id,
        route,
        status: status.as_u16(),
        key_id: Some(key_id),
    });
    response
}

/// Set shortly before the gateway's graceful shutdown deadline: every open
/// stream then ends with its API's error event instead of a cut connection.
static STREAMS_ENDING: std::sync::LazyLock<tokio::sync::watch::Sender<bool>> =
    std::sync::LazyLock::new(|| tokio::sync::watch::Sender::new(false));

/// End every open stream with its API's error event (`STREAMS_ENDING`).
pub fn end_streams() {
    STREAMS_ENDING.send_replace(true);
}

/// What a streamed response needs from its request.
struct Relay {
    usage_request: Option<usage::RequestUsage>,
    metrics: Arc<GatewayMetrics>,
    keys: Arc<dyn ApiKeyVerifier>,
    key_updates: Option<tokio::sync::watch::Receiver<u64>>,
    model: String,
    expected_backend_model: Option<String>,
    key_id: String,
    started: Instant,
    api: Api,
    exclude_reasoning: bool,
    hide_final_usage: bool,
    intermediate_usage: model_response::IntermediateUsage,
    choices_per_prompt: u64,
    expected_choices: u64,
    first_token_timeout: Duration,
    idle_timeout: Duration,
    keep_alive: Duration,
    read_on: Arc<ReadOn>,
}

/// How long a stream is read on after its client closed it. Only the rest
/// of a stream that reports usage per chunk, or whose choice finished, is
/// read on, so this bounds an upstream that stalls.
const READ_ON_LIMIT: Duration = Duration::from_secs(10);

/// Shared by a stream body and its relay: whether the client closed the
/// body, and whether reading on would still observe the request's usage.
#[derive(Default)]
struct ReadOn {
    closed: AtomicBool,
    wanted: AtomicBool,
}

impl ReadOn {
    fn closed(&self) -> bool {
        self.closed.load(Ordering::Relaxed)
    }

    fn wanted(&self) -> bool {
        self.wanted.load(Ordering::Relaxed)
    }

    fn want(&self, wanted: bool) {
        self.wanted.store(wanted, Ordering::Relaxed);
    }
}

/// The body of a streamed response. When the client closes it while the
/// relay wants to read on (`ReadOn`), the relay goes on in a task without a
/// reader, so the tokens the upstream reports are still counted.
struct ClientBody<S: futures_util::Stream + Send + 'static> {
    relay: Option<Pin<Box<S>>>,
    read_on: Arc<ReadOn>,
    metrics: Arc<GatewayMetrics>,
}

impl<S: futures_util::Stream + Send + 'static> ClientBody<S> {
    fn new(relay: S, read_on: Arc<ReadOn>, metrics: &Arc<GatewayMetrics>) -> Self {
        Self {
            relay: Some(Box::pin(relay)),
            read_on,
            metrics: Arc::clone(metrics),
        }
    }
}

impl<S: futures_util::Stream + Send + 'static> futures_util::Stream for ClientBody<S> {
    type Item = S::Item;

    fn poll_next(mut self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<Option<S::Item>> {
        let Some(relay) = self.relay.as_mut() else {
            return Poll::Ready(None);
        };
        let polled = relay.as_mut().poll_next(context);
        // A relay that ended has nothing left to read on.
        if matches!(polled, Poll::Ready(None)) {
            self.relay = None;
        }
        polled
    }
}

impl<S: futures_util::Stream + Send + 'static> Drop for ClientBody<S> {
    fn drop(&mut self) {
        let Some(mut relay) = self.relay.take() else {
            return;
        };
        if !self.read_on.wanted() {
            return;
        }
        let Ok(runtime) = tokio::runtime::Handle::try_current() else {
            return;
        };
        self.read_on.closed.store(true, Ordering::Relaxed);
        let reading = self.metrics.read_after_close();
        // The relay stops at observed usage, the end or failure of the
        // upstream stream, `STREAMS_ENDING`, or `READ_ON_LIMIT`. It keeps its
        // permits until then: the upstream still works for it.
        runtime.spawn(async move {
            let _ = tokio::time::timeout(READ_ON_LIMIT, async {
                while relay.next().await.is_some() {}
            })
            .await;
            drop(relay);
            drop(reading);
        });
    }
}

enum StreamStop {
    GatewayStopping,
    KeyRevoked,
}

/// Resolves as soon as `key_id` is no longer active in `keys`. Pending forever
/// when the verifier does not publish snapshot updates.
async fn wait_key_revoked(
    keys: &Arc<dyn ApiKeyVerifier>,
    key_id: &str,
    updates: &mut Option<tokio::sync::watch::Receiver<u64>>,
) {
    let Some(receiver) = updates.as_mut() else {
        std::future::pending::<()>().await;
        return;
    };
    loop {
        if !keys.is_key_active(key_id) {
            return;
        }
        if receiver.changed().await.is_err() {
            std::future::pending::<()>().await;
            return;
        }
    }
}

/// The client's body of a router response: the converted chunks, SSE
/// keep-alives while the router is silent, and the API's error event when it
/// fails. `held` lives as long as the relay, which can outlive the body
/// (`ClientBody`): capacity permits and gauges.
#[allow(clippy::too_many_lines)]
fn relay_stream<H: Send + 'static>(
    upstream: reqwest::Response,
    status: StatusCode,
    is_event_stream: bool,
    rewrite_model: bool,
    relay: Relay,
    held: H,
) -> impl futures_util::Stream<Item = std::io::Result<axum::body::Bytes>> + Send {
    async_stream::stream! {
        let Relay {
            mut usage_request,
            metrics,
            keys,
            mut key_updates,
            model: metric_model,
            expected_backend_model,
            key_id: metric_key_id,
            started,
            api,
            exclude_reasoning,
            hide_final_usage,
            intermediate_usage,
            choices_per_prompt,
            expected_choices,
            first_token_timeout,
            idle_timeout,
            keep_alive,
            read_on,
        } = relay;
        let _held = held;
        let mut upstream_stream = upstream.bytes_stream();
        let mut response_metrics = ResponseMetrics::new();
        let mut observe = |value: &Value, observation| {
            response_metrics.observe(value, observation, &metrics, &metric_model, &metric_key_id, started);
        };
        let expected_model = usage_request.as_ref().map(|usage| {
            expected_backend_model
                .clone()
                .unwrap_or_else(|| usage.served_model().to_owned())
        });
        let mut model_response = model_response::ModelResponse::new(metric_model.clone(), is_event_stream).hide_final_usage(hide_final_usage).intermediate_usage(intermediate_usage).choices_per_prompt(choices_per_prompt).expected_choices(expected_choices).expected_model(expected_model).with_output(api.output(is_event_stream, exclude_reasoning));
        // The first chunk of a stream comes after the queue and the prefill
        // of the whole prompt, so it has its own, longer timeout.
        let mut deadline = tokio::time::Instant::now() + first_token_timeout;
        // An event stream gets an SSE comment after each `keep_alive` of
        // silence. The comment goes only after an empty line, the end of an
        // event, and does not move the deadline.
        let (mut event_ended, mut line_open) = (true, false);
        let mut ending = STREAMS_ENDING.subscribe();
        loop {
            if read_on.closed() && !read_on.wanted() { break; }
            let tick = if is_event_stream && event_ended {
                deadline.min(tokio::time::Instant::now() + keep_alive)
            } else {
                deadline
            };
            let watch_stream = is_event_stream && !model_response.stream_done();
            let waited = tokio::select! {
                biased;
                _ = ending.wait_for(|ending| *ending), if watch_stream => Err(StreamStop::GatewayStopping),
                () = wait_key_revoked(&keys, &metric_key_id, &mut key_updates), if watch_stream => Err(StreamStop::KeyRevoked),
                next = tokio::time::timeout_at(tick, upstream_stream.next()) => Ok(next),
            };
            let next = match waited {
                Ok(next) => next,
                // The gateway is about to end its graceful shutdown: end the
                // stream with the API's error event, not a cut connection.
                Err(StreamStop::GatewayStopping) => {
                    read_on.want(false);
                    if let Some(usage) = &mut usage_request { usage.finish(usage::Outcome::Interrupted); }
                    metrics.record_stream_error(api.metric_label(), "gateway_stopping");
                    yield stream_failure(model_response.failure(std::io::Error::other("gateway stopping")), event_ended, line_open);
                    break;
                }
                Err(StreamStop::KeyRevoked) => {
                    read_on.want(false);
                    if let Some(usage) = &mut usage_request { usage.finish(usage::Outcome::Interrupted); }
                    metrics.record_stream_error(api.metric_label(), "key_revoked");
                    yield stream_failure(
                        model_response.failure(std::io::Error::new(
                            std::io::ErrorKind::PermissionDenied,
                            "api key revoked",
                        )),
                        event_ended,
                        line_open,
                    );
                    break;
                }
            };
            let next = match next {
                Err(_) if tick < deadline => { yield Ok::<_, std::io::Error>(axum::body::Bytes::from_static(b": keep-alive\n\n")); continue; }
                next => next,
            };
            // The stream is over: a close from here on keeps its outcome.
            if !matches!(next, Ok(Some(Ok(_)))) { read_on.want(false); }
            match next {
                Ok(Some(Ok(chunk))) => {
                    deadline = tokio::time::Instant::now() + idle_timeout;
                    if rewrite_model {
                        let pushed = model_response.push_observed(&chunk, &mut observe);
                        if pushed.is_err() { read_on.want(false); }
                        // A chunk that ends in an error can still carry usage before it.
                        if let Some(usage) = &mut usage_request { usage.observation = model_response.observation(); }
                        match pushed {
                            Ok(output) => {
                                if let Some(usage) = &mut usage_request && model_response.stream_done() { usage.finish(usage::Outcome::Completed); }
                                if let Some(usage) = &usage_request {
                                    let observed = usage.observation.input.is_some() || usage.observation.output.is_some();
                                    // Read on only when the rest is short: the upstream reports
                                    // usage per chunk, or a choice already finished. A router that
                                    // drops `continuous_usage_stats` would otherwise decode to the end.
                                    let short = observed || model_response.choice_finished();
                                    read_on.want(is_event_stream && short && !(model_response.stream_done() || model_response.usage_complete()));
                                }
                                (event_ended, line_open) = sse_boundary(&output, event_ended, line_open);
                                if !output.is_empty() { yield Ok::<_, std::io::Error>(axum::body::Bytes::from(output)); }
                            },
                            Err(error) => { if let Some(usage) = &mut usage_request { usage.finish(if model_response::upstream_error_event(&error).is_some() { usage::Outcome::Failed } else { usage::Outcome::Interrupted }); } let reason = if model_response::upstream_error_event(&error).is_some() { "upstream_error" } else { "interrupted" }; metrics.record_stream_error(api.metric_label(), reason); yield stream_failure(model_response.failure(error), event_ended, line_open); break; }
                        }
                    } else {
                        yield Ok::<_, std::io::Error>(chunk);
                    }
                },
                Ok(Some(Err(_))) => {
                    if let Some(usage) = &mut usage_request { usage.finish(usage::Outcome::Interrupted); }
                    metrics.record_stream_error(api.metric_label(), "upstream_failed");
                    yield stream_failure(model_response.failure(std::io::Error::other("upstream response failed")), event_ended, line_open);
                    break;
                }
                Ok(None) => {
                    if rewrite_model {
                        let finished = model_response.finish_observed(&mut observe);
                        if let Some(usage) = &mut usage_request { usage.observation = model_response.observation(); }
                        match finished {
                            Ok(output) => {
                                if let Some(usage) = &mut usage_request {
                                    usage.finish(if !is_event_stream || model_response.stream_done() { usage::Outcome::Completed } else { usage::Outcome::Interrupted });
                                }
                                if !output.is_empty() { yield Ok(axum::body::Bytes::from(output)); }
                            },
                            Err(error) => { if let Some(usage) = &mut usage_request { usage.finish(if model_response::upstream_error_event(&error).is_some() { usage::Outcome::Failed } else { usage::Outcome::Interrupted }); } let reason = if model_response::upstream_error_event(&error).is_some() { "upstream_error" } else { "interrupted" }; metrics.record_stream_error(api.metric_label(), reason); yield stream_failure(model_response.failure(error), event_ended, line_open); },
                        }
                    } else if let Some(usage) = &mut usage_request {
                        usage.finish(if status.is_success() { usage::Outcome::Completed } else { usage::Outcome::Failed });
                    }
                    break;
                },
                Err(_) => {
                    if let Some(usage) = &mut usage_request { usage.finish(usage::Outcome::Interrupted); }
                    metrics.record_stream_error(api.metric_label(), "timeout");
                    yield stream_failure(model_response.failure(std::io::Error::new(std::io::ErrorKind::TimedOut, "upstream stream timed out")), event_ended, line_open);
                    break;
                }
            }
        }
        if read_on.closed() && let Some(usage) = &mut usage_request { usage.finish(usage::Outcome::Cancelled); }
        response_metrics.finish(&metrics, &metric_model, &metric_key_id);
    }
}

/// The body of a stream that answered 200 before the router's response
/// headers: keep-alives until they come, then the relay. A router failure or
/// refusal after that is the API's error event, and the request is not billed.
#[allow(clippy::too_many_lines)]
fn early_stream<F, B, H>(
    send: std::pin::Pin<Box<F>>,
    body_reservation: B,
    relay: Relay,
    held: H,
) -> impl futures_util::Stream<Item = std::io::Result<axum::body::Bytes>> + Send
where
    F: std::future::Future<Output = reqwest::Result<reqwest::Response>> + Send + 'static,
    B: Send + 'static,
    H: Send + 'static,
{
    async_stream::stream! {
        enum EarlyResult {
            Upstream(reqwest::Result<reqwest::Response>),
            GatewayStopping,
            KeyRevoked,
        }
        let mut send = send;
        let mut relay = relay;
        let mut ending = STREAMS_ENDING.subscribe();
        let keep_alive = relay.keep_alive;
        yield Ok::<_, std::io::Error>(axum::body::Bytes::from_static(b": keep-alive\n\n"));
        let result = loop {
            let waited = tokio::select! {
                biased;
                _ = ending.wait_for(|ending| *ending) => Some(EarlyResult::GatewayStopping),
                () = wait_key_revoked(&relay.keys, &relay.key_id, &mut relay.key_updates) => Some(EarlyResult::KeyRevoked),
                result = tokio::time::timeout(keep_alive, &mut send) => match result {
                    Ok(response) => Some(EarlyResult::Upstream(response)),
                    Err(_) => None,
                },
            };
            match waited {
                Some(done) => break done,
                None => yield Ok(axum::body::Bytes::from_static(b": keep-alive\n\n")),
            }
        };
        // The router has the whole body once it answers.
        drop(send);
        drop(body_reservation);
        let (failure, reason) = match result {
            EarlyResult::Upstream(Ok(upstream))
                if upstream.status().is_success()
                    && upstream
                        .headers()
                        .get(header::CONTENT_TYPE)
                        .and_then(|value| value.to_str().ok())
                        .is_some_and(|value| value.starts_with("text/event-stream")) =>
            {
                relay.metrics.set_upstream_reachable(true);
                let status = upstream.status();
                let mut stream = std::pin::pin!(relay_stream(upstream, status, true, true, relay, held));
                while let Some(chunk) = stream.next().await {
                    yield chunk;
                }
                return;
            }
            EarlyResult::Upstream(Ok(upstream)) => {
                let status = upstream.status();
                if status == StatusCode::SERVICE_UNAVAILABLE {
                    relay.metrics.set_upstream_reachable(false);
                }
                // A 4xx refusal is the request's fault; a 5xx is not. A late
                // 429 is a retryable rate-limit refusal, so it becomes an
                // in-stream rate-limit error rather than a server error.
                let rate_limited = status == StatusCode::TOO_MANY_REQUESTS;
                let client_error = status.is_client_error() && !rate_limited;
                (
                    std::io::Error::other(model_response::UpstreamErrorEvent {
                        client_error,
                        rate_limited,
                    }),
                    "upstream_refused",
                )
            }
            EarlyResult::GatewayStopping => (std::io::Error::other("gateway stopping"), "gateway_stopping"),
            EarlyResult::KeyRevoked => (
                std::io::Error::new(std::io::ErrorKind::PermissionDenied, "api key revoked"),
                "key_revoked",
            ),
            EarlyResult::Upstream(Err(error)) if error.is_timeout() && !error.is_connect() => {
                (
                    std::io::Error::new(std::io::ErrorKind::TimedOut, "upstream timed out"),
                    "timeout",
                )
            }
            EarlyResult::Upstream(Err(_)) => {
                relay.metrics.set_upstream_reachable(false);
                (std::io::Error::other("upstream unreachable"), "upstream_unreachable")
            }
        };
        if let Some(usage) = &mut relay.usage_request {
            usage.finish(usage::Outcome::Failed);
        }
        let mut model_response = model_response::ModelResponse::new(relay.model.clone(), true)
            .with_output(relay.api.output(true, relay.exclude_reasoning));
        relay.metrics.record_stream_error(relay.api.metric_label(), reason);
        yield stream_failure(model_response.failure(failure), true, false);
        drop(held);
    }
}

// CR does not affect framing. Only the last two other bytes can change
// whether a keep-alive or error would interrupt a partially sent event.
fn sse_boundary(bytes: &[u8], event_ended: bool, line_open: bool) -> (bool, bool) {
    let mut tail = bytes.iter().rev().filter(|&&b| b != b'\r');
    match tail.next() {
        None => (event_ended, line_open),
        Some(b'\n') => (tail.next().map_or(!line_open, |&b| b == b'\n'), false),
        Some(_) => (false, true),
    }
}

/// The error frame of a failed stream. It starts a new SSE event when the
/// bytes sent so far stop inside one.
fn stream_failure(
    frame: std::io::Result<Vec<u8>>,
    event_ended: bool,
    line_open: bool,
) -> std::io::Result<axum::body::Bytes> {
    frame.map(|frame| {
        let start: &[u8] = match (event_ended, line_open) {
            (true, _) => b"",
            (false, false) => b"\n",
            (false, true) => b"\n\n",
        };
        axum::body::Bytes::from([start, &frame].concat())
    })
}

/// Releases the capacity permits of a request the handler refuses before it
/// reads the body (`protection::CapacityPermits`), so the drain that follows
/// does not hold a global or per-address slot. A request refused by the
/// middleware before the handler ran carries no permits, so this is a no-op.
fn release_capacity(request: &Request) {
    if let Some(permits) = request.extensions().get::<protection::CapacityPermits>() {
        permits.release();
    }
}

fn body_memory_refused(state: &AppState, error: &request_body::ReserveError) -> Response<Body> {
    match error {
        request_body::ReserveError::TooLarge => {
            client_error(StatusCode::PAYLOAD_TOO_LARGE, "request_too_large")
        }
        request_body::ReserveError::Busy => {
            state.metrics.record_rejection("body_memory_capacity");
            protection::overload("body_memory_capacity")
        }
    }
}

/// Maximum byte length of an optional per-user prefix-cache partition key
/// (`prompt_cache_key`, or `metadata.user_id` on Messages). Longer values are
/// ignored and fall back to the API key's default salt.
const MAX_CACHE_PARTITION_KEY_BYTES: usize = 256;
const CACHE_PARTITION_CONTEXT: &[u8] = b"confidential.ai/gateway-cache-partition/v1";

/// Read the optional per-user prefix-cache partition key before `api.prepare`
/// translates or drops API-specific fields. Never logged.
fn cache_partition_key(api: Api, payload: &Value) -> Option<&str> {
    let value = match api {
        Api::ChatCompletions | Api::Completions | Api::Responses => payload.get("prompt_cache_key"),
        Api::Messages => payload
            .get("metadata")
            .and_then(Value::as_object)
            .and_then(|metadata| metadata.get("user_id")),
    };
    value
        .and_then(Value::as_str)
        .filter(|key| !key.is_empty() && key.len() <= MAX_CACHE_PARTITION_KEY_BYTES)
}

/// Derive the upstream `cache_salt` from the API key's base salt and an
/// optional per-user partition key. When absent, returns `key_salt` unchanged.
fn derive_cache_salt(key_salt: &str, partition_key: Option<&str>) -> String {
    let Some(partition_key) = partition_key else {
        return key_salt.to_owned();
    };
    let mut mac = Hmac::<Sha256>::new_from_slice(key_salt.as_bytes())
        .unwrap_or_else(|_| unreachable!("HMAC accepts a key of any length"));
    mac.update(CACHE_PARTITION_CONTEXT);
    let len = u32::try_from(partition_key.len()).unwrap_or(u32::MAX);
    mac.update(&len.to_be_bytes());
    mac.update(partition_key.as_bytes());
    hex::encode(mac.finalize().into_bytes())
}

enum Authentication {
    Active {
        key_id: String,
        limit_key: String,
        salt: String,
    },
    Revoked(String),
    Invalid,
}

/// `None`: the key source gave no answer.
async fn authenticate(state: &AppState, headers: &HeaderMap) -> Option<Authentication> {
    let Some(value) = headers
        .get(header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
    else {
        return Some(Authentication::Invalid);
    };
    let Some(bearer) = value.strip_prefix("Bearer ") else {
        return Some(Authentication::Invalid);
    };
    if bearer.is_empty() || bearer.len() > 256 {
        return Some(Authentication::Invalid);
    }
    let authentication = match state.keys.authenticate_with_limit_key(bearer).await.ok()? {
        AuthStatus::Active(authenticated) => {
            // A domain-specific MAC keyed by the bearer is stable across
            // gateway replicas and changes when the credential changes.
            let mut mac = Hmac::<Sha256>::new_from_slice(bearer.as_bytes())
                .unwrap_or_else(|_| unreachable!("HMAC accepts a key of any length"));
            mac.update(b"confidential.ai/gateway-cache-salt/v1");
            Authentication::Active {
                key_id: authenticated.key_id,
                limit_key: authenticated.limit_key,
                salt: hex::encode(mac.finalize().into_bytes()),
            }
        }
        AuthStatus::Revoked(key_id) => Authentication::Revoked(key_id),
        AuthStatus::Invalid => Authentication::Invalid,
    };
    Some(authentication)
}

fn unauthorized(state: &AppState) -> Response<Body> {
    state.metrics.record_rejection("invalid_api_key");
    client_error(StatusCode::UNAUTHORIZED, "invalid_api_key")
}

fn revoked_key(state: &AppState, key_id: &str) -> Response<Body> {
    state
        .metrics
        .record_key_rejection("revoked_api_key", key_id);
    client_error(StatusCode::UNAUTHORIZED, "invalid_api_key")
}

/// A per-key limit refused the request. The body names only the limit
/// kind: no key ID, no limit value and no spend.
fn limit_rejected(
    state: &AppState,
    key_id: &str,
    rejection: key_limits::LimitRejection,
) -> Response<Body> {
    let (code, message, retry_after_seconds) = match rejection {
        key_limits::LimitRejection::RateLimited {
            retry_after_seconds,
        } => (
            "rate_limit_exceeded",
            "The API key sent too many requests. Wait, then try again.",
            Some(retry_after_seconds),
        ),
        key_limits::LimitRejection::TokenBudgetExhausted {
            retry_after_seconds,
        } => (
            "insufficient_quota",
            "The API key used its token budget for this period.",
            Some(retry_after_seconds),
        ),
        key_limits::LimitRejection::SpendNotRecorded => (
            "token_budget_unavailable",
            "The API key has a token budget that this gateway cannot count.",
            None,
        ),
    };
    state.metrics.record_key_rejection(code, key_id);
    let mut response = (
        StatusCode::TOO_MANY_REQUESTS,
        Json(json!({"error":{"code":code,"message":message}})),
    )
        .into_response();
    response
        .extensions_mut()
        .insert(inference_api::ErrorCode(code));
    if let Some(seconds) = retry_after_seconds {
        response
            .headers_mut()
            .insert(header::RETRY_AFTER, HeaderValue::from(seconds));
    }
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}

fn client_error(status: StatusCode, code: &'static str) -> Response<Body> {
    let code = inference_api::ErrorCode(code);
    let mut response = (
        status,
        Json(json!({"error":{"code":code.0,"message":status.canonical_reason().unwrap_or("Request failed.")}})),
    ).into_response();
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response.extensions_mut().insert(code);
    response
}

/// The fixed error body for a non-success status of the inference server.
/// The code tells the caller the class of the failure; the upstream text is
/// dropped.
fn upstream_error(status: StatusCode) -> Response<Body> {
    let code = match status.as_u16() {
        400 | 422 => "invalid_request",
        404 => "not_found",
        408 => "request_timeout",
        413 => "request_too_large",
        429 => "rate_limited",
        400..=499 => "request_rejected",
        _ => "inference_error",
    };
    let kind = if status.is_client_error() {
        "invalid_request_error"
    } else {
        "server_error"
    };
    inference_api::tag_error((
        status,
        Json(json!({"error":{
            "code": code,
            "type": kind,
            "param": null,
            "message": "The inference server did not accept the request. The gateway does not return its error text.",
        }})),
    )
        .into_response(), code)
}

fn inference_unavailable() -> Response<Body> {
    let mut response = (
        StatusCode::SERVICE_UNAVAILABLE,
        Json(json!({"error":{
            "code":"inference_unavailable",
            "message":"Inference is temporarily unavailable."
        }})),
    )
        .into_response();
    response
        .extensions_mut()
        .insert(inference_api::ErrorCode("inference_unavailable"));
    // How long a worker stays unavailable is set by the router, not here: an
    // open circuit sheds it for the breaker cooldown (the chart's
    // --cb-timeout-duration-secs; the breaker is off with a single worker),
    // and otherwise the active health checker clears a recovered worker after
    // a few check intervals. A static 30 told every client to wait far longer
    // than that. 2 is a floor: long enough to avoid a tight retry loop, short
    // enough that a client retries promptly once the worker is back.
    response
        .headers_mut()
        .insert(header::RETRY_AFTER, HeaderValue::from_static("2"));
    response
}

fn safe_retry_after(headers: &HeaderMap) -> Option<HeaderValue> {
    let seconds = headers
        .get(header::RETRY_AFTER)?
        .to_str()
        .ok()?
        .parse::<u16>()
        .ok()?;
    if !(1..=3_600).contains(&seconds) {
        return None;
    }
    HeaderValue::from_str(&seconds.to_string()).ok()
}

fn request_id_from(headers: &HeaderMap) -> String {
    headers
        .get("x-request-id")
        .and_then(|value| value.to_str().ok())
        .filter(|value| valid_request_id(value))
        .map_or_else(|| Uuid::new_v4().to_string(), ToOwned::to_owned)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::metrics::MetricsSource;
    use axum::body::to_bytes;
    use tower::ServiceExt;

    struct Keys;
    impl ApiKeyVerifier for Keys {
        fn verify_bearer(&self, value: &str) -> Option<String> {
            (value == "accepted").then(|| "key_record_1".to_owned())
        }

        fn verify_revoked_bearer(&self, value: &str) -> Option<String> {
            (value == "revoked").then(|| "key_record_revoked".to_owned())
        }
    }

    struct Audit;
    impl AuditSink for Audit {
        fn record(&self, _: AuditEvent) {}
    }

    /// A key store before its first snapshot: it holds no key material, so
    /// the gateway must refuse every request.
    struct NotReadyKeys;
    impl ApiKeyVerifier for NotReadyKeys {
        fn verify_bearer(&self, _value: &str) -> Option<String> {
            None
        }

        fn is_ready(&self) -> bool {
            false
        }
    }

    fn app() -> Router {
        app_with_keys(Arc::new(Keys))
    }

    fn app_with_keys(keys: Arc<dyn ApiKeyVerifier>) -> Router {
        router(
            GatewayConfig {
                catalog_model_ids: vec!["deepseek".to_owned()],
                inference_model_ids: vec!["deepseek".to_owned()],
                upstream_base_url: "http://127.0.0.1:1".to_owned(),
                maximum_body_bytes: 1_024,
                upstream_timeout: Duration::from_secs(1),
                protection: ProtectionConfig::default(),
                supported_parameters: Vec::new(),
                provider_feed: None,
            },
            keys,
            Arc::new(Audit),
            Arc::new(GatewayMetrics::new("test")),
            reqwest::Client::new(),
        )
    }

    fn authorization() -> (&'static str, &'static str) {
        ("authorization", "Bearer accepted")
    }

    #[tokio::test]
    async fn admin_and_public_routes_share_request_capacity()
    -> Result<(), Box<dyn std::error::Error>> {
        let admin_path = "/admin";
        let admin = Router::new().route(admin_path, get(std::future::pending::<StatusCode>));
        let app = router_with_admin(
            GatewayConfig {
                catalog_model_ids: vec!["deepseek".to_owned()],
                inference_model_ids: vec!["deepseek".to_owned()],
                upstream_base_url: "http://127.0.0.1:1".to_owned(),
                maximum_body_bytes: 1_024,
                upstream_timeout: Duration::from_secs(1),
                protection: ProtectionConfig {
                    global_request_concurrency: 1,
                    ..ProtectionConfig::default()
                },
                supported_parameters: Vec::new(),
                provider_feed: None,
            },
            Arc::new(Keys),
            Arc::new(Audit),
            Arc::new(GatewayMetrics::new("test")),
            reqwest::Client::new(),
            None,
            admin,
        );
        let mut waiting = Box::pin(
            app.clone()
                .oneshot(Request::get(admin_path).body(Body::empty())?),
        );
        assert!(futures_util::poll!(&mut waiting).is_pending());
        let response = app
            .clone()
            .oneshot(Request::get("/health").body(Body::empty())?)
            .await?;
        assert_eq!(response.status(), StatusCode::TOO_MANY_REQUESTS);
        drop(waiting);
        let response = app
            .oneshot(Request::get("/health").body(Body::empty())?)
            .await?;
        assert_eq!(response.status(), StatusCode::OK);
        Ok(())
    }

    #[tokio::test]
    async fn model_catalog_never_requires_an_api_key() {
        for authorization in [None, Some("Bearer invalid"), Some("Bearer revoked")] {
            let mut request = Request::builder().uri("/v1/models");
            if let Some(value) = authorization {
                request = request.header(header::AUTHORIZATION, value);
            }
            let response = app()
                .oneshot(
                    request
                        .body(Body::empty())
                        .unwrap_or_else(|_| unreachable!()),
                )
                .await
                .unwrap_or_else(|_| unreachable!());
            assert_eq!(response.status(), StatusCode::OK);
            let body = to_bytes(response.into_body(), 1_024)
                .await
                .unwrap_or_else(|_| unreachable!());
            assert_eq!(
                serde_json::from_slice::<Value>(&body).unwrap_or_default()["data"],
                json!([
                    {"id":"deepseek","object":"model","owned_by":"confidential.ai"}
                ])
            );
        }
    }

    #[tokio::test]
    async fn unsupported_models_are_not_found() {
        for model in ["minimax-m3", "unknown"] {
            let response = app()
                .oneshot(
                    Request::builder()
                        .method("POST")
                        .uri("/v1/chat/completions")
                        .header(authorization().0, authorization().1)
                        .header(header::CONTENT_TYPE, "application/json")
                        .body(Body::from(format!(r#"{{"model":"{model}"}}"#)))
                        .unwrap_or_else(|_| unreachable!()),
                )
                .await
                .unwrap_or_else(|_| unreachable!());
            assert_eq!(response.status(), StatusCode::NOT_FOUND);
            let body = to_bytes(response.into_body(), 1_024)
                .await
                .unwrap_or_else(|_| unreachable!());
            assert_eq!(
                serde_json::from_slice::<Value>(&body).unwrap_or_default()["error"]["code"],
                "model_not_found"
            );
        }
    }

    #[tokio::test]
    async fn a_store_without_keys_keeps_the_catalog_and_rejects_inference() {
        let app = app_with_keys(Arc::new(NotReadyKeys));
        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/v1/models")
                    .header(authorization().0, authorization().1)
                    .body(Body::empty())
                    .unwrap_or_else(|_| unreachable!()),
            )
            .await
            .unwrap_or_else(|_| unreachable!());
        assert_eq!(response.status(), StatusCode::OK);
        let body = to_bytes(response.into_body(), 1_024)
            .await
            .unwrap_or_else(|_| unreachable!());
        assert_eq!(
            serde_json::from_slice::<Value>(&body).unwrap_or_default()["data"],
            json!([
                {"id":"deepseek","object":"model","owned_by":"confidential.ai"}
            ])
        );

        let response = app
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/v1/chat/completions")
                    .header(authorization().0, authorization().1)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(r#"{"model":"deepseek"}"#))
                    .unwrap_or_else(|_| unreachable!()),
            )
            .await
            .unwrap_or_else(|_| unreachable!());
        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    }

    #[tokio::test]
    async fn readiness_waits_for_the_keys() {
        let response = app_with_keys(Arc::new(NotReadyKeys))
            .oneshot(
                Request::builder()
                    .uri("/ready")
                    .body(Body::empty())
                    .unwrap_or_else(|_| unreachable!()),
            )
            .await
            .unwrap_or_else(|_| unreachable!());
        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    }

    #[tokio::test]
    async fn readiness_does_not_depend_on_inference() {
        let response = app()
            .oneshot(
                Request::builder()
                    .uri("/ready")
                    .body(Body::empty())
                    .unwrap_or_else(|_| unreachable!()),
            )
            .await
            .unwrap_or_else(|_| unreachable!());
        assert_eq!(response.status(), StatusCode::OK);
        let body = to_bytes(response.into_body(), 1_024)
            .await
            .unwrap_or_else(|_| unreachable!());
        assert_eq!(
            serde_json::from_slice::<Value>(&body).unwrap_or_default(),
            json!({"status":"ready"})
        );
    }

    #[tokio::test]
    async fn unreachable_inference_returns_a_structured_503() {
        let response = app()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/v1/chat/completions")
                    .header(authorization().0, authorization().1)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(r#"{"model":"deepseek"}"#))
                    .unwrap_or_else(|_| unreachable!()),
            )
            .await
            .unwrap_or_else(|_| unreachable!());
        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(response.headers()[header::RETRY_AFTER], "2");
        let body = to_bytes(response.into_body(), 1_024)
            .await
            .unwrap_or_else(|_| unreachable!());
        assert_eq!(
            serde_json::from_slice::<Value>(&body).unwrap_or_default()["error"]["code"],
            "inference_unavailable"
        );
    }

    #[tokio::test]
    async fn a_cold_start_registry_verifier_answers_service_unavailable() {
        let app = app_with_keys(Arc::new(NotReadyKeys));
        let response = app
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/v1/chat/completions")
                    .header(authorization().0, authorization().1)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(r#"{"model":"deepseek"}"#))
                    .unwrap_or_else(|_| unreachable!()),
            )
            .await
            .unwrap_or_else(|_| unreachable!());
        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
        let body = to_bytes(response.into_body(), 1_024)
            .await
            .unwrap_or_else(|_| unreachable!());
        assert_eq!(
            serde_json::from_slice::<Value>(&body).unwrap_or_default()["error"]["code"],
            "key_registry_not_ready"
        );
    }

    #[tokio::test]
    async fn browsers_may_send_a_routing_key() {
        let response = app()
            .oneshot(
                Request::builder()
                    .method("OPTIONS")
                    .uri("/v1/chat/completions")
                    .header(header::ORIGIN, "https://client.example")
                    .header(header::ACCESS_CONTROL_REQUEST_METHOD, "POST")
                    .header(header::ACCESS_CONTROL_REQUEST_HEADERS, "x-smg-routing-key")
                    .body(Body::empty())
                    .unwrap_or_else(|_| unreachable!()),
            )
            .await
            .unwrap_or_else(|_| unreachable!());
        let allowed = response.headers()[header::ACCESS_CONTROL_ALLOW_HEADERS]
            .to_str()
            .unwrap_or_default();
        assert!(allowed.contains("x-smg-routing-key"), "{allowed}");
    }

    #[test]
    fn sse_boundaries_survive_arbitrary_chunk_splits() {
        for (frame, expected) in [
            (&b"data: hello"[..], (false, true)),
            (&b"data: hello\r\n"[..], (false, false)),
            (&b"data: hello\r\n\r\n"[..], (true, false)),
            (&b"data: a\n\ndata: b\n"[..], (false, false)),
        ] {
            for split in 0..=frame.len() {
                let (ended, open) = sse_boundary(&frame[..split], true, false);
                assert_eq!(sse_boundary(&frame[split..], ended, open), expected);
            }
        }
    }

    #[test]
    fn a_stream_error_frame_starts_a_new_event() {
        let frame = || Ok(b"data: {}\n\n".to_vec());
        let sent = |event_ended, line_open| {
            stream_failure(frame(), event_ended, line_open).unwrap_or_default()
        };
        assert_eq!(&sent(true, false)[..], b"data: {}\n\n");
        assert_eq!(&sent(false, false)[..], b"\ndata: {}\n\n");
        assert_eq!(&sent(false, true)[..], b"\n\ndata: {}\n\n");
    }

    #[test]
    fn retry_after_accepts_only_bounded_integer_seconds() {
        let mut headers = HeaderMap::new();
        headers.insert(header::RETRY_AFTER, HeaderValue::from_static("60"));
        assert_eq!(
            safe_retry_after(&headers),
            Some(HeaderValue::from_static("60"))
        );
        headers.insert(
            header::RETRY_AFTER,
            HeaderValue::from_static("Wed, 21 Oct 2030 07:28:00 GMT"),
        );
        assert_eq!(safe_retry_after(&headers), None);
        headers.insert(header::RETRY_AFTER, HeaderValue::from_static("65535"));
        assert_eq!(safe_retry_after(&headers), None);
    }

    #[test]
    fn records_only_safe_openai_usage_from_json() {
        let metrics = GatewayMetrics::new("production");
        let mut response = model_response::ModelResponse::new("deepseek".into(), false);
        let mut facts = ResponseMetrics::new();
        response.push_observed(br#"{"choices":[{"message":{"content":"private"},"finish_reason":"stop"}],"usage":{"prompt_tokens":11,"completion_tokens":7,"prompt_tokens_details":{"cached_tokens":3}}}"#, &mut |_, _| {}).unwrap_or_else(|_| unreachable!());
        response
            .finish_observed(&mut |value, observation| {
                facts.observe(
                    value,
                    observation,
                    &metrics,
                    "deepseek",
                    "key_safe_1",
                    Instant::now(),
                );
            })
            .unwrap_or_else(|_| unreachable!());
        facts.finish(&metrics, "deepseek", "key_safe_1");
        let rendered = metrics.render_prometheus();
        assert!(rendered.contains("gen_ai_client_token_usage"));
        let key_label = format!("key_id=\"{}\"", metrics.key_pseudonym("key_safe_1"));
        assert!(rendered.contains(&key_label));
        assert!(!rendered.contains("key_safe_1"));
        assert!(rendered.contains("type=\"input\""));
        assert!(rendered.contains("type=\"output\""));
        assert!(rendered.contains("gen_ai_usage_cache_read_input_tokens"));
        assert!(rendered.contains("reason=\"stop\""));
        assert!(!rendered.contains("private"));
    }

    #[test]
    fn records_stream_timing_and_usage_without_content() {
        let metrics = GatewayMetrics::new("production");
        let mut stream = ResponseMetrics::new();
        let mut response = model_response::ModelResponse::new("deepseek".into(), true);
        let started = Instant::now();
        response
            .push_observed(
                b"data: {\"choices\":[{\"delta\":{\"content\":\"SENSITIVE_OUTPUT_123\"}}]}\n\n",
                &mut |value, observation| {
                    stream.observe(
                        value,
                        observation,
                        &metrics,
                        "deepseek",
                        "key_safe_2",
                        started,
                    );
                },
            )
            .unwrap_or_else(|_| unreachable!());
        response.push_observed(b"data: {\"choices\":[{\"delta\":{\"content\":\"SENSITIVE_OUTPUT_456\"},\"finish_reason\":\"stop\"}],\"usage\":{\"prompt_tokens\":2,\"completion_tokens\":2,\"prompt_tokens_details\":{\"cached_tokens\":1}}}\n\n", &mut |value, observation| stream.observe(value, observation, &metrics, "deepseek", "key_safe_2", started)).unwrap_or_else(|_| unreachable!());
        stream.finish(&metrics, "deepseek", "key_safe_2");
        let rendered = metrics.render_prometheus();
        assert!(rendered.contains("gen_ai_server_time_to_first_token_count"));
        assert!(rendered.contains("gateway_time_to_first_token_seconds_count"));
        assert!(rendered.contains("cache_status=\"cached\""));
        assert!(rendered.contains("gen_ai_server_time_per_output_token_count"));
        assert!(rendered.contains("gateway_tokens_per_second_count"));
        assert!(rendered.contains("gen_ai_client_token_usage"));
        assert!(!rendered.contains("SENSITIVE_OUTPUT_123"));
        assert!(!rendered.contains("SENSITIVE_OUTPUT_456"));
    }

    /// A key store that authenticates one bearer and then refuses it with a
    /// per-key rate limit, the refusal a burst on the candidate hits.
    struct RateLimitedKeys;
    impl ApiKeyVerifier for RateLimitedKeys {
        fn verify_bearer(&self, value: &str) -> Option<String> {
            (value == "accepted").then(|| "key_record_1".to_owned())
        }

        fn admit(&self, _key_id: &str) -> Result<(), key_limits::LimitRejection> {
            Err(key_limits::LimitRejection::RateLimited {
                retry_after_seconds: 1,
            })
        }
    }

    fn app_with_protection(keys: Arc<dyn ApiKeyVerifier>, protection: ProtectionConfig) -> Router {
        router(
            GatewayConfig {
                catalog_model_ids: vec!["deepseek".to_owned()],
                inference_model_ids: vec!["deepseek".to_owned()],
                upstream_base_url: "http://127.0.0.1:1".to_owned(),
                maximum_body_bytes: protection.maximum_body_bytes,
                upstream_timeout: Duration::from_secs(1),
                protection,
                supported_parameters: Vec::new(),
                provider_feed: None,
            },
            keys,
            Arc::new(Audit),
            Arc::new(GatewayMetrics::new("test")),
            reqwest::Client::new(),
        )
    }

    fn post_with_body(body: Body, declared: usize) -> Request {
        Request::builder()
            .method("POST")
            .uri("/v1/chat/completions")
            .header(authorization().0, authorization().1)
            .header(header::CONTENT_TYPE, "application/json")
            .header(
                header::CONTENT_LENGTH,
                HeaderValue::from_str(&declared.to_string()).unwrap_or_else(|_| unreachable!()),
            )
            .body(body)
            .unwrap_or_else(|_| unreachable!())
    }

    #[tokio::test]
    async fn a_per_key_limit_refusal_drains_the_body_and_keeps_the_connection() {
        // The handler, not the middleware, raises the per-key refusal, so it is
        // the handler that must drain the body for the connection to survive.
        let app = app_with_protection(
            Arc::new(RateLimitedKeys),
            ProtectionConfig {
                maximum_body_bytes: 256 * 1024,
                ..ProtectionConfig::default()
            },
        );
        let body = vec![b'x'; 200 * 1024];
        let response = app
            .oneshot(post_with_body(Body::from(body.clone()), body.len()))
            .await
            .unwrap_or_else(|_| unreachable!());
        assert_eq!(response.status(), StatusCode::TOO_MANY_REQUESTS);
        assert!(response.headers().contains_key(header::RETRY_AFTER));
        assert!(
            response.headers().get(header::CONNECTION).is_none(),
            "a per-key refusal that drained the body keeps the connection"
        );
    }

    #[tokio::test]
    async fn a_per_key_limit_refusal_closes_an_oversized_body() {
        // A body whose declared length is over the accepted size is left
        // unread, so the per-key refusal says the connection closes.
        let app = app_with_protection(
            Arc::new(RateLimitedKeys),
            ProtectionConfig {
                maximum_body_bytes: 256 * 1024,
                ..ProtectionConfig::default()
            },
        );
        let response = app
            .oneshot(post_with_body(Body::from(vec![b'x'; 16]), 256 * 1024 + 1))
            .await
            .unwrap_or_else(|_| unreachable!());
        assert_eq!(response.status(), StatusCode::TOO_MANY_REQUESTS);
        assert_eq!(
            response.headers().get(header::CONNECTION),
            Some(&HeaderValue::from_static("close"))
        );
    }

    /// A key source that answers through `lookup`, as Confidential Cloud
    /// keys do: no answer, or a refusal.
    struct LookupKeys(bool);
    impl ApiKeyVerifier for LookupKeys {
        fn verify_bearer(&self, _value: &str) -> Option<String> {
            None
        }

        fn lookup<'a>(
            &'a self,
            _bearer: &'a str,
        ) -> BoxFuture<'a, Result<Option<String>, NoAnswer>> {
            let answer = if self.0 { Err(NoAnswer) } else { Ok(None) };
            Box::pin(std::future::ready(answer))
        }
    }

    #[tokio::test]
    async fn a_key_source_without_an_answer_is_503_and_a_refusal_is_401() {
        for (no_answer, status, code) in [
            (
                true,
                StatusCode::SERVICE_UNAVAILABLE,
                "key_registry_not_ready",
            ),
            (false, StatusCode::UNAUTHORIZED, "invalid_api_key"),
        ] {
            let app =
                app_with_protection(Arc::new(LookupKeys(no_answer)), ProtectionConfig::default());
            let ready = app
                .clone()
                .oneshot(
                    Request::builder()
                        .uri("/ready")
                        .body(Body::empty())
                        .unwrap_or_else(|_| unreachable!()),
                )
                .await
                .unwrap_or_else(|_| unreachable!());
            assert_eq!(ready.status(), StatusCode::OK, "no snapshot to wait for");
            let response = app
                .oneshot(post_with_body(Body::from("{}"), 2))
                .await
                .unwrap_or_else(|_| unreachable!());
            assert_eq!(response.status(), status);
            let bytes = to_bytes(response.into_body(), 1_024)
                .await
                .unwrap_or_else(|_| unreachable!());
            assert_eq!(
                serde_json::from_slice::<Value>(&bytes).unwrap_or_default()["error"]["code"],
                code
            );
        }
    }

    #[tokio::test]
    async fn a_not_ready_refusal_drains_the_body_and_keeps_the_connection() {
        let app = app_with_protection(
            Arc::new(NotReadyKeys),
            ProtectionConfig {
                maximum_body_bytes: 256 * 1024,
                ..ProtectionConfig::default()
            },
        );
        let body = vec![b'x'; 200 * 1024];
        let response = app
            .oneshot(post_with_body(Body::from(body.clone()), body.len()))
            .await
            .unwrap_or_else(|_| unreachable!());
        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert!(
            response.headers().get(header::CONNECTION).is_none(),
            "a not-ready refusal that drained the body keeps the connection"
        );
    }

    #[tokio::test]
    async fn a_body_memory_refusal_drains_the_body_and_keeps_the_connection() {
        // A tiny budget refuses the request's memory cost, but the wire body is
        // within the accepted size, so the refusal drains it and keeps the
        // connection.
        let app = app_with_protection(
            Arc::new(Keys),
            ProtectionConfig {
                maximum_body_bytes: 256 * 1024,
                body_memory_bytes: 1_000,
                ..ProtectionConfig::default()
            },
        );
        let body = vec![b'x'; 200 * 1024];
        let response = app
            .oneshot(post_with_body(Body::from(body.clone()), body.len()))
            .await
            .unwrap_or_else(|_| unreachable!());
        assert_eq!(response.status(), StatusCode::PAYLOAD_TOO_LARGE);
        assert!(
            response.headers().get(header::CONNECTION).is_none(),
            "a body-memory refusal that drained the body keeps the connection"
        );
    }

    // Each handler refusal that drains the body (a per-key limit, the key store
    // not ready, the body-memory budget) must release its capacity permits
    // before the drain, so a slow refused upload does not hold a global,
    // per-address or key slot. Each is pinned to 1, so a second request
    // reaches its own refusal only if the first released them; otherwise it
    // gets request_capacity, address_capacity or inference_capacity.
    async fn a_refusal_releases_capacity_before_draining(
        keys: Arc<dyn ApiKeyVerifier>,
        protection: ProtectionConfig,
        refusal_code: &str,
    ) {
        let app = app_with_protection(keys, protection);
        // The first request's body signals when the drain first reads it, then
        // never ends. The drain is reached only after the refusal released its
        // capacity permit, so the signal is an explicit "capacity released"
        // marker, not an inference from a pending poll.
        let (drain_started, mut drain_started_rx) = tokio::sync::mpsc::unbounded_channel();
        let mut signalled = false;
        let signalling_body = Body::from_stream(futures_util::stream::poll_fn(move |_| {
            if !signalled {
                signalled = true;
                let _ = drain_started.send(());
            }
            std::task::Poll::<Option<Result<axum::body::Bytes, std::io::Error>>>::Pending
        }));
        let refused = tokio::spawn(app.clone().oneshot(post_with_body(signalling_body, 1_024)));
        drain_started_rx
            .recv()
            .await
            .unwrap_or_else(|| unreachable!("the refusal began draining the body"));
        // The slot is free now, so this request reaches the handler and its own
        // refusal rather than request_capacity from the middleware.
        let second = app
            .oneshot(post_with_body(Body::from("{}"), 2))
            .await
            .unwrap_or_else(|_| unreachable!());
        // The first refusal holds the only drain slot, so this one is not read.
        assert_eq!(second.headers()[header::CONNECTION], "close");
        let body = to_bytes(second.into_body(), 1_024)
            .await
            .unwrap_or_else(|_| unreachable!());
        assert_eq!(
            serde_json::from_slice::<Value>(&body).unwrap_or_default()["error"]["code"],
            refusal_code,
            "the second request reached its own refusal, so the draining one released its capacity"
        );
        refused.abort();
    }

    #[tokio::test]
    async fn a_per_key_refusal_releases_capacity_before_draining() {
        a_refusal_releases_capacity_before_draining(
            Arc::new(RateLimitedKeys),
            ProtectionConfig {
                global_request_concurrency: 1,
                per_address_concurrency: 1,
                maximum_body_bytes: 256 * 1024,
                ..ProtectionConfig::default()
            },
            "rate_limit_exceeded",
        )
        .await;
    }

    #[tokio::test]
    async fn a_not_ready_refusal_releases_capacity_before_draining() {
        a_refusal_releases_capacity_before_draining(
            Arc::new(NotReadyKeys),
            ProtectionConfig {
                global_request_concurrency: 1,
                per_address_concurrency: 1,
                maximum_body_bytes: 256 * 1024,
                ..ProtectionConfig::default()
            },
            "key_registry_not_ready",
        )
        .await;
    }

    #[tokio::test]
    async fn a_body_memory_refusal_releases_capacity_before_draining() {
        // A budget below any request's read cost refuses every body for memory,
        // so both the draining first request and the second are refused there.
        a_refusal_releases_capacity_before_draining(
            Arc::new(Keys),
            ProtectionConfig {
                global_request_concurrency: 1,
                per_address_concurrency: 1,
                per_key_concurrency: 1,
                maximum_body_bytes: 256 * 1024,
                body_memory_bytes: 1,
                ..ProtectionConfig::default()
            },
            "request_too_large",
        )
        .await;
    }

    // The oversize refusal (a declared length over the cap) also releases its
    // capacity before the bounded lingering drain, so a second oversize request
    // reaches its own 413 rather than request_capacity from the middleware.
    #[tokio::test]
    async fn an_oversize_refusal_releases_capacity_before_draining() {
        let protection = ProtectionConfig {
            global_request_concurrency: 1,
            per_address_concurrency: 1,
            per_key_concurrency: 1,
            maximum_body_bytes: 512,
            ..ProtectionConfig::default()
        };
        let app = app_with_protection(Arc::new(Keys), protection);
        // A declared length over the cap takes the oversize path. The body
        // signals when the drain first reads it, then never ends, so the drain
        // is reached only after the refusal released its capacity permit.
        let (drain_started, mut drain_started_rx) = tokio::sync::mpsc::unbounded_channel();
        let mut signalled = false;
        let signalling_body = Body::from_stream(futures_util::stream::poll_fn(move |_| {
            if !signalled {
                signalled = true;
                let _ = drain_started.send(());
            }
            std::task::Poll::<Option<Result<axum::body::Bytes, std::io::Error>>>::Pending
        }));
        let refused = tokio::spawn(app.clone().oneshot(post_with_body(signalling_body, 600)));
        drain_started_rx
            .recv()
            .await
            .unwrap_or_else(|| unreachable!("the oversize refusal began draining the body"));
        // The slot is free now, so this oversize request reaches the handler's
        // own 413 rather than request_capacity from the middleware.
        let second = app
            .oneshot(post_with_body(Body::from(vec![b'x'; 600]), 600))
            .await
            .unwrap_or_else(|_| unreachable!());
        assert_eq!(second.headers()[header::CONNECTION], "close");
        let body = to_bytes(second.into_body(), 1_024)
            .await
            .unwrap_or_else(|_| unreachable!());
        assert_eq!(
            serde_json::from_slice::<Value>(&body).unwrap_or_default()["error"]["code"],
            "request_too_large",
            "the second oversize request reached its own 413, so the draining one released its capacity"
        );
        refused.abort();
    }

    // A declared length over the cap gets the drained 413 even when the key is
    // full: the oversize check takes no key slot.
    #[tokio::test]
    async fn an_oversize_request_of_a_full_key_gets_its_413() {
        let app = app_with_protection(
            Arc::new(Keys),
            ProtectionConfig {
                per_key_concurrency: 1,
                maximum_body_bytes: 512,
                ..ProtectionConfig::default()
            },
        );
        let (polled, mut polls) = tokio::sync::mpsc::unbounded_channel();
        let stalled = Body::from_stream(futures_util::stream::poll_fn(move |_| {
            let _ = polled.send(());
            std::task::Poll::<Option<Result<axum::body::Bytes, std::io::Error>>>::Pending
        }));
        let holding = tokio::spawn(app.clone().oneshot(post_with_body(stalled, 100)));
        polls
            .recv()
            .await
            .unwrap_or_else(|| unreachable!("the first request reads its body"));
        let oversize = app
            .oneshot(post_with_body(Body::from(vec![b'x'; 600]), 600))
            .await
            .unwrap_or_else(|_| unreachable!());
        assert_eq!(oversize.status(), StatusCode::PAYLOAD_TOO_LARGE);
        assert!(oversize.headers().get(header::CONNECTION).is_none());
        holding.abort();
    }
}
