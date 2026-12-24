//! Bounded public request controls.

use std::{
    collections::HashMap,
    net::{IpAddr, SocketAddr},
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

use axum::{
    body::{Body, HttpBody as _},
    extract::{ConnectInfo, Request, State},
    http::{HeaderMap, HeaderValue, Response, StatusCode, header},
    middleware::Next,
};
use ipnet::IpNet;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

const ADDRESS_CAPACITY: usize = 4_096;

#[derive(Clone, Debug)]
pub struct ProtectionConfig {
    pub maximum_headers: usize,
    pub maximum_header_bytes: usize,
    pub maximum_uri_bytes: usize,
    pub body_timeout: Duration,
    /// The longest wait for the first chunk of the response body after the
    /// router sends its headers: the queue and prefill time of a streaming
    /// request.
    pub first_token_timeout: Duration,
    /// The longest wait for each later chunk of the response body.
    pub stream_idle_timeout: Duration,
    /// The longest silence on an event stream before the gateway sends an
    /// SSE comment, so proxies and clients do not time out during a long
    /// prefill. It does not extend the two timeouts above.
    pub stream_keep_alive: Duration,
    /// The total time of a non-streaming request, at most the upstream
    /// timeout. It stays below the front door's limit for a request that
    /// sends no data, so the gateway answers 504 before the front door does.
    pub non_stream_timeout: Duration,
    /// How long a streaming request waits for the router's response headers
    /// before the gateway answers 200 itself and sends keep-alives. Zero
    /// waits for the router, as a non-streaming request does.
    pub stream_header_wait: Duration,
    /// The memory budget of all request bodies in progress together
    /// (`crate::request_body`).
    pub body_memory_bytes: usize,
    /// The largest request body the gateway accepts (`maximum_body_bytes`).
    /// A refusal drains a body up to this size so the connection can stay
    /// open.
    pub maximum_body_bytes: usize,
    pub global_request_concurrency: usize,
    pub per_address_concurrency: usize,
    pub inference_concurrency: usize,
    pub inference_queue: usize,
    pub queue_timeout: Duration,
    pub per_key_concurrency: usize,
    pub requests_per_address_per_second: u32,
    pub trusted_proxy_cidrs: Vec<IpNet>,
}

impl Default for ProtectionConfig {
    fn default() -> Self {
        Self {
            maximum_headers: 64,
            maximum_header_bytes: 16 * 1_024,
            maximum_uri_bytes: 2 * 1_024,
            body_timeout: Duration::from_secs(10),
            first_token_timeout: Duration::from_secs(60),
            stream_idle_timeout: Duration::from_secs(60),
            stream_keep_alive: Duration::from_secs(15),
            non_stream_timeout: Duration::from_secs(3_500),
            stream_header_wait: Duration::from_secs(5),
            body_memory_bytes: 256 << 20,
            maximum_body_bytes: 32 << 20,
            global_request_concurrency: 256,
            per_address_concurrency: 16,
            inference_concurrency: 64,
            inference_queue: 64,
            queue_timeout: Duration::from_secs(2),
            per_key_concurrency: 4,
            requests_per_address_per_second: 30,
            trusted_proxy_cidrs: Vec::new(),
        }
    }
}

#[derive(Clone)]
pub struct ProtectionState {
    pub config: ProtectionConfig,
    pub body_memory: crate::request_body::BodyMemory,
    inference_slots: Arc<Semaphore>,
    inference_admission: Arc<Semaphore>,
    public_requests: Arc<Semaphore>,
    /// Refusals that drain their body at once (`drain_body`).
    refusal_drains: Arc<Semaphore>,
    address_slots: Arc<Mutex<HashMap<IpAddr, Arc<Semaphore>>>>,
    key_slots: Arc<Mutex<HashMap<String, KeySlots>>>,
    addresses: Arc<Mutex<AddressWindows>>,
}

struct AddressWindows {
    entries: HashMap<IpAddr, AddressWindow>,
    last_pruned: Instant,
}

/// A key's slots and the limit they were made with.
type KeySlots = (usize, Arc<Semaphore>);

#[derive(Clone, Copy)]
struct AddressWindow {
    started: Instant,
    requests: u32,
}

/// One slot of a key's concurrency limit (`ProtectionState::key_slot`).
pub struct KeySlot {
    _permit: OwnedSemaphorePermit,
}

pub struct InferencePermits {
    _key: KeySlot,
    _admission: OwnedSemaphorePermit,
    _execution: OwnedSemaphorePermit,
}

#[derive(Debug)]
pub struct CapacityError;

impl ProtectionState {
    #[must_use]
    pub fn new(config: ProtectionConfig) -> Self {
        Self {
            inference_slots: Arc::new(Semaphore::new(config.inference_concurrency)),
            inference_admission: Arc::new(Semaphore::new(
                config
                    .inference_concurrency
                    .saturating_add(config.inference_queue),
            )),
            public_requests: Arc::new(Semaphore::new(config.global_request_concurrency)),
            refusal_drains: Arc::new(Semaphore::new(config.global_request_concurrency)),
            address_slots: Arc::new(Mutex::new(HashMap::new())),
            key_slots: Arc::new(Mutex::new(HashMap::new())),
            addresses: Arc::new(Mutex::new(AddressWindows {
                entries: HashMap::new(),
                last_pruned: Instant::now(),
            })),
            body_memory: crate::request_body::BodyMemory::new(config.body_memory_bytes),
            config,
        }
    }

    /// Take one slot of the key's concurrency limit. `key_concurrency` is the
    /// key's own limit (`crate::key_limits`); `None` takes
    /// `per_key_concurrency`.
    ///
    /// # Errors
    ///
    /// Returns an error when the key has no slot free.
    pub fn key_slot(
        &self,
        key_id: &str,
        key_concurrency: Option<usize>,
    ) -> Result<KeySlot, CapacityError> {
        let limit = key_concurrency.unwrap_or(self.config.per_key_concurrency);
        let key_slots = {
            let mut slots = self.key_slots.lock().map_err(|_| CapacityError)?;
            if let Some(slot) = slots.get_mut(key_id) {
                // A changed limit takes new slots. Requests that hold the old
                // ones finish on them, so the key can briefly exceed the new
                // limit by those requests.
                if slot.0 != limit {
                    *slot = (limit, Arc::new(Semaphore::new(limit)));
                }
                slot.1.clone()
            } else {
                let semaphore = Arc::new(Semaphore::new(limit));
                slots.insert(key_id.to_owned(), (limit, semaphore.clone()));
                semaphore
            }
        };
        key_slots
            .try_acquire_owned()
            .map(|permit| KeySlot { _permit: permit })
            .map_err(|_| CapacityError)
    }

    /// Reserve one bounded queue slot and one execution slot for a request
    /// that holds `key`, and keep `key` with them.
    ///
    /// # Errors
    ///
    /// Returns an error when the queue is full or the wait for an execution
    /// slot times out.
    pub async fn inference_permits(&self, key: KeySlot) -> Result<InferencePermits, CapacityError> {
        let admission = self
            .inference_admission
            .clone()
            .try_acquire_owned()
            .map_err(|_| CapacityError)?;
        let execution = tokio::time::timeout(
            self.config.queue_timeout,
            self.inference_slots.clone().acquire_owned(),
        )
        .await
        .map_err(|_| CapacityError)?
        .map_err(|_| CapacityError)?;
        Ok(InferencePermits {
            _key: key,
            _admission: admission,
            _execution: execution,
        })
    }

    fn accept_address(&self, address: IpAddr) -> bool {
        let now = Instant::now();
        let Ok(mut addresses) = self.addresses.lock() else {
            return false;
        };
        let needs_prune = now.duration_since(addresses.last_pruned) >= Duration::from_secs(1)
            || (addresses.entries.len() >= ADDRESS_CAPACITY
                && !addresses.entries.contains_key(&address));
        if needs_prune {
            addresses
                .entries
                .retain(|_, window| now.duration_since(window.started) < Duration::from_secs(2));
            addresses.last_pruned = now;
        }
        if !addresses.entries.contains_key(&address) && addresses.entries.len() >= ADDRESS_CAPACITY
        {
            return false;
        }
        let window = addresses.entries.entry(address).or_insert(AddressWindow {
            started: now,
            requests: 0,
        });
        if now.duration_since(window.started) >= Duration::from_secs(1) {
            *window = AddressWindow {
                started: now,
                requests: 0,
            };
        }
        if window.requests >= self.config.requests_per_address_per_second {
            return false;
        }
        window.requests += 1;
        true
    }
}

pub async fn enforce_public_limits(
    State(state): State<Arc<ProtectionState>>,
    mut request: Request,
    next: Next,
) -> Response<Body> {
    match admit(&state, &request) {
        Ok(permits) => {
            // Shared with the handlers so a refusal that drains the body can
            // release them first (`drain_body`).
            let permits = Arc::new(Mutex::new(Some(permits)));
            request
                .extensions_mut()
                .insert(CapacityPermits(permits.clone()));
            let response = next.run(request).await;
            drop(permits);
            response
        }
        Err(refusal) => {
            // A public inference refusal drains for the full body timeout so
            // the c8s router's pooled connection is never reset. The admin
            // router shares these limits; an admin refusal caps the drain so a
            // stalled admin upload does not hold the connection that long.
            let drain_timeout = if request.extensions().get::<AdminRoute>().is_some() {
                state.config.body_timeout.min(ADMIN_REFUSAL_DRAIN_TIMEOUT)
            } else {
                state.config.body_timeout
            };
            refuse_unread(&state, drain_timeout, request, *refusal).await
        }
    }
}

/// The capacity permits of an admitted request, shared with the handlers. A
/// refusal raised before the body is read releases them when it drains
/// (`drain_body`); the normal path keeps them until the response returns.
#[derive(Clone)]
pub struct CapacityPermits(Arc<Mutex<Option<(OwnedSemaphorePermit, OwnedSemaphorePermit)>>>);

impl CapacityPermits {
    /// Release the capacity slots now. Idempotent, so the normal path dropping
    /// its own reference afterwards is harmless.
    pub fn release(&self) {
        if let Ok(mut permits) = self.0.lock() {
            *permits = None;
        }
    }
}

/// Marks a request handled by the admin router, which shares the public
/// request limits (`lib::router_with_admin`). A refusal drains an admin body
/// with `ADMIN_REFUSAL_DRAIN_TIMEOUT` rather than the full body timeout.
#[derive(Clone, Copy)]
pub struct AdminRoute;

pub async fn mark_admin_route(mut request: Request, next: Next) -> Response<Body> {
    request.extensions_mut().insert(AdminRoute);
    next.run(request).await
}

/// The longest an admin refusal drains its body: one by the shared public
/// limits, or by the admin source allowlist. An admin connection need not be
/// protected like the router's, so it is not held for the full body timeout.
const ADMIN_REFUSAL_DRAIN_TIMEOUT: Duration = Duration::from_secs(1);

/// The permits of an admitted request, or the refusal of one the limits turn
/// away before its body is read.
fn admit(
    state: &ProtectionState,
    request: &Request,
) -> Result<(OwnedSemaphorePermit, OwnedSemaphorePermit), Box<Response<Body>>> {
    let config = &state.config;
    let header_bytes = request
        .headers()
        .iter()
        .fold(0usize, |total, (name, value)| {
            total
                .saturating_add(name.as_str().len())
                .saturating_add(value.as_bytes().len())
        });
    if request.headers().len() > config.maximum_headers
        || header_bytes > config.maximum_header_bytes
    {
        return Err(Box::new(error(
            StatusCode::REQUEST_HEADER_FIELDS_TOO_LARGE,
            "request_headers_too_large",
            None,
        )));
    }
    if uri_len(request.uri()) > config.maximum_uri_bytes {
        return Err(Box::new(error(
            StatusCode::URI_TOO_LONG,
            "request_uri_too_long",
            None,
        )));
    }
    let Ok(client) = client_address(
        request.headers(),
        request.extensions().get(),
        &config.trusted_proxy_cidrs,
    ) else {
        return Err(Box::new(error(
            StatusCode::BAD_REQUEST,
            "invalid_forwarding_headers",
            None,
        )));
    };
    // A full gateway is an overload, not an outage: 429 with Retry-After
    // tells a client to retry later or elsewhere.
    let Ok(global_permit) = state.public_requests.clone().try_acquire_owned() else {
        return Err(Box::new(overload("request_capacity")));
    };
    let address_slots = {
        let Ok(mut slots) = state.address_slots.lock() else {
            return Err(Box::new(error(
                StatusCode::SERVICE_UNAVAILABLE,
                "request_capacity",
                Some("1"),
            )));
        };
        if !slots.contains_key(&client) && slots.len() >= ADDRESS_CAPACITY {
            // Each permit holds a reference, so an entry with no other
            // reference has no request in flight.
            slots.retain(|_, slot| Arc::strong_count(slot) > 1);
        }
        if !slots.contains_key(&client) && slots.len() >= ADDRESS_CAPACITY {
            return Err(Box::new(error(
                StatusCode::TOO_MANY_REQUESTS,
                "address_capacity",
                Some("1"),
            )));
        }
        slots
            .entry(client)
            .or_insert_with(|| Arc::new(Semaphore::new(config.per_address_concurrency)))
            .clone()
    };
    let Ok(address_permit) = address_slots.try_acquire_owned() else {
        return Err(Box::new(error(
            StatusCode::TOO_MANY_REQUESTS,
            "address_capacity",
            Some("1"),
        )));
    };
    if !state.accept_address(client) {
        return Err(Box::new(error(
            StatusCode::TOO_MANY_REQUESTS,
            "address_rate_limited",
            Some("1"),
        )));
    }
    Ok((global_permit, address_permit))
}

/// Answers a request refused before its body was read, draining the body
/// first so the connection can carry the refusal. hyper closes the connection
/// after the response, and closing it with request bytes still unread resets
/// it, which can cut off the client's write and the refusal itself. A client
/// that pools connections (the c8s router) then either sees a dropped
/// connection or, when it already picked the connection the gateway is tearing
/// down, a failed next request it reports as a 502 "backend unavailable". So
/// the body is drained within `drain_timeout` and the connection stays open to
/// carry the 429; only a body larger than the gateway accepts, a chunked one,
/// or one that does not arrive in time is left unread, and then the response
/// says the connection closes. At most `global_request_concurrency` refusals
/// drain at once; a refusal with no drain slot free leaves the body unread and
/// closes the connection. The inference handler reuses this for the
/// refusals it raises after the middleware admits a request but before it
/// reads the body (a per-key limit or concurrency, the key store not ready, or
/// the body-memory budget). A declared length over `maximum_body_bytes` is not
/// drained here (its drain cap is `maximum_body_bytes`); the oversize-413 path
/// is `refuse_oversize`, which drains up to `OVERSIZE_LINGER_FACTOR` times the
/// cap.
pub async fn refuse_unread(
    state: &ProtectionState,
    drain_timeout: Duration,
    request: Request,
    mut refusal: Response<Body>,
) -> Response<Body> {
    let drain_cap = state.config.maximum_body_bytes;
    if !drain_body(&state.refusal_drains, drain_timeout, drain_cap, request).await {
        refusal
            .headers_mut()
            .insert(header::CONNECTION, HeaderValue::from_static("close"));
    }
    refusal
}

/// `refuse_unread` for the admin check: drains up to `drain_cap` bytes for at
/// most `ADMIN_REFUSAL_DRAIN_TIMEOUT`, in a slot of `drains`.
pub(crate) async fn refuse_admin_unread(
    drains: &Semaphore,
    drain_cap: usize,
    request: Request,
    mut refusal: Response<Body>,
) -> Response<Body> {
    if !drain_body(drains, ADMIN_REFUSAL_DRAIN_TIMEOUT, drain_cap, request).await {
        refusal
            .headers_mut()
            .insert(header::CONNECTION, HeaderValue::from_static("close"));
    }
    refusal
}

/// How far past `maximum_body_bytes` a 413 refusal reads and discards an
/// oversize body before it answers. A declared length over the cap is
/// otherwise left unread, and closing the connection while the client is still
/// uploading resets it, so the front door never sees the 413 and serves a bare
/// 502 instead (OR-TRAFFIC-TESTS T5). The front door caps the body above the
/// gateway's own cap, so draining up to twice the cap covers every body it can
/// relay, and the client receives the JSON 413 on the same connection. A body
/// larger than this is draining the gateway on purpose, so it is left unread
/// and the connection closes; either way the drain is bounded by
/// `drain_timeout`.
const OVERSIZE_LINGER_FACTOR: usize = 2;

/// Answers a 413 for a body whose declared length is over `maximum_body_bytes`,
/// draining a body that is only somewhat over the cap first (a bounded
/// lingering close) so the client receives the JSON 413 rather than a reset
/// (`refuse_unread` explains why the reset matters). A body more than
/// `OVERSIZE_LINGER_FACTOR` times the cap, a chunked one, one that stalls, or
/// one refused with no drain slot free (`refuse_unread`) is left unread and the
/// response closes the connection.
///
/// `maximum_body_bytes` is the same limit the caller used to decide the request
/// was oversize, so the decision and the `OVERSIZE_LINGER_FACTOR x` drain bound
/// share one value: a body up to the drain bound always drains rather than
/// closing. The lingering close lasts at most `drain_timeout`, which this caps
/// at `ADMIN_REFUSAL_DRAIN_TIMEOUT` for a request marked `AdminRoute` (as
/// `enforce_public_limits` caps `refuse_unread`), so an admin connection is
/// never held for the full body timeout. No admin route calls this today.
///
/// `refuse_unread` still drains its non-oversize pre-body refusals (a per-key
/// limit or concurrency, the key store not ready, the body-memory budget) up to
/// `ProtectionConfig.maximum_body_bytes`; those are not gated on the oversize
/// decision, so they need no coupling to the gateway cap this takes.
pub async fn refuse_oversize(
    state: &ProtectionState,
    drain_timeout: Duration,
    maximum_body_bytes: usize,
    request: Request,
    mut refusal: Response<Body>,
) -> Response<Body> {
    let drain_timeout = if request.extensions().get::<AdminRoute>().is_some() {
        drain_timeout.min(ADMIN_REFUSAL_DRAIN_TIMEOUT)
    } else {
        drain_timeout
    };
    let linger = maximum_body_bytes.saturating_mul(OVERSIZE_LINGER_FACTOR);
    if !drain_body(&state.refusal_drains, drain_timeout, linger, request).await {
        refusal
            .headers_mut()
            .insert(header::CONNECTION, HeaderValue::from_static("close"));
    }
    refusal
}

/// Reads and drops the request body, up to `drain_cap` bytes arriving within
/// `drain_timeout`, and reports whether it reached the end. The body is
/// streamed and dropped frame by frame, so a refusal holds no more memory than
/// one frame and does not draw on the body-memory budget. The request's capacity
/// permits are released first: the drain holds a slot of `drains`, not an
/// admission permit. A chunked body, one whose declared length is over
/// `drain_cap`, one that stalls, or one with no drain slot free is not drained.
async fn drain_body(
    drains: &Semaphore,
    drain_timeout: Duration,
    drain_cap: usize,
    request: Request,
) -> bool {
    if let Some(permits) = request.extensions().get::<CapacityPermits>() {
        permits.release();
    }
    let headers = request.headers();
    if headers.contains_key(header::TRANSFER_ENCODING) {
        return false;
    }
    let length = match headers.get(header::CONTENT_LENGTH) {
        None => 0,
        Some(value) => match value
            .to_str()
            .ok()
            .and_then(|text| text.parse::<usize>().ok())
        {
            Some(length) => length,
            None => return false,
        },
    };
    if length > drain_cap {
        return false;
    }
    if request.body().is_end_stream() {
        return true;
    }
    let Ok(_slot) = drains.try_acquire() else {
        return false;
    };
    matches!(
        tokio::time::timeout(drain_timeout, discard(request.into_body(), drain_cap)).await,
        Ok(true)
    )
}

/// Reads and drops body frames up to `cap` bytes, returning whether it reached
/// the end of the body within the cap and without a read error.
async fn discard(body: Body, cap: usize) -> bool {
    use futures_util::StreamExt as _;
    let mut stream = body.into_data_stream();
    let mut read = 0usize;
    while let Some(chunk) = stream.next().await {
        let Ok(chunk) = chunk else { return false };
        read = read.saturating_add(chunk.len());
        if read > cap {
            return false;
        }
    }
    true
}

fn uri_len(uri: &axum::http::Uri) -> usize {
    let mut len = 0usize;
    if let Some(scheme) = uri.scheme_str() {
        len = len.saturating_add(scheme.len()).saturating_add(1);
        if uri.authority().is_some() {
            len = len.saturating_add(2);
        }
    }
    if let Some(authority) = uri.authority() {
        len = len.saturating_add(authority.as_str().len());
    }
    if let Some(path_and_query) = uri.path_and_query() {
        len = len.saturating_add(path_and_query.as_str().len());
    }
    len
}

/// The client address of a request: the connection's peer, or the rightmost
/// `X-Forwarded-For` entry when the peer is in `trusted_proxy_cidrs`.
pub(crate) fn client_address(
    headers: &HeaderMap,
    connection: Option<&ConnectInfo<SocketAddr>>,
    trusted_proxy_cidrs: &[IpNet],
) -> Result<IpAddr, ()> {
    let forwarded = headers.get_all("x-forwarded-for").iter().next_back();
    let peer = connection.map(|value| value.0.ip());
    let Some(value) = forwarded else {
        return Ok(peer.unwrap_or(IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED)));
    };
    let peer = peer.ok_or(())?;
    if !trusted_proxy_cidrs.iter().any(|cidr| cidr.contains(&peer)) {
        // An untrusted header is not an address source. Keep the connection's
        // address so a proxy move cannot reject otherwise valid requests, and
        // changing the header cannot create a new rate-limit bucket.
        return Ok(peer);
    }
    let text = value.to_str().map_err(|_| ())?;
    // The trusted front door appends `$remote_addr` to `X-Forwarded-For`, so
    // the rightmost entry is the peer it observed; earlier entries are
    // client-supplied and ignored.
    let rightmost = text.rsplit(',').next().map(str::trim).ok_or(())?;
    let address: IpAddr = rightmost.parse().map_err(|_| ())?;
    if let Some(real_ip) = headers.get("x-real-ip") {
        let real_ip = real_ip.to_str().map_err(|_| ())?;
        if real_ip.trim() != real_ip
            || real_ip.contains(',')
            || real_ip.parse::<IpAddr>().map_err(|_| ())? != address
        {
            return Err(());
        }
    }
    Ok(address)
}

#[must_use]
pub fn overload(code: &'static str) -> Response<Body> {
    error(StatusCode::TOO_MANY_REQUESTS, code, Some("1"))
}

fn error(
    status: StatusCode,
    code: &'static str,
    retry_after: Option<&'static str>,
) -> Response<Body> {
    let mut response = crate::client_error(status, code);
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    if let Some(value) = retry_after {
        response
            .headers_mut()
            .insert(header::RETRY_AFTER, HeaderValue::from_static(value));
    }
    response
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{Router, routing::get};
    use tower::ServiceExt as _;

    fn request(uri: &str, peer: IpAddr) -> Request {
        let mut request = Request::builder()
            .uri(uri)
            .body(Body::empty())
            .unwrap_or_else(|_| unreachable!());
        request
            .extensions_mut()
            .insert(ConnectInfo(SocketAddr::new(peer, 1234)));
        request
    }

    #[tokio::test]
    async fn idle_address_slots_do_not_lock_out_new_addresses() {
        let state = Arc::new(ProtectionState::new(ProtectionConfig::default()));
        {
            let mut slots = state
                .address_slots
                .lock()
                .unwrap_or_else(|_| unreachable!());
            for index in 0..ADDRESS_CAPACITY {
                let address = IpAddr::V6(std::net::Ipv6Addr::from(index as u128));
                slots.insert(address, Arc::new(Semaphore::new(1)));
            }
        }
        let app = Router::new().route("/", get(|| async { "ok" })).layer(
            axum::middleware::from_fn_with_state(state, enforce_public_limits),
        );
        let request = request("/", "192.0.2.1".parse().unwrap_or_else(|_| unreachable!()));
        assert_eq!(
            app.oneshot(request)
                .await
                .unwrap_or_else(|_| unreachable!())
                .status(),
            StatusCode::OK
        );
    }

    #[tokio::test]
    async fn ignores_spoofed_forwarding_headers() {
        let state = Arc::new(ProtectionState::new(ProtectionConfig::default()));
        let app = Router::new().route("/", get(|| async { "ok" })).layer(
            axum::middleware::from_fn_with_state(state, enforce_public_limits),
        );
        let mut request = request("/", "192.0.2.1".parse().unwrap_or_else(|_| unreachable!()));
        request
            .headers_mut()
            .insert("x-forwarded-for", HeaderValue::from_static("198.51.100.2"));
        request
            .headers_mut()
            .insert("x-real-ip", HeaderValue::from_static("198.51.100.2"));
        assert_eq!(
            app.oneshot(request)
                .await
                .unwrap_or_else(|_| unreachable!())
                .status(),
            StatusCode::OK
        );
    }

    #[tokio::test]
    async fn untrusted_forwarded_addresses_share_the_peer_rate_limit() {
        let config = ProtectionConfig {
            requests_per_address_per_second: 1,
            ..ProtectionConfig::default()
        };
        let state = Arc::new(ProtectionState::new(config));
        let app = Router::new().route("/", get(|| async { "ok" })).layer(
            axum::middleware::from_fn_with_state(state, enforce_public_limits),
        );
        for (address, expected) in [
            ("198.51.100.2", StatusCode::OK),
            ("198.51.100.3", StatusCode::TOO_MANY_REQUESTS),
        ] {
            let mut request = request("/", "192.0.2.1".parse().unwrap_or_else(|_| unreachable!()));
            request.headers_mut().insert(
                "x-forwarded-for",
                HeaderValue::from_str(address).unwrap_or_else(|_| unreachable!()),
            );
            assert_eq!(
                app.clone()
                    .oneshot(request)
                    .await
                    .unwrap_or_else(|_| unreachable!())
                    .status(),
                expected
            );
        }
    }

    #[tokio::test]
    async fn trusts_one_address_from_a_configured_proxy() {
        let config = ProtectionConfig {
            trusted_proxy_cidrs: vec!["192.0.2.0/24".parse().unwrap_or_else(|_| unreachable!())],
            ..ProtectionConfig::default()
        };
        let state = Arc::new(ProtectionState::new(config));
        let app = Router::new().route("/", get(|| async { "ok" })).layer(
            axum::middleware::from_fn_with_state(state, enforce_public_limits),
        );
        let mut request = request("/", "192.0.2.1".parse().unwrap_or_else(|_| unreachable!()));
        request
            .headers_mut()
            .insert("x-forwarded-for", HeaderValue::from_static("198.51.100.2"));
        request
            .headers_mut()
            .insert("x-real-ip", HeaderValue::from_static("198.51.100.2"));
        assert_eq!(
            app.oneshot(request)
                .await
                .unwrap_or_else(|_| unreachable!())
                .status(),
            StatusCode::OK
        );
    }

    #[tokio::test]
    async fn rejects_disagreeing_tls_lb_addresses() {
        let config = ProtectionConfig {
            trusted_proxy_cidrs: vec!["192.0.2.0/24".parse().unwrap_or_else(|_| unreachable!())],
            ..ProtectionConfig::default()
        };
        let state = Arc::new(ProtectionState::new(config));
        let app = Router::new().route("/", get(|| async { "ok" })).layer(
            axum::middleware::from_fn_with_state(state, enforce_public_limits),
        );
        let mut request = request("/", "192.0.2.1".parse().unwrap_or_else(|_| unreachable!()));
        request
            .headers_mut()
            .insert("x-forwarded-for", HeaderValue::from_static("198.51.100.2"));
        request
            .headers_mut()
            .insert("x-real-ip", HeaderValue::from_static("198.51.100.3"));
        assert_eq!(
            app.oneshot(request)
                .await
                .unwrap_or_else(|_| unreachable!())
                .status(),
            StatusCode::BAD_REQUEST
        );
    }

    #[tokio::test]
    async fn trusts_rightmost_address_in_comma_separated_xff_from_configured_proxy() {
        let config = ProtectionConfig {
            trusted_proxy_cidrs: vec!["192.0.2.0/24".parse().unwrap_or_else(|_| unreachable!())],
            requests_per_address_per_second: 1,
            ..ProtectionConfig::default()
        };
        let state = Arc::new(ProtectionState::new(config));
        let app = Router::new().route("/", get(|| async { "ok" })).layer(
            axum::middleware::from_fn_with_state(state, enforce_public_limits),
        );
        for (xff, expected) in [
            ("1.2.3.4, 198.51.100.2", StatusCode::OK),
            ("5.6.7.8, 198.51.100.2", StatusCode::TOO_MANY_REQUESTS),
        ] {
            let mut request = request("/", "192.0.2.1".parse().unwrap_or_else(|_| unreachable!()));
            request.headers_mut().insert(
                "x-forwarded-for",
                HeaderValue::from_str(xff).unwrap_or_else(|_| unreachable!()),
            );
            request
                .headers_mut()
                .insert("x-real-ip", HeaderValue::from_static("198.51.100.2"));
            assert_eq!(
                app.clone()
                    .oneshot(request)
                    .await
                    .unwrap_or_else(|_| unreachable!())
                    .status(),
                expected
            );
        }
    }

    #[tokio::test]
    async fn uses_last_xff_header_and_ignores_forwarded_header() {
        let config = ProtectionConfig {
            trusted_proxy_cidrs: vec!["192.0.2.0/24".parse().unwrap_or_else(|_| unreachable!())],
            ..ProtectionConfig::default()
        };
        let state = Arc::new(ProtectionState::new(config));
        let app = Router::new().route("/", get(|| async { "ok" })).layer(
            axum::middleware::from_fn_with_state(state, enforce_public_limits),
        );
        let mut request = request("/", "192.0.2.1".parse().unwrap_or_else(|_| unreachable!()));
        request
            .headers_mut()
            .append("x-forwarded-for", HeaderValue::from_static("1.2.3.4"));
        request
            .headers_mut()
            .append("x-forwarded-for", HeaderValue::from_static("198.51.100.2"));
        request
            .headers_mut()
            .insert("x-real-ip", HeaderValue::from_static("198.51.100.2"));
        request
            .headers_mut()
            .insert("forwarded", HeaderValue::from_static("for=1.2.3.4"));
        assert_eq!(
            app.oneshot(request)
                .await
                .unwrap_or_else(|_| unreachable!())
                .status(),
            StatusCode::OK
        );
    }

    #[tokio::test]
    async fn early_refusals_close_the_connection_only_when_the_body_is_left_unread() {
        let config = ProtectionConfig {
            requests_per_address_per_second: 1,
            maximum_body_bytes: 256 * 1024,
            ..ProtectionConfig::default()
        };
        let state = Arc::new(ProtectionState::new(config));
        let app = Router::new()
            .route("/", axum::routing::post(|| async { "ok" }))
            .layer(axum::middleware::from_fn_with_state(
                state,
                enforce_public_limits,
            ));
        let peer: IpAddr = "192.0.2.1".parse().unwrap_or_else(|_| unreachable!());
        let post = |body: Body, length: Option<usize>| {
            let mut request = Request::builder()
                .method("POST")
                .uri("/")
                .body(body)
                .unwrap_or_else(|_| unreachable!());
            if let Some(length) = length {
                request.headers_mut().insert(
                    header::CONTENT_LENGTH,
                    HeaderValue::from_str(&length.to_string()).unwrap_or_else(|_| unreachable!()),
                );
            }
            request
                .extensions_mut()
                .insert(ConnectInfo(SocketAddr::new(peer, 1234)));
            request
        };
        let admitted = app
            .clone()
            .oneshot(post(Body::from("{}"), Some(2)))
            .await
            .unwrap_or_else(|_| unreachable!());
        assert_eq!(admitted.status(), StatusCode::OK);
        assert!(admitted.headers().get(header::CONNECTION).is_none());

        // A body within the accepted size is drained whole, past the previous
        // 64 KiB drain cap, so the connection stays open to carry the 429.
        let drained = vec![b'x'; 200 * 1024];
        let refused = app
            .clone()
            .oneshot(post(Body::from(drained.clone()), Some(drained.len())))
            .await
            .unwrap_or_else(|_| unreachable!());
        assert_eq!(refused.status(), StatusCode::TOO_MANY_REQUESTS);
        assert!(
            refused.headers().get(header::CONNECTION).is_none(),
            "a refusal that drained the whole body keeps the connection"
        );

        // A body whose declared length is larger than the gateway accepts is
        // left unread, so the refusal says the connection closes rather than
        // reset it.
        let over_cap = 256 * 1024 + 1;
        let refused = app
            .clone()
            .oneshot(post(Body::from(vec![b'x'; 16]), Some(over_cap)))
            .await
            .unwrap_or_else(|_| unreachable!());
        assert_eq!(refused.status(), StatusCode::TOO_MANY_REQUESTS);
        assert_eq!(
            refused.headers().get(header::CONNECTION),
            Some(&HeaderValue::from_static("close"))
        );

        // A body whose declared length is absent (or under the cap) but that
        // streams more than the gateway accepts is caught by the drain's own
        // byte cap, not the declared length, so the refusal still closes.
        let refused = app
            .oneshot(post(Body::from(vec![b'x'; 256 * 1024 + 1]), None))
            .await
            .unwrap_or_else(|_| unreachable!());
        assert_eq!(refused.status(), StatusCode::TOO_MANY_REQUESTS);
        assert_eq!(
            refused.headers().get(header::CONNECTION),
            Some(&HeaderValue::from_static("close")),
            "a body that streams past the cap with no declared length still closes"
        );
    }

    #[tokio::test]
    async fn an_oversize_refusal_drains_a_body_only_somewhat_over_the_cap() {
        let config = ProtectionConfig {
            maximum_body_bytes: 1_024,
            body_timeout: Duration::from_secs(5),
            ..ProtectionConfig::default()
        };
        let refusal = || error(StatusCode::PAYLOAD_TOO_LARGE, "request_too_large", None);
        let oversize = |length: usize| {
            let mut request = Request::builder()
                .method("POST")
                .uri("/")
                .body(Body::from(vec![b'x'; length]))
                .unwrap_or_else(|_| unreachable!());
            request.headers_mut().insert(
                header::CONTENT_LENGTH,
                HeaderValue::from_str(&length.to_string()).unwrap_or_else(|_| unreachable!()),
            );
            request
        };
        // Over the cap but within the lingering bound: the body is drained and
        // the connection stays open to carry the 413.
        let state = ProtectionState::new(config.clone());
        let within = refuse_oversize(
            &state,
            config.body_timeout,
            config.maximum_body_bytes,
            oversize(config.maximum_body_bytes * 2),
            refusal(),
        )
        .await;
        assert_eq!(within.status(), StatusCode::PAYLOAD_TOO_LARGE);
        assert!(within.headers().get(header::CONNECTION).is_none());
        // Far over the cap: left unread, the connection closes.
        let beyond = refuse_oversize(
            &state,
            config.body_timeout,
            config.maximum_body_bytes,
            oversize(config.maximum_body_bytes * 2 + 1),
            refusal(),
        )
        .await;
        assert_eq!(beyond.status(), StatusCode::PAYLOAD_TOO_LARGE);
        assert_eq!(
            beyond.headers().get(header::CONNECTION),
            Some(&HeaderValue::from_static("close"))
        );
    }

    #[tokio::test]
    async fn an_admin_oversize_refusal_caps_the_drain_short() {
        // An admin-route oversize refusal uses the short admin drain cap, not
        // the full body timeout, even when the caller passes `body_timeout`.
        let config = ProtectionConfig {
            maximum_body_bytes: 1_024,
            body_timeout: Duration::from_secs(30),
            ..ProtectionConfig::default()
        };
        // A body over the cap whose bytes never finish arriving.
        let hanging = Body::from_stream(futures_util::stream::pending::<
            Result<axum::body::Bytes, std::io::Error>,
        >());
        let mut request = Request::builder()
            .method("POST")
            .uri("/")
            .header(header::CONTENT_LENGTH, "1536")
            .body(hanging)
            .unwrap_or_else(|_| unreachable!());
        request.extensions_mut().insert(AdminRoute);
        let refusal = error(StatusCode::PAYLOAD_TOO_LARGE, "request_too_large", None);
        let started = Instant::now();
        let response = refuse_oversize(
            &ProtectionState::new(config.clone()),
            config.body_timeout,
            config.maximum_body_bytes,
            request,
            refusal,
        )
        .await;
        assert!(
            started.elapsed() < Duration::from_secs(10),
            "the admin cap bounded the drain well below body_timeout"
        );
        assert_eq!(response.status(), StatusCode::PAYLOAD_TOO_LARGE);
        assert_eq!(
            response.headers().get(header::CONNECTION),
            Some(&HeaderValue::from_static("close"))
        );
    }

    /// Sends one request on stream and reads its whole response head and
    /// body; an empty answer means the server closed the connection.
    async fn exchange(stream: &mut tokio::net::TcpStream, body: &[u8], split: bool) -> String {
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
        let head = format!(
            "POST / HTTP/1.1\r\nHost: gateway\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n",
            body.len()
        );
        stream
            .write_all(head.as_bytes())
            .await
            .unwrap_or_else(|_| unreachable!());
        let (first, rest) = body.split_at(if split { body.len() / 2 } else { body.len() });
        stream
            .write_all(first)
            .await
            .unwrap_or_else(|_| unreachable!());
        if split {
            // The rest arrives after the refusal decided, as a body behind
            // its headers does.
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        if stream.write_all(rest).await.is_err() {
            return String::new();
        }
        let mut answer = Vec::new();
        let mut buffer = [0u8; 4096];
        loop {
            let read = match tokio::time::timeout(Duration::from_secs(5), stream.read(&mut buffer))
                .await
            {
                Ok(Ok(read)) => read,
                _ => 0,
            };
            if read == 0 {
                break;
            }
            answer.extend_from_slice(&buffer[..read]);
            let text = String::from_utf8_lossy(&answer);
            if let Some(end) = text.find("\r\n\r\n") {
                let length = text[..end]
                    .lines()
                    .find_map(|line| {
                        line.to_ascii_lowercase()
                            .strip_prefix("content-length: ")
                            .map(|v| v.trim().parse::<usize>().unwrap_or(0))
                    })
                    .unwrap_or(0);
                if answer.len() >= end + 4 + length {
                    break;
                }
            }
        }
        String::from_utf8_lossy(&answer).into_owned()
    }

    #[tokio::test]
    async fn a_refused_request_with_a_body_leaves_the_connection_reusable() {
        let config = ProtectionConfig {
            requests_per_address_per_second: 1,
            ..ProtectionConfig::default()
        };
        let state = Arc::new(ProtectionState::new(config));
        let app = Router::new()
            .route("/", axum::routing::post(|| async { "ok" }))
            .layer(axum::middleware::from_fn_with_state(
                state,
                enforce_public_limits,
            ));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .unwrap_or_else(|_| unreachable!());
        let address = listener.local_addr().unwrap_or_else(|_| unreachable!());
        tokio::spawn(async move {
            let _ = axum::serve(
                listener,
                app.into_make_service_with_connect_info::<SocketAddr>(),
            )
            .await;
        });
        let mut stream = tokio::net::TcpStream::connect(address)
            .await
            .unwrap_or_else(|_| unreachable!());
        // Larger than the previous 64 KiB drain cap, so the refusal has to
        // drain the whole body to keep the connection: this is the large
        // request a burst refuses.
        let body = vec![b'x'; 200 * 1024];
        let admitted = exchange(&mut stream, b"{}", false).await;
        assert!(admitted.starts_with("HTTP/1.1 200"), "{admitted}");
        let refused = exchange(&mut stream, &body, true).await;
        assert!(refused.starts_with("HTTP/1.1 429"), "{refused}");
        assert!(
            !refused.to_ascii_lowercase().contains("connection: close"),
            "{refused}"
        );
        let again = exchange(&mut stream, &body, true).await;
        assert!(
            again.starts_with("HTTP/1.1 429"),
            "the connection did not carry a request after a refusal: {again:?}"
        );
    }

    #[tokio::test]
    async fn an_admin_refusal_without_a_drain_slot_closes_at_once() {
        let request = Request::builder()
            .header(header::CONTENT_LENGTH, "8")
            .body(Body::from_stream(futures_util::stream::pending::<
                Result<axum::body::Bytes, std::io::Error>,
            >()))
            .unwrap_or_else(|_| unreachable!());
        let refusal = tokio::time::timeout(
            ADMIN_REFUSAL_DRAIN_TIMEOUT / 2,
            refuse_admin_unread(&Semaphore::new(0), 1_024, request, Response::default()),
        )
        .await
        .unwrap_or_else(|_| panic!("the refusal waited for the body"));
        assert_eq!(refusal.headers()[header::CONNECTION], "close");
    }

    #[tokio::test]
    async fn an_admin_refusal_caps_the_body_drain_below_the_body_timeout() {
        // The admin router shares these limits, so a refusal there would reuse
        // the full body timeout; the cap keeps a stalled admin body from
        // holding the connection that long.
        let config = ProtectionConfig {
            maximum_uri_bytes: 1,
            maximum_body_bytes: 256 * 1024,
            body_timeout: Duration::from_secs(30),
            ..ProtectionConfig::default()
        };
        let state = Arc::new(ProtectionState::new(config));
        let app = Router::new()
            .route("/admin", axum::routing::post(|| async { "ok" }))
            .layer(axum::middleware::from_fn_with_state(
                state,
                enforce_public_limits,
            ))
            .layer(axum::middleware::from_fn(mark_admin_route));
        // A body that never ends, so the drain can only stop on its timeout.
        let body = Body::from_stream(futures_util::stream::pending::<
            Result<axum::body::Bytes, std::io::Error>,
        >());
        let mut request = Request::builder()
            .method("POST")
            .uri("/admin")
            .header(header::CONTENT_LENGTH, "1024")
            .body(body)
            .unwrap_or_else(|_| unreachable!());
        request.extensions_mut().insert(ConnectInfo(SocketAddr::new(
            "192.0.2.1".parse().unwrap_or_else(|_| unreachable!()),
            1234,
        )));
        let started = std::time::Instant::now();
        let refused = app
            .oneshot(request)
            .await
            .unwrap_or_else(|_| unreachable!());
        let waited = started.elapsed();
        assert_eq!(refused.status(), StatusCode::URI_TOO_LONG);
        assert_eq!(
            refused.headers().get(header::CONNECTION),
            Some(&HeaderValue::from_static("close")),
            "a stalled admin body is left unread once the cap passes"
        );
        assert!(
            waited < Duration::from_secs(2),
            "the admin drain waited {waited:?}, not the ~1s cap below the 30s body timeout"
        );
    }

    #[test]
    fn uri_len_matches_display_for_all_uri_forms() {
        for raw in [
            "/",
            "/v1/chat/completions",
            "/v1/responses?foo=bar&baz=1",
            "https://api.example.com:8443/v1/messages?a=1",
            "example.com:443",
            "http://localhost",
        ] {
            let uri: axum::http::Uri = raw.parse().unwrap_or_else(|_| unreachable!());
            assert_eq!(uri_len(&uri), uri.to_string().len(), "{raw}");
        }
    }

    #[test]
    fn address_rate_limit_evicts_expired_entries_at_capacity() {
        let state = ProtectionState::new(ProtectionConfig::default());
        let expired = Instant::now()
            .checked_sub(Duration::from_secs(3))
            .unwrap_or_else(Instant::now);
        {
            let mut addresses = state.addresses.lock().unwrap_or_else(|_| unreachable!());
            for index in 0..ADDRESS_CAPACITY {
                let address = IpAddr::V6(std::net::Ipv6Addr::from(index as u128));
                addresses.entries.insert(
                    address,
                    AddressWindow {
                        started: expired,
                        requests: 1,
                    },
                );
            }
            addresses.last_pruned = Instant::now();
        }
        let fresh: IpAddr = "192.0.2.55".parse().unwrap_or_else(|_| unreachable!());
        assert!(state.accept_address(fresh));
    }
}
