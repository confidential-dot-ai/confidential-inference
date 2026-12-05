//! Bounded public request controls.

use std::{
    collections::BTreeMap,
    net::{IpAddr, SocketAddr},
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

use axum::{
    body::Body,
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
    address_slots: Arc<Mutex<BTreeMap<IpAddr, Arc<Semaphore>>>>,
    key_slots: Arc<Mutex<BTreeMap<String, KeySlots>>>,
    addresses: Arc<Mutex<BTreeMap<IpAddr, AddressWindow>>>,
}

/// A key's slots and the limit they were made with.
type KeySlots = (usize, Arc<Semaphore>);

#[derive(Clone, Copy)]
struct AddressWindow {
    started: Instant,
    requests: u32,
}

pub struct InferencePermits {
    _key: OwnedSemaphorePermit,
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
            address_slots: Arc::new(Mutex::new(BTreeMap::new())),
            key_slots: Arc::new(Mutex::new(BTreeMap::new())),
            addresses: Arc::new(Mutex::new(BTreeMap::new())),
            body_memory: crate::request_body::BodyMemory::new(config.body_memory_bytes),
            config,
        }
    }

    /// Reserve one key slot, one bounded queue slot, and one execution slot.
    /// `key_concurrency` is the key's own limit (`crate::key_limits`); `None`
    /// takes `per_key_concurrency`.
    ///
    /// # Errors
    ///
    /// Returns an error when any capacity limit rejects the request.
    pub async fn inference_permits(
        &self,
        key_id: &str,
        key_concurrency: Option<usize>,
    ) -> Result<InferencePermits, CapacityError> {
        let limit = key_concurrency.unwrap_or(self.config.per_key_concurrency);
        let key_slots = {
            let mut slots = self.key_slots.lock().map_err(|_| CapacityError)?;
            let slot = slots
                .entry(key_id.to_owned())
                .or_insert_with(|| (limit, Arc::new(Semaphore::new(limit))));
            // A changed limit takes new slots. Requests that hold the old
            // ones finish on them, so the key can briefly exceed the new
            // limit by those requests.
            if slot.0 != limit {
                *slot = (limit, Arc::new(Semaphore::new(limit)));
            }
            slot.1.clone()
        };
        let key = key_slots.try_acquire_owned().map_err(|_| CapacityError)?;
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
        addresses.retain(|_, window| now.duration_since(window.started) < Duration::from_secs(2));
        if !addresses.contains_key(&address) && addresses.len() >= ADDRESS_CAPACITY {
            return false;
        }
        let window = addresses.entry(address).or_insert(AddressWindow {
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
    request: Request,
    next: Next,
) -> Response<Body> {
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
        return unread(error(
            StatusCode::REQUEST_HEADER_FIELDS_TOO_LARGE,
            "request_headers_too_large",
            None,
        ));
    }
    if request.uri().to_string().len() > config.maximum_uri_bytes {
        return unread(error(
            StatusCode::URI_TOO_LONG,
            "request_uri_too_long",
            None,
        ));
    }
    let Ok(client) = client_address(request.headers(), request.extensions().get(), config) else {
        return unread(error(
            StatusCode::BAD_REQUEST,
            "invalid_forwarding_headers",
            None,
        ));
    };
    // A full gateway is an overload, not an outage: 429 with Retry-After
    // tells a client to retry later or elsewhere.
    let Ok(_global_permit) = state.public_requests.clone().try_acquire_owned() else {
        return unread(overload("request_capacity"));
    };
    let address_slots = {
        let Ok(mut slots) = state.address_slots.lock() else {
            return unread(error(
                StatusCode::SERVICE_UNAVAILABLE,
                "request_capacity",
                Some("1"),
            ));
        };
        if !slots.contains_key(&client) && slots.len() >= ADDRESS_CAPACITY {
            // Each permit holds a reference, so an entry with no other
            // reference has no request in flight.
            slots.retain(|_, slot| Arc::strong_count(slot) > 1);
        }
        if !slots.contains_key(&client) && slots.len() >= ADDRESS_CAPACITY {
            return unread(error(
                StatusCode::TOO_MANY_REQUESTS,
                "address_capacity",
                Some("1"),
            ));
        }
        slots
            .entry(client)
            .or_insert_with(|| Arc::new(Semaphore::new(config.per_address_concurrency)))
            .clone()
    };
    let Ok(_address_permit) = address_slots.try_acquire_owned() else {
        return unread(error(
            StatusCode::TOO_MANY_REQUESTS,
            "address_capacity",
            Some("1"),
        ));
    };
    if !state.accept_address(client) {
        return unread(error(
            StatusCode::TOO_MANY_REQUESTS,
            "address_rate_limited",
            Some("1"),
        ));
    }
    next.run(request).await
}

/// A refusal before the handler reads the request body. hyper then closes the
/// connection after the response when the body has not fully arrived, so the
/// response says so: a client that pools connections must not send its next
/// request on this one.
fn unread(mut response: Response<Body>) -> Response<Body> {
    response
        .headers_mut()
        .insert(header::CONNECTION, HeaderValue::from_static("close"));
    response
}

fn client_address(
    headers: &HeaderMap,
    connection: Option<&ConnectInfo<SocketAddr>>,
    config: &ProtectionConfig,
) -> Result<IpAddr, ()> {
    let forwarded = headers.get("x-forwarded-for");
    if headers.contains_key("forwarded") {
        return Err(());
    }
    let peer = connection.map(|value| value.0.ip());
    let Some(value) = forwarded else {
        return Ok(peer.unwrap_or(IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED)));
    };
    let peer = peer.ok_or(())?;
    if !config
        .trusted_proxy_cidrs
        .iter()
        .any(|cidr| cidr.contains(&peer))
    {
        // An untrusted header is not an address source. Keep the connection's
        // address so a proxy move cannot reject otherwise valid requests, and
        // changing the header cannot create a new rate-limit bucket.
        return Ok(peer);
    }
    let text = value.to_str().map_err(|_| ())?;
    if text.contains(',') || text.trim() != text {
        return Err(());
    }
    let address: IpAddr = text.parse().map_err(|_| ())?;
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
    async fn early_refusals_close_the_connection() {
        let config = ProtectionConfig {
            requests_per_address_per_second: 1,
            ..ProtectionConfig::default()
        };
        let state = Arc::new(ProtectionState::new(config));
        let app = Router::new().route("/", get(|| async { "ok" })).layer(
            axum::middleware::from_fn_with_state(state, enforce_public_limits),
        );
        let peer: IpAddr = "192.0.2.1".parse().unwrap_or_else(|_| unreachable!());
        let admitted = app
            .clone()
            .oneshot(request("/", peer))
            .await
            .unwrap_or_else(|_| unreachable!());
        assert_eq!(admitted.status(), StatusCode::OK);
        assert!(admitted.headers().get(header::CONNECTION).is_none());
        let refused = app
            .oneshot(request("/", peer))
            .await
            .unwrap_or_else(|_| unreachable!());
        assert_eq!(refused.status(), StatusCode::TOO_MANY_REQUESTS);
        assert_eq!(
            refused.headers().get(header::CONNECTION),
            Some(&HeaderValue::from_static("close"))
        );
    }
}
