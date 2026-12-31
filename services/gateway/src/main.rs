//! Kubernetes process wiring for the confidential inference gateway.

use std::{
    fs,
    io::Read,
    net::SocketAddr,
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};

use anyhow::{Context, Result, bail};
use axum::middleware;
use clap::Parser;
use confidential_gateway::{
    GatewayConfig, TracingAuditSink,
    admin_auth::{
        AdminRequestVerifier, MAX_API_KEY_HASHES_BYTES, MAX_CERTIFICATE_BYTES,
        require_signed_admin_request,
    },
    admin_client::{self, AdminClient},
    api_keys::{KeyStore, admin_router},
    cloud_keys::{CloudKeys, Config as CloudConfig},
    cloud_usage::{CloudUsage, ReporterKey, public_key_routes},
    live_catalog, log_privacy,
    metrics::{GatewayMetrics, metrics_router},
    protection::ProtectionConfig,
    provider_feed::LiveProviderFeed,
    router_with_admin_and_catalog,
    settings::GatewaySettings,
    usage::{Recorder, UsageSink},
};
use hyper_util::rt::TokioTimer;

// The gateway must never dial the router Service directly. The c8s
// workload-proxy client owns this loopback port and provides the authenticated
// hop to the named router workload.
//
// The gateway reaches the router over cleartext HTTP/2 (h2c; see
// `confidential_gateway::inference_client`), so a cleartext `http://` upstream
// hop — this loopback proxy or the direct meshed router — must be a transparent
// L4 forwarder that carries HTTP/2 unchanged. An HTTP/1.1-only proxy on the hop
// refuses the h2c connection. See `docs/request-body-limit.md`.
const INFERENCE_UPSTREAM_URL: &str = "http://127.0.0.1:30001";
// Inside the termination grace the chart leaves after the HTTP drain.
const USAGE_FLUSH_TIMEOUT: Duration = Duration::from_secs(20);
/// The longest total time of one upstream request, its stream included: 24 h.
const MAXIMUM_UPSTREAM_TIMEOUT_SECONDS: u64 = 86_400;
/// The longest wait for the first response chunk: 4 h. The C8s front door
/// closes a request with no data for 1 h (v0.124.3), which applies first.
const MAXIMUM_FIRST_TOKEN_TIMEOUT_SECONDS: u64 = 14_400;

/// The only field of the admin client secret the gateway reads.
#[derive(serde::Deserialize)]
struct AdminSecret {
    token: String,
}

#[derive(Parser, Debug, Clone)]
#[command(name = "confidential-gateway")]
struct Args {
    // The admin client token: a Trust Authority secret, JSON `{"token": ...}`
    // (`crate::admin_client`). Other fields of the secret are ignored.
    #[arg(
        long,
        env = "GATEWAY_ADMIN_CONFIG_FILE",
        default_value = "/run/c8s/secrets/product-usage"
    )]
    admin_config_file: PathBuf,
    // Where the key pull and usage events go, and which models usage is
    // recorded for. They are environment, so the allowlist pins them: the
    // control plane cannot point the gateway's exit at anything else.
    #[arg(long, env = "GATEWAY_ADMIN_ENDPOINT", default_value = "")]
    admin_endpoint: String,
    /// Optional pinned `https://` URL polled every 30 s for the live catalog:
    /// Cloud's `GET /v1/inference-endpoints/{id}/catalog`, or the admin's
    /// `GET /api/gateway/pricing`.
    #[arg(long, env = "GATEWAY_PRICING_URL", default_value = "")]
    pricing_url: String,
    /// Optional PEM-encoded CA certificate (or bundle) pinning the admin HTTPS
    /// endpoint. When unset or empty, the client trusts the default public roots.
    #[arg(long, env = "GATEWAY_ADMIN_CA_PEM")]
    admin_ca_pem: Option<String>,
    /// Maximum monotonic age in seconds of a pulled key snapshot before
    /// inference routes answer 503 `key_registry_stale`.
    #[arg(
        long,
        env = "GATEWAY_KEY_SNAPSHOT_MAX_AGE_SECONDS",
        default_value_t = confidential_gateway::api_keys::DEFAULT_SNAPSHOT_MAX_AGE_SECONDS
    )]
    key_snapshot_max_age_seconds: u64,
    #[arg(long, env = "GATEWAY_USAGE_MODELS", default_value = "{}")]
    usage_models: String,
    #[arg(long, env = "GATEWAY_USAGE_ENABLED", default_value_t = false)]
    usage_enabled: bool,
    #[arg(long, env = "GATEWAY_ROUTER_NAMESPACE")]
    router_namespace: Option<String>,
    // The chart's settings JSON. It is environment, so the exact allowlist
    // pins it. Its values replace the matching arguments below.
    #[arg(long, env = "GATEWAY_RUNTIME_CONFIG")]
    runtime_config: Option<String>,
    #[arg(long, env = "GATEWAY_LISTEN", default_value = "0.0.0.0:9443")]
    listen: SocketAddr,
    #[arg(long, env = "GATEWAY_METRICS_LISTEN", default_value = "0.0.0.0:9090")]
    metrics_listen: SocketAddr,
    #[arg(
        long,
        env = "GATEWAY_INFERENCE_URL",
        default_value = "http://127.0.0.1:30001"
    )]
    inference_url: String,
    // Named-workload-proxy-off deployments (main-line c8s ships no
    // workload-proxy binary) point the gateway straight at the in-cluster
    // router service instead of the loopback proxy hop. Fail-closed default:
    // only the exact loopback proxy URL is accepted without this flag.
    #[arg(long, env = "GATEWAY_ALLOW_DIRECT_INFERENCE_URL")]
    allow_direct_inference_url: bool,
    #[arg(long, env = "GATEWAY_MODEL", default_value = "")]
    model: String,
    #[arg(long, env = "GATEWAY_INSTANCE_ID")]
    gateway_instance_id: Option<String>,
    #[arg(long, env = "DEPLOYMENT_ENVIRONMENT")]
    environment: String,
    #[arg(
        long,
        env = "GATEWAY_API_KEY_PEPPER_FILE",
        default_value = "/run/c8s/secrets/GATEWAY_API_KEY_PEPPER"
    )]
    api_key_pepper_file: PathBuf,
    // The operator-written secret of the Confidential Cloud usage reporter
    // key (cloud key source with usage events only).
    #[arg(
        long,
        env = "GATEWAY_USAGE_REPORTER_FILE",
        default_value = "/run/c8s/secrets/GATEWAY_USAGE_REPORTER"
    )]
    usage_reporter_file: PathBuf,
    // c8s writes the secrets after the container starts.
    #[arg(long, env = "GATEWAY_SECRET_WAIT_SECONDS", default_value_t = 300)]
    secret_wait_seconds: u64,
    #[arg(
        long,
        env = "GATEWAY_ADMIN_SIGNER_CERTIFICATE_FILE",
        default_value = "/mnt/c8s-data/admin-auth/client.crt"
    )]
    admin_signer_certificate_file: PathBuf,
    // SHA-256 of the accepted admin API keys, from the Kubernetes Secret
    // gateway-admin-api-key. A missing file accepts only the v1 signature
    // until the admin cutover (#186).
    #[arg(
        long,
        env = "GATEWAY_ADMIN_API_KEY_HASHES_FILE",
        default_value = "/mnt/c8s-data/admin-api-key/sha256"
    )]
    admin_api_key_hashes_file: PathBuf,
    #[arg(long, env = "GATEWAY_MAXIMUM_BODY_BYTES", default_value_t = 2_097_152)]
    maximum_body_bytes: usize,
    #[arg(long, env = "GATEWAY_UPSTREAM_TIMEOUT_SECONDS", default_value_t = 900)]
    upstream_timeout_seconds: u64,
    // The memory budget of all request bodies in progress together
    // (`confidential_gateway::request_body`).
    #[arg(long, env = "GATEWAY_BODY_MEMORY_BYTES", default_value_t = 268_435_456)]
    body_memory_bytes: usize,
    #[arg(long, env = "GATEWAY_MAXIMUM_HEADERS", default_value_t = 64)]
    maximum_headers: usize,
    #[arg(long, env = "GATEWAY_MAXIMUM_HEADER_BYTES", default_value_t = 16_384)]
    maximum_header_bytes: usize,
    #[arg(long, env = "GATEWAY_MAXIMUM_URI_BYTES", default_value_t = 2_048)]
    maximum_uri_bytes: usize,
    #[arg(long, env = "GATEWAY_HEADER_TIMEOUT_SECONDS", default_value_t = 5)]
    header_timeout_seconds: u64,
    #[arg(long, env = "GATEWAY_BODY_TIMEOUT_SECONDS", default_value_t = 10)]
    body_timeout_seconds: u64,
    #[arg(
        long,
        env = "GATEWAY_STREAM_IDLE_TIMEOUT_SECONDS",
        default_value_t = 60
    )]
    stream_idle_timeout_seconds: u64,
    // The wait for the first response chunk: the router queue and the
    // prefill of the prompt.
    #[arg(
        long,
        env = "GATEWAY_FIRST_TOKEN_TIMEOUT_SECONDS",
        default_value_t = 60
    )]
    first_token_timeout_seconds: u64,
    #[arg(long, env = "GATEWAY_STREAM_KEEP_ALIVE_SECONDS", default_value_t = 15)]
    stream_keep_alive_seconds: u64,
    #[arg(
        long,
        env = "GATEWAY_NON_STREAM_TIMEOUT_SECONDS",
        default_value_t = 3_500
    )]
    non_stream_timeout_seconds: u64,
    #[arg(long, env = "GATEWAY_STREAM_HEADER_WAIT_SECONDS", default_value_t = 5)]
    stream_header_wait_seconds: u64,
    #[arg(
        long,
        env = "GATEWAY_GLOBAL_REQUEST_CONCURRENCY",
        default_value_t = 256
    )]
    global_request_concurrency: usize,
    #[arg(long, env = "GATEWAY_PER_ADDRESS_CONCURRENCY", default_value_t = 16)]
    per_address_concurrency: usize,
    #[arg(long, env = "GATEWAY_INFERENCE_CONCURRENCY", default_value_t = 64)]
    inference_concurrency: usize,
    #[arg(long, env = "GATEWAY_INFERENCE_QUEUE", default_value_t = 64)]
    inference_queue: usize,
    #[arg(long, env = "GATEWAY_QUEUE_TIMEOUT_SECONDS", default_value_t = 2)]
    queue_timeout_seconds: u64,
    #[arg(long, env = "GATEWAY_PER_KEY_CONCURRENCY", default_value_t = 4)]
    per_key_concurrency: usize,
    #[arg(
        long,
        env = "GATEWAY_REQUESTS_PER_ADDRESS_PER_SECOND",
        default_value_t = 30
    )]
    requests_per_address_per_second: u32,
    #[arg(long, env = "GATEWAY_SHUTDOWN_GRACE_SECONDS", default_value_t = 900)]
    shutdown_grace_seconds: u64,
    #[arg(long, env = "GATEWAY_ENDPOINT_DRAIN_SECONDS", default_value_t = 35)]
    endpoint_drain_seconds: u64,
    #[arg(long, env = "GATEWAY_TRUSTED_PROXY_CIDRS", value_delimiter = ',')]
    trusted_proxy_cidrs: Vec<ipnet::IpNet>,
}

#[tokio::main]
#[allow(clippy::too_many_lines)]
async fn main() -> Result<()> {
    {
        use tracing_subscriber::{layer::SubscriberExt, util::SubscriberInitExt};
        tracing_subscriber::registry()
            .with(
                tracing_subscriber::EnvFilter::try_from_default_env()
                    .unwrap_or_else(|_| "info".into()),
            )
            // One JSON object per line on stdout. RUST_LOG cannot open the
            // HTTP libraries' debug output, which can print headers and
            // request text (`log_privacy`).
            .with(log_privacy::stdout_layer(std::io::stdout))
            .init();
    }
    log_privacy::install_panic_hook();
    let mut args = Args::parse();
    // The HTTP/2 stream limit keeps the startup argument; the settings do not
    // change it.
    let limits = HttpLimits::from_args(&args)?;
    let mut catalog_model_ids = vec![args.model.clone()];
    let mut inference_model_ids = vec![args.model.clone()];
    let mut supported_parameters = Vec::new();
    let mut provider_feed = None;
    let mut cloud_keys = None;
    let mut model_routes = std::collections::BTreeMap::new();
    if let Some(json) = args.runtime_config.clone() {
        let settings: GatewaySettings =
            serde_json::from_str(&json).context("parse the gateway settings")?;
        apply_settings(&mut args, &settings).context("load gateway settings")?;
        provider_feed = settings.live_provider_feed().map(Arc::new);
        catalog_model_ids = settings.catalog_model_ids;
        inference_model_ids = settings.inference_model_ids;
        supported_parameters = settings.supported_parameters;
        model_routes = settings.model_routes;
        cloud_keys = settings.cloud_keys;
    }
    validate_args(&args)?;
    tracing::info!("gateway configuration validated");

    let secret_wait = Duration::from_secs(args.secret_wait_seconds);
    let pepper = wait_for_bounded_file(&args.api_key_pepper_file, 4_096, secret_wait)?;
    let key_pseudonyms = log_privacy::KeyPseudonyms::from_pepper(&pepper);
    let metrics = Arc::new(GatewayMetrics::with_key_pseudonyms(
        args.environment.clone(),
        key_pseudonyms.clone(),
    ));
    let keys = KeyStore::new(pepper, &args.environment)
        .map_err(|_| anyhow::anyhow!("the API key pepper must be at least 32 bytes"))?
        .with_max_age(Duration::from_secs(args.key_snapshot_max_age_seconds))
        .with_metrics(metrics.clone());
    let timeout = Duration::from_secs(args.upstream_timeout_seconds);
    let http = confidential_gateway::inference_client(timeout, &args.inference_url)
        .context("build the internal inference client")?;
    let protection = protection_config(&args);
    let mut canary_key_ids: std::collections::BTreeSet<String> = cloud_keys
        .as_ref()
        .map(|c| c.monitoring_key_ids.iter().cloned().collect())
        .unwrap_or_default();
    if let Ok(raw) = std::env::var("GATEWAY_CANARY_KEY_IDS") {
        for id in raw.split(',').map(str::trim).filter(|s| !s.is_empty()) {
            canary_key_ids.insert(id.to_owned());
        }
    }
    let (keys, admin) = if let Some(config) = cloud_keys {
        let cloud = CloudKeys::new(&config, None, None).map_err(anyhow::Error::msg)?;
        let usage = cloud_usage_source(&args, &config, &metrics, secret_wait)?;
        (Arc::new(keys.with_cloud(cloud, config.policy())), usage)
    } else {
        let keys = Arc::new(keys);
        let admin = admin_source(
            &args,
            &keys,
            provider_feed.clone(),
            &metrics,
            &protection,
            secret_wait,
        )?;
        (keys, Some(admin))
    };
    let explicit_catalog_token = if args.pricing_url.is_empty() {
        None
    } else if let Ok(path) = std::env::var("GATEWAY_CATALOG_TOKEN_FILE") {
        let trimmed = path.trim();
        if trimmed.is_empty() {
            bail!("GATEWAY_CATALOG_TOKEN_FILE is set but empty");
        }
        let bytes = wait_for_bounded_file(std::path::Path::new(trimmed), 4_096, secret_wait)
            .context("read GATEWAY_CATALOG_TOKEN_FILE")?;
        let token = String::from_utf8(bytes)
            .context("GATEWAY_CATALOG_TOKEN_FILE must be UTF-8")?
            .trim()
            .to_owned();
        if token.is_empty() {
            bail!("GATEWAY_CATALOG_TOKEN_FILE is empty");
        }
        Some(token)
    } else if let Ok(raw) = std::env::var("GATEWAY_CATALOG_TOKEN") {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            bail!("GATEWAY_CATALOG_TOKEN is set but empty");
        }
        Some(trimmed.to_owned())
    } else {
        None
    };
    let usage_bindings: std::collections::BTreeMap<String, std::collections::BTreeSet<String>> =
        if args.usage_enabled {
            let parsed: std::collections::BTreeMap<String, confidential_gateway::usage::Model> =
                serde_json::from_str(&args.usage_models)
                    .context("parse GATEWAY_USAGE_MODELS for live catalog binding check")?;
            parsed
                .into_iter()
                .map(|(public, model)| (public, model.approved_served_models()))
                .collect()
        } else {
            std::collections::BTreeMap::new()
        };
    let endpoint_catalog_mode = if args.pricing_url.is_empty() {
        false
    } else if let Ok(raw_mode) = std::env::var("GATEWAY_CATALOG_MODE") {
        match raw_mode.trim() {
            "endpoint" => true,
            "legacy" => false,
            other => bail!("GATEWAY_CATALOG_MODE must be 'endpoint' or 'legacy', got {other:?}"),
        }
    } else {
        let pricing_uri: reqwest::Url = args
            .pricing_url
            .parse()
            .context("parse GATEWAY_PRICING_URL")?;
        // Only the admin key source has a token; with Cloud keys `admin`
        // holds the usage reports alone.
        let is_legacy_admin_pricing = admin.as_ref().is_some_and(|source| source.token.is_some())
            && explicit_catalog_token.is_none()
            && canary_key_ids.is_empty()
            && pricing_uri.path().ends_with("/api/gateway/pricing");
        !is_legacy_admin_pricing
    };
    let live_catalog = Arc::new(
        live_catalog::LiveModelCatalog::with_routes_and_canary_keys(
            catalog_model_ids.clone(),
            inference_model_ids.clone(),
            model_routes,
            canary_key_ids,
            endpoint_catalog_mode,
            !endpoint_catalog_mode,
            provider_feed.clone(),
        )
        .with_usage_bindings(usage_bindings),
    );
    let upstream_base_url = args.inference_url.trim_end_matches('/').to_owned();
    tokio::spawn(live_catalog::sync_upstream_models(
        http.clone(),
        upstream_base_url.clone(),
        live_catalog.clone(),
    ));
    if !args.pricing_url.is_empty() {
        let config = catalog_config(
            &args,
            explicit_catalog_token,
            admin.as_ref().and_then(|source| source.token.as_deref()),
        )?;
        let catalog_client = Arc::new(
            live_catalog::CatalogClient::new(&config)
                .map_err(anyhow::Error::msg)
                .context("configure the live model catalog client")?,
        );
        tokio::spawn(live_catalog::sync_catalog(
            catalog_client,
            live_catalog.clone(),
            metrics.clone(),
        ));
    }
    let app = router_with_admin_and_catalog(
        GatewayConfig {
            catalog_model_ids,
            inference_model_ids,
            upstream_base_url,
            maximum_body_bytes: args.maximum_body_bytes,
            upstream_timeout: timeout,
            protection,
            supported_parameters,
            provider_feed,
        },
        live_catalog,
        keys,
        Arc::new(TracingAuditSink::new(key_pseudonyms)),
        metrics.clone(),
        http,
        admin.as_ref().and_then(|admin| admin.usage.clone()),
        admin
            .as_ref()
            .map_or_else(axum::Router::new, |admin| admin.routes.clone()),
    );
    let app = with_instance_header(app, args.gateway_instance_id.as_deref())?;

    // Scraped over the attested mesh by telemetry-collector; the gateway-ingress
    // NetworkPolicy restricts this port to telemetry-collector pods only.
    let metrics_listener = tokio::net::TcpListener::bind(args.metrics_listen)
        .await
        .context("bind the private metrics listener")?;
    let private = metrics_router(metrics);
    tokio::spawn(async move {
        if let Err(error) = axum::serve(metrics_listener, private).await {
            tracing::error!(%error, "the metrics listener stopped");
        }
    });

    tracing::info!(listen = %args.listen, environment = %args.environment, "the gateway is ready");
    let shutdown_handle = axum_server::Handle::new();
    let signal_handle = shutdown_handle.clone();
    let shutdown_grace = Duration::from_secs(args.shutdown_grace_seconds);
    let endpoint_drain = Duration::from_secs(args.endpoint_drain_seconds);
    tokio::spawn(async move {
        wait_for_shutdown_signal().await;
        tracing::info!(
            drain_seconds = endpoint_drain.as_secs(),
            "the gateway started endpoint drain"
        );
        tokio::time::sleep(endpoint_drain).await;
        tracing::info!(
            grace_seconds = shutdown_grace.as_secs(),
            "the gateway started graceful shutdown"
        );
        signal_handle.graceful_shutdown(Some(shutdown_grace));
        // Shortly before the deadline cuts the connections, end the streams
        // still open with their API's error event.
        tokio::time::sleep(shutdown_grace.saturating_sub(Duration::from_secs(10))).await;
        confidential_gateway::end_streams();
    });

    limits
        .public_server(args.listen)
        .handle(shutdown_handle)
        .serve(app.into_make_service_with_connect_info::<SocketAddr>())
        .await
        .context("serve the public gateway")?;
    if let Some(SourceParts {
        client,
        usage: Some(usage),
        ..
    }) = &admin
    {
        // A stream read on after its client closed outlives its connection.
        // `end_streams` ends it before the graceful shutdown deadline.
        usage.records_closed().await;
        usage.flush(client.as_ref(), USAGE_FLUSH_TIMEOUT).await;
    }
    Ok(())
}

/// The key source's usage delivery and routes: the admin's, or Confidential
/// Cloud's usage reports.
struct SourceParts {
    client: Arc<dyn UsageSink>,
    /// The admin's token, which the live catalog may read with.
    token: Option<String>,
    usage: Option<Arc<Recorder>>,
    routes: axum::Router,
}

fn admin_source(
    args: &Args,
    keys: &Arc<KeyStore>,
    _provider_feed: Option<Arc<LiveProviderFeed>>,
    metrics: &Arc<GatewayMetrics>,
    protection: &ProtectionConfig,
    secret_wait: Duration,
) -> Result<SourceParts> {
    let secret: AdminSecret = serde_json::from_slice(&wait_for_bounded_file(
        &args.admin_config_file,
        65_536,
        secret_wait,
    )?)
    .context("invalid admin client secret")?;
    let admin_token = secret.token.clone();
    let mut admin_config = build_admin_config(args, secret.token)?;
    // The live catalog client polls the pricing URL.
    admin_config.pricing_url = None;
    let admin = Arc::new(AdminClient::new(&admin_config).map_err(anyhow::Error::msg)?);
    tokio::spawn(admin_client::sync_keys(
        admin.clone(),
        keys.clone(),
        metrics.clone(),
    ));
    let usage = args
        .usage_enabled
        .then(|| usage_recorder(admin_config.models.clone(), metrics, admin.clone()));
    let admin_certificate =
        read_bounded(&args.admin_signer_certificate_file, MAX_CERTIFICATE_BYTES)
            .context("read the admin request signer certificate")?;
    let mut admin_verifier = AdminRequestVerifier::from_certificate_pem(&admin_certificate)
        .map_err(anyhow::Error::msg)
        .context("parse the admin request signer certificate")?;
    if args.admin_api_key_hashes_file.exists() {
        let hashes = read_bounded(&args.admin_api_key_hashes_file, MAX_API_KEY_HASHES_BYTES)
            .context("read the admin API key hashes")?;
        admin_verifier = admin_verifier
            .with_api_key_hashes(&hashes)
            .map_err(anyhow::Error::msg)
            .context("parse the admin API key hashes")?;
    } else {
        tracing::info!("no admin API key file; admin requests need the v1 signature");
    }
    let admin_routes = admin_router(keys.clone()).layer(middleware::from_fn_with_state(
        admin_verifier.with_body_timeout(protection.body_timeout),
        require_signed_admin_request,
    ));
    Ok(SourceParts {
        client: admin,
        token: Some(admin_token),
        usage,
        routes: admin_routes,
    })
}

/// The usage reports of a Cloud key source, if `GATEWAY_USAGE_ENABLED`.
/// `allOrgs` refuses to start without them: every org's keys are served only
/// where each org is billed for its own.
fn cloud_usage_source(
    args: &Args,
    config: &CloudConfig,
    metrics: &Arc<GatewayMetrics>,
    secret_wait: Duration,
) -> Result<Option<SourceParts>> {
    if !args.usage_enabled {
        if config.all_orgs {
            bail!(
                "gateway.cloud allOrgs needs GATEWAY_USAGE_ENABLED: every org's keys are served only where each org is billed for its own"
            );
        }
        return Ok(None);
    }
    cloud_usage(args, config, metrics, secret_wait).map(Some)
}

/// Usage reports to Confidential Cloud, and the route that serves the
/// reporter's public key for its binding (`confidential_gateway::cloud_usage`).
fn cloud_usage(
    args: &Args,
    config: &CloudConfig,
    metrics: &Arc<GatewayMetrics>,
    secret_wait: Duration,
) -> Result<SourceParts> {
    let (Some(usage_url), Some(location)) = (&config.usage_url, &config.location) else {
        bail!("usage reports need gateway.cloud.usageUrl and gateway.cloud.location");
    };
    let secret = wait_for_bounded_file(&args.usage_reporter_file, 4_096, secret_wait)?;
    let key = ReporterKey::from_secret(&secret).map_err(anyhow::Error::msg)?;
    let sink: Arc<dyn UsageSink> = Arc::new(
        CloudUsage::new(usage_url, location, &key, metrics.clone(), None, None)
            .map_err(anyhow::Error::msg)?,
    );
    let models =
        serde_json::from_str(&args.usage_models).context("invalid GATEWAY_USAGE_MODELS")?;
    let recorder = usage_recorder(models, metrics, sink.clone());
    Ok(SourceParts {
        client: sink,
        token: None,
        usage: Some(recorder),
        routes: public_key_routes(&key),
    })
}

/// The usage recorder of this process, delivering to `sink`.
fn usage_recorder(
    models: std::collections::BTreeMap<String, confidential_gateway::usage::Model>,
    metrics: &Arc<GatewayMetrics>,
    sink: Arc<dyn UsageSink>,
) -> Arc<Recorder> {
    // Each process is one producer instance; the pod hostname is fixed.
    let instance = format!("gateway-{}", uuid::Uuid::new_v4().simple());
    let recorder = Recorder::new(
        &instance,
        models,
        confidential_gateway::usage::MAX_PENDING_EVENTS,
        metrics.clone(),
    );
    tokio::spawn(recorder.clone().deliver(sink));
    recorder
}

/// HTTP limits of the public listener.
struct HttpLimits {
    header_timeout: Duration,
    maximum_headers: usize,
    maximum_buffer: usize,
    h2_streams: u32,
    h2_header_bytes: u32,
}

impl HttpLimits {
    fn from_args(args: &Args) -> Result<Self> {
        Ok(Self {
            header_timeout: Duration::from_secs(args.header_timeout_seconds),
            maximum_headers: args.maximum_headers,
            // Allow hyper's HTTP/1.1 read buffer to grow up to 128 KiB for
            // multi-megabyte request bodies. `protection::admit` still enforces
            // `maximum_header_bytes` on the parsed headers.
            maximum_buffer: args.maximum_header_bytes.max(128 * 1_024),
            h2_streams: u32::try_from(args.inference_concurrency)
                .context("convert the HTTP/2 stream limit")?,
            h2_header_bytes: u32::try_from(args.maximum_header_bytes)
                .context("convert the HTTP/2 header limit")?,
        })
    }

    fn public_server(
        &self,
        listen: SocketAddr,
    ) -> axum_server::Server<axum_server::accept::NoDelayAcceptor> {
        // A small SSE delta should never wait for the previous write's ACK.
        let mut server = axum_server::bind(listen).acceptor(axum_server::accept::NoDelayAcceptor);
        let builder = server.http_builder();
        builder
            .http1()
            .timer(TokioTimer::new())
            .header_read_timeout(self.header_timeout)
            .max_headers(self.maximum_headers)
            .max_buf_size(self.maximum_buffer);
        builder
            .http2()
            .max_concurrent_streams(self.h2_streams)
            .max_header_list_size(self.h2_header_bytes);
        server
    }
}

async fn wait_for_shutdown_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};

        let terminate = signal(SignalKind::terminate());
        let interrupt = signal(SignalKind::interrupt());
        match (terminate, interrupt) {
            (Ok(mut terminate), Ok(mut interrupt)) => {
                tokio::select! {
                    _ = terminate.recv() => {}
                    _ = interrupt.recv() => {}
                }
            }
            _ => {
                let _ = tokio::signal::ctrl_c().await;
            }
        }
    }

    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}

fn admin_ca_pem(args: &Args) -> Option<String> {
    args.admin_ca_pem.clone().filter(|pem| !pem.is_empty())
}

/// The live catalog client's settings. Without its own token it sends the
/// admin token, so it then polls the admin origin only and trusts the same CA
/// as the admin client.
fn catalog_config(
    args: &Args,
    catalog_token: Option<String>,
    admin_token: Option<&str>,
) -> Result<live_catalog::CatalogClientConfig> {
    let (token, tls_ca_pem) = match (catalog_token, admin_token) {
        (Some(token), _) => (Some(token), None),
        (None, Some(token)) => {
            let pricing_uri: reqwest::Url = args
                .pricing_url
                .parse()
                .context("parse GATEWAY_PRICING_URL")?;
            let admin_uri: reqwest::Url = args
                .admin_endpoint
                .parse()
                .context("parse GATEWAY_ADMIN_ENDPOINT")?;
            if pricing_uri.origin() != admin_uri.origin() {
                bail!(
                    "GATEWAY_PRICING_URL must share the GATEWAY_ADMIN_ENDPOINT origin when no explicit catalog token is configured"
                );
            }
            (Some(token.to_owned()), admin_ca_pem(args))
        }
        (None, None) => (None, None),
    };
    Ok(live_catalog::CatalogClientConfig {
        url: args.pricing_url.clone(),
        token,
        api_version: Some("2026-10-15".to_owned()),
        connect_address: None,
        tls_ca_pem,
    })
}

fn build_admin_config(args: &Args, token: String) -> Result<admin_client::Config> {
    Ok(admin_client::Config {
        endpoint: args.admin_endpoint.clone(),
        token,
        pricing_url: (!args.pricing_url.is_empty()).then(|| args.pricing_url.clone()),
        tls_ca_pem: admin_ca_pem(args),
        connect_address: None,
        models: serde_json::from_str(&args.usage_models).context("invalid GATEWAY_USAGE_MODELS")?,
    })
}

fn protection_config(args: &Args) -> ProtectionConfig {
    ProtectionConfig {
        maximum_headers: args.maximum_headers,
        maximum_header_bytes: args.maximum_header_bytes,
        maximum_uri_bytes: args.maximum_uri_bytes,
        body_timeout: Duration::from_secs(args.body_timeout_seconds),
        first_token_timeout: Duration::from_secs(args.first_token_timeout_seconds),
        stream_idle_timeout: Duration::from_secs(args.stream_idle_timeout_seconds),
        stream_keep_alive: Duration::from_secs(args.stream_keep_alive_seconds),
        non_stream_timeout: Duration::from_secs(args.non_stream_timeout_seconds),
        stream_header_wait: Duration::from_secs(args.stream_header_wait_seconds),
        body_memory_bytes: args.body_memory_bytes,
        maximum_body_bytes: args.maximum_body_bytes,
        global_request_concurrency: args.global_request_concurrency,
        per_address_concurrency: args.per_address_concurrency,
        inference_concurrency: args.inference_concurrency,
        inference_queue: args.inference_queue,
        queue_timeout: Duration::from_secs(args.queue_timeout_seconds),
        per_key_concurrency: args.per_key_concurrency,
        requests_per_address_per_second: args.requests_per_address_per_second,
        trusted_proxy_cidrs: args.trusted_proxy_cidrs.clone(),
    }
}

fn with_instance_header(app: axum::Router, identity: Option<&str>) -> Result<axum::Router> {
    let Some(identity) = identity else {
        return Ok(app);
    };
    if identity.is_empty()
        || identity.len() > 63
        || identity.starts_with('-')
        || identity.ends_with('-')
        || !identity
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
    {
        bail!("GATEWAY_INSTANCE_ID must be a DNS label");
    }
    let header: axum::http::HeaderValue = identity.parse()?;
    Ok(app.layer(middleware::map_response(
        move |mut response: axum::response::Response| {
            let header = header.clone();
            async move {
                response
                    .headers_mut()
                    .insert("x-confidential-gateway", header);
                response
            }
        },
    )))
}

fn validate_router_namespace(namespace: Option<&str>, inference_url: &str) -> Result<()> {
    if namespace.is_some_and(|name| {
        name.is_empty()
            || name.len() > 63
            || name.starts_with('-')
            || name.ends_with('-')
            || !name
                .bytes()
                .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
    }) {
        bail!("GATEWAY_ROUTER_NAMESPACE must be a namespace name");
    }
    if namespace.is_some() {
        let origin = url::Url::parse(inference_url).context("parse the fixed router origin")?;
        if !origin.username().is_empty()
            || origin.password().is_some()
            || origin.query().is_some()
            || origin.fragment().is_some()
            || origin.path() != "/"
        {
            bail!("the fixed router origin must have no credentials, query, fragment, or path");
        }
    }
    Ok(())
}

fn validate_args(args: &Args) -> Result<()> {
    validate_router_namespace(args.router_namespace.as_deref(), &args.inference_url)?;
    if args.environment.is_empty()
        || args.environment.len() > 63
        || !args
            .environment
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
        || args.environment.starts_with('-')
        || args.environment.ends_with('-')
    {
        bail!("DEPLOYMENT_ENVIRONMENT must be a DNS label");
    }
    if args.listen.port() != 9443 || args.metrics_listen.port() != 9090 {
        bail!("the gateway listeners do not match the Kubernetes port contract");
    }
    if !args.allow_direct_inference_url && args.inference_url != INFERENCE_UPSTREAM_URL {
        bail!(
            "GATEWAY_INFERENCE_URL must be the exact loopback proxy URL {INFERENCE_UPSTREAM_URL}              (or set GATEWAY_ALLOW_DIRECT_INFERENCE_URL for a proxy-less deployment)"
        );
    }
    if args.allow_direct_inference_url
        && !args.inference_url.starts_with("http://")
        && !args.inference_url.starts_with("https://")
    {
        bail!("GATEWAY_INFERENCE_URL must be an http(s) URL");
    }
    if !(1024..=confidential_gateway::MAXIMUM_BODY_BYTES_CEILING).contains(&args.maximum_body_bytes)
    {
        bail!("GATEWAY_MAXIMUM_BODY_BYTES is outside the safe range");
    }
    // One request of the largest body must fit in the body memory budget.
    if !(confidential_gateway::request_body::minimum_budget(args.maximum_body_bytes)
        ..=confidential_gateway::request_body::MAXIMUM_BODY_MEMORY_BYTES)
        .contains(&args.body_memory_bytes)
    {
        bail!("GATEWAY_BODY_MEMORY_BYTES must hold one request of the largest body");
    }
    if !(1..=256).contains(&args.maximum_headers)
        || !(8_192..=128 * 1_024).contains(&args.maximum_header_bytes)
        || !(256..=8 * 1_024).contains(&args.maximum_uri_bytes)
        || !(1..=30).contains(&args.header_timeout_seconds)
        || !(1..=60).contains(&args.body_timeout_seconds)
        || !(1..=MAXIMUM_UPSTREAM_TIMEOUT_SECONDS).contains(&args.upstream_timeout_seconds)
        || !(1..=MAXIMUM_FIRST_TOKEN_TIMEOUT_SECONDS).contains(&args.first_token_timeout_seconds)
        || args.first_token_timeout_seconds > args.upstream_timeout_seconds
        || !(1..=300).contains(&args.stream_idle_timeout_seconds)
        || !(1..=60).contains(&args.stream_keep_alive_seconds)
        || !(1..=MAXIMUM_UPSTREAM_TIMEOUT_SECONDS).contains(&args.non_stream_timeout_seconds)
        || args.stream_header_wait_seconds > 60
        || !(1..=4_096).contains(&args.global_request_concurrency)
        || !(1..=1_024).contains(&args.per_address_concurrency)
        || !(1..=1_024).contains(&args.inference_concurrency)
        || args.inference_queue > 4_096
        || !(1..=30).contains(&args.queue_timeout_seconds)
        || !(1..=1_024).contains(&args.per_key_concurrency)
        || !(1..=10_000).contains(&args.requests_per_address_per_second)
    {
        bail!("the public protection limits are outside the safe range");
    }
    if !(1..=600).contains(&args.secret_wait_seconds) {
        bail!("GATEWAY_SECRET_WAIT_SECONDS is outside the safe range");
    }
    if !(confidential_gateway::api_keys::MIN_SNAPSHOT_MAX_AGE_SECONDS
        ..=confidential_gateway::api_keys::MAX_SNAPSHOT_MAX_AGE_SECONDS)
        .contains(&args.key_snapshot_max_age_seconds)
    {
        bail!("GATEWAY_KEY_SNAPSHOT_MAX_AGE_SECONDS is outside the safe range");
    }
    if args.model.is_empty() || args.model.len() > 256 {
        bail!("GATEWAY_MODEL must identify one configured model");
    }
    Ok(())
}

/// Replace the matching arguments with the settings file. `validate_args`
/// then bounds the numeric values.
fn apply_settings(args: &mut Args, settings: &GatewaySettings) -> Result<()> {
    settings.validate().map_err(anyhow::Error::msg)?;
    if let Some(service) = &settings.router_service {
        let (Some(namespace), true) = (&args.router_namespace, args.allow_direct_inference_url)
        else {
            bail!("a router Service needs the fixed namespace and direct-router mode");
        };
        validate_router_namespace(Some(namespace), &args.inference_url)?;
        // The namespace and port are startup trust inputs. The settings can
        // select only a router Service in this namespace.
        let origin = url::Url::parse(&args.inference_url)?;
        let port = origin
            .port_or_known_default()
            .context("the fixed router origin has no port")?;
        args.inference_url = format!(
            "{}://{service}.{namespace}.svc.cluster.local:{port}",
            origin.scheme()
        );
    }
    args.model = settings
        .inference_model_ids
        .first()
        .cloned()
        .unwrap_or_default();
    args.maximum_body_bytes = settings.maximum_body_bytes;
    args.upstream_timeout_seconds = settings.upstream_timeout_seconds;
    args.body_timeout_seconds = settings.body_timeout_seconds;
    args.stream_idle_timeout_seconds = settings.stream_idle_timeout_seconds;
    // A settings file without the field keeps the earlier behaviour: the
    // first chunk had the stream idle timeout.
    args.first_token_timeout_seconds = settings
        .first_token_timeout_seconds
        .unwrap_or(settings.stream_idle_timeout_seconds);
    if let Some(bytes) = settings.body_memory_bytes {
        args.body_memory_bytes = bytes;
    }
    if let Some(seconds) = settings.stream_keep_alive_seconds {
        args.stream_keep_alive_seconds = seconds;
    }
    if let Some(seconds) = settings.non_stream_timeout_seconds {
        args.non_stream_timeout_seconds = seconds;
    }
    if let Some(seconds) = settings.stream_header_wait_seconds {
        args.stream_header_wait_seconds = seconds;
    }
    args.global_request_concurrency = settings.global_request_concurrency;
    args.per_address_concurrency = settings.per_address_concurrency;
    args.inference_concurrency = settings.inference_concurrency;
    args.inference_queue = settings.inference_queue;
    args.queue_timeout_seconds = settings.queue_timeout_seconds;
    args.per_key_concurrency = settings.per_key_concurrency;
    args.requests_per_address_per_second = settings.requests_per_address_per_second;
    Ok(())
}

// Kubernetes directory mounts expose each file as a symlink into the kubelet
// atomic-writer directory, such as `<dir>/file -> ..data/file` with
// `..data -> ..<timestamp>`. A symlink is accepted only when its canonical
// target stays inside the canonical directory of the configured path and is a
// non-empty regular file within the limit. The bytes come from one opened
// handle, so the checked file is the file that is read.
fn read_bounded(path: &Path, limit: usize) -> Result<Vec<u8>> {
    let canonical =
        fs::canonicalize(path).with_context(|| format!("resolve {}", path.display()))?;
    let directory = match path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent,
        _ => Path::new("."),
    };
    let directory = fs::canonicalize(directory)
        .with_context(|| format!("resolve the directory of {}", path.display()))?;
    if canonical == directory || !canonical.starts_with(&directory) {
        bail!("the mounted file resolves outside its directory");
    }
    // The canonical path has no symlinks left. Check its shape before the open
    // so a FIFO or device is never opened, then check the opened handle again.
    let unsafe_shape = |metadata: &fs::Metadata| {
        !metadata.file_type().is_file() || metadata.len() == 0 || metadata.len() > limit as u64
    };
    let metadata = fs::symlink_metadata(&canonical)
        .with_context(|| format!("inspect {}", canonical.display()))?;
    if unsafe_shape(&metadata) {
        bail!("the mounted file has an unsafe shape");
    }
    let file =
        fs::File::open(&canonical).with_context(|| format!("open {}", canonical.display()))?;
    let metadata = file
        .metadata()
        .with_context(|| format!("inspect {}", canonical.display()))?;
    if unsafe_shape(&metadata) {
        bail!("the mounted file has an unsafe shape");
    }
    let mut bytes = Vec::new();
    file.take(limit as u64 + 1)
        .read_to_end(&mut bytes)
        .with_context(|| format!("read {}", canonical.display()))?;
    if bytes.is_empty() || bytes.len() > limit {
        bail!("the mounted file has an unsafe shape");
    }
    Ok(bytes)
}

// The probe follows symlinks, so a kubelet symlink whose target does not exist
// yet is retried like a missing file.
fn wait_for_bounded_file(path: &Path, limit: usize, timeout: Duration) -> Result<Vec<u8>> {
    let deadline = std::time::Instant::now() + timeout;
    loop {
        match fs::metadata(path) {
            Ok(_) => return read_bounded(path, limit),
            Err(error)
                if error.kind() == std::io::ErrorKind::NotFound
                    && std::time::Instant::now() < deadline =>
            {
                std::thread::sleep(Duration::from_millis(100));
            }
            Err(error) => {
                return Err(error).with_context(|| format!("inspect {}", path.display()));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn public_connections_disable_nagle() -> Result<()> {
        use axum_server::accept::Accept as _;
        use tokio::net::{TcpListener, TcpStream};

        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let address = listener.local_addr()?;
        let server = HttpLimits::from_args(&args())?.public_server(address);
        let _client = TcpStream::connect(address).await?;
        let (stream, _) = listener.accept().await?;
        stream.set_nodelay(false)?;
        let (stream, ()) = server.get_ref().accept(stream, ()).await?;
        assert!(stream.nodelay()?);
        Ok(())
    }

    fn settings_json() -> serde_json::Value {
        serde_json::json!({
            "schemaVersion":1,
            "catalogModelIds":["test"],"inferenceModelIds":["test"],"maximumBodyBytes":1024,
            "upstreamTimeoutSeconds":30,"bodyTimeoutSeconds":10,"streamIdleTimeoutSeconds":20,
            "attestationCacheSeconds":3,"globalRequestConcurrency":256,"perAddressConcurrency":16,
            "inferenceConcurrency":1,"inferenceQueue":0,"queueTimeoutSeconds":2,"perKeyConcurrency":4,
            "attestationConcurrency":4,"requestsPerAddressPerSecond":30
        })
    }

    fn settings(router_service: Option<&str>) -> GatewaySettings {
        let mut value = settings_json();
        if let Some(service) = router_service {
            value["routerService"] = service.into();
        }
        serde_json::from_value(value).unwrap_or_else(|_| unreachable!())
    }

    #[test]
    fn settings_replace_the_matching_arguments() -> Result<()> {
        let mut value = args();
        value.inference_url = "http://sglang-router:30000".into();
        value.allow_direct_inference_url = true;
        value.router_namespace = Some("confidential-inference".into());
        apply_settings(&mut value, &settings(Some("router-headless")))?;
        assert_eq!(
            value.inference_url,
            "http://router-headless.confidential-inference.svc.cluster.local:30000"
        );
        assert_eq!(value.model, "test");
        assert_eq!(value.inference_concurrency, 1);
        validate_args(&value)?;
        // The settings cannot raise a limit past the argument bounds.
        let mut limits = settings(None);
        limits.per_key_concurrency = 4096;
        let mut value = args();
        apply_settings(&mut value, &limits)?;
        assert!(validate_args(&value).is_err());
        Ok(())
    }

    #[tokio::test]
    async fn cloud_usage_reads_the_reporter_secret_and_needs_its_settings() {
        let directory = tempfile::tempdir().unwrap_or_else(|_| unreachable!());
        let mut value = args();
        value.usage_reporter_file = directory.path().join("GATEWAY_USAGE_REPORTER");
        fs::write(&value.usage_reporter_file, [7_u8; 32]).unwrap_or_else(|_| unreachable!());
        let metrics = Arc::new(GatewayMetrics::new("test".to_owned()));
        let mut config = CloudConfig {
            origin: "https://api.example.com".into(),
            allowed_orgs: vec!["org-tenant".into()],
            all_orgs: false,
            deployment_id: None,
            stale_ttl_seconds: None,
            monitoring_key_ids: Vec::new(),
            rate_limit: None,
            concurrency: None,
            usage_url: Some("https://usage.example.com".into()),
            location: Some("us-southwest-1".into()),
        };
        assert!(cloud_usage(&value, &config, &metrics, Duration::ZERO).is_ok());
        config.location = None;
        assert!(cloud_usage(&value, &config, &metrics, Duration::ZERO).is_err());
        config.location = Some("us-southwest-1".into());
        fs::write(&value.usage_reporter_file, [7_u8; 31]).unwrap_or_else(|_| unreachable!());
        assert!(cloud_usage(&value, &config, &metrics, Duration::ZERO).is_err());
    }

    #[tokio::test]
    async fn all_orgs_refuses_to_start_without_usage_reports() {
        let directory = tempfile::tempdir().unwrap_or_else(|_| unreachable!());
        let mut value = args();
        value.usage_reporter_file = directory.path().join("GATEWAY_USAGE_REPORTER");
        fs::write(&value.usage_reporter_file, [7_u8; 32]).unwrap_or_else(|_| unreachable!());
        let metrics = Arc::new(GatewayMetrics::new("test".to_owned()));
        let mut config = CloudConfig {
            origin: "https://api.example.com".into(),
            allowed_orgs: Vec::new(),
            all_orgs: true,
            deployment_id: None,
            stale_ttl_seconds: None,
            monitoring_key_ids: Vec::new(),
            rate_limit: None,
            concurrency: None,
            usage_url: Some("https://usage.example.com".into()),
            location: Some("us-southwest-1".into()),
        };
        value.usage_enabled = false;
        assert!(cloud_usage_source(&value, &config, &metrics, Duration::ZERO).is_err());
        value.usage_enabled = true;
        assert!(matches!(
            cloud_usage_source(&value, &config, &metrics, Duration::ZERO),
            Ok(Some(_))
        ));
        // A deployment of listed orgs may run without them.
        (config.all_orgs, config.allowed_orgs) = (false, vec!["org-tenant".into()]);
        value.usage_enabled = false;
        assert!(matches!(
            cloud_usage_source(&value, &config, &metrics, Duration::ZERO),
            Ok(None)
        ));
    }

    #[test]
    fn settings_need_a_fixed_router_namespace() {
        let mut value = args();
        assert!(apply_settings(&mut value, &settings(Some("router-headless"))).is_err());
        value.allow_direct_inference_url = true;
        value.inference_url = "http://sglang-router:30000".into();
        assert!(apply_settings(&mut value, &settings(Some("router-headless"))).is_err());
        value.router_namespace = Some("confidential-inference".into());
        assert!(apply_settings(&mut value, &settings(Some("other"))).is_err());
        assert!(apply_settings(&mut value, &settings(Some("router-headless"))).is_ok());
    }

    #[test]
    fn settings_check_the_supported_parameters() {
        let with = |parameters: serde_json::Value| {
            let mut value = serde_json::to_value(settings_json()).unwrap_or_default();
            value["supportedParameters"] = parameters;
            serde_json::from_value::<GatewaySettings>(value)
                .map_err(|error| error.to_string())
                .and_then(|settings| settings.validate())
        };
        assert!(with(serde_json::json!([])).is_ok());
        assert!(
            with(serde_json::json!([{"name":"model"},{"name":"n","allowed":[1]},{"name":"min_p","allowed":[0]}]))
                .is_ok()
        );
        // A repeated or malformed name, banned chat_template, an unknown field, or a structured allowed value.
        assert!(with(serde_json::json!([{"name":"n"},{"name":"n"}])).is_err());
        assert!(with(serde_json::json!([{"name":"N"}])).is_err());
        assert!(with(serde_json::json!([{"name":""}])).is_err());
        assert!(with(serde_json::json!([{"name":"chat_template"}])).is_err());
        assert!(with(serde_json::json!([{"name":"n","when":1}])).is_err());
        assert!(with(serde_json::json!([{"name":"n","allowed":[[1]]}])).is_err());
        assert!(with(serde_json::json!([{"name":"n","allowed":[null]}])).is_err());
        // A settings file without the field has none (gateway falls back to default allowlist).
        assert!(settings(None).supported_parameters.is_empty());
    }

    #[tokio::test]
    async fn instance_header_identifies_the_slot_without_changing_the_body() -> Result<()> {
        use tower::ServiceExt as _;
        let app = axum::Router::new().route("/health", axum::routing::get(|| async { "metadata" }));
        let app = with_instance_header(app, Some("gateway-new"))?;
        let response = app
            .oneshot(
                axum::http::Request::builder()
                    .uri("/health")
                    .header("x-confidential-gateway", "caller-controlled")
                    .body(axum::body::Body::empty())?,
            )
            .await?;
        assert_eq!(response.headers()["x-confidential-gateway"], "gateway-new");
        assert_eq!(
            axum::body::to_bytes(response.into_body(), 1024).await?,
            "metadata"
        );
        for bad in ["", "-bad", "bad-", "a\r\nb", "Uppercase"] {
            assert!(with_instance_header(axum::Router::new(), Some(bad)).is_err());
        }
        Ok(())
    }

    fn args() -> Args {
        Args {
            admin_config_file: PathBuf::from("/run/c8s/secrets/product-usage"),
            admin_endpoint: "https://admin.example.com/api/usage/ingest".into(),
            pricing_url: String::new(),
            admin_ca_pem: None,
            key_snapshot_max_age_seconds:
                confidential_gateway::api_keys::DEFAULT_SNAPSHOT_MAX_AGE_SECONDS,
            usage_models: "{}".into(),
            usage_enabled: false,
            router_namespace: None,
            runtime_config: None,
            listen: "0.0.0.0:9443".parse().unwrap_or_else(|_| unreachable!()),
            metrics_listen: "0.0.0.0:9090".parse().unwrap_or_else(|_| unreachable!()),
            inference_url: INFERENCE_UPSTREAM_URL.to_owned(),
            allow_direct_inference_url: false,
            model: "deepseek-ai/DeepSeek-V4-Flash-0731".to_owned(),
            gateway_instance_id: None,
            environment: "production".to_owned(),
            api_key_pepper_file: PathBuf::from("/run/c8s/secrets/GATEWAY_API_KEY_PEPPER"),
            usage_reporter_file: PathBuf::from("/run/c8s/secrets/GATEWAY_USAGE_REPORTER"),
            secret_wait_seconds: 300,
            admin_signer_certificate_file: PathBuf::from("/mnt/c8s-data/admin-auth/client.crt"),
            admin_api_key_hashes_file: PathBuf::from("/mnt/c8s-data/admin-api-key/sha256"),
            maximum_body_bytes: 2_097_152,
            upstream_timeout_seconds: 900,
            maximum_headers: 64,
            maximum_header_bytes: 16_384,
            maximum_uri_bytes: 2_048,
            header_timeout_seconds: 5,
            body_timeout_seconds: 10,
            stream_idle_timeout_seconds: 60,
            first_token_timeout_seconds: 60,
            stream_keep_alive_seconds: 15,
            non_stream_timeout_seconds: 3_500,
            stream_header_wait_seconds: 5,
            body_memory_bytes: 268_435_456,
            global_request_concurrency: 256,
            per_address_concurrency: 16,
            inference_concurrency: 64,
            inference_queue: 64,
            queue_timeout_seconds: 2,
            per_key_concurrency: 4,
            requests_per_address_per_second: 30,
            shutdown_grace_seconds: 900,
            endpoint_drain_seconds: 35,
            trusted_proxy_cidrs: Vec::new(),
        }
    }

    #[test]
    fn kubernetes_ports_and_internal_upstream_pass() {
        assert!(validate_args(&args()).is_ok());
    }

    #[test]
    fn only_the_pinned_internal_upstream_is_accepted() {
        let mut value = args();
        for invalid in [
            "http://attacker.example:30000",
            "http://sglang-router-alt:30000",
            "http://127.0.0.1:30000",
            "http://sglang-router:30001",
            "http://sglang-router:30000/v1",
            "http://user:credential@sglang-router:30000",
            "https://sglang-router:30000",
        ] {
            value.inference_url = invalid.to_owned();
            assert!(validate_args(&value).is_err(), "accepted {invalid}");
        }
    }

    #[test]
    fn custom_environment_and_model_pass() {
        let mut value = args();
        value.environment = "staging".to_owned();
        value.model = "staging-simulator".to_owned();
        assert!(validate_args(&value).is_ok());
    }

    #[test]
    fn non_proxy_inference_url_requires_the_explicit_escape() {
        let mut value = args();
        value.inference_url = "http://sglang-router:30000".to_owned();
        assert!(validate_args(&value).is_err());
        value.allow_direct_inference_url = true;
        assert!(validate_args(&value).is_ok());
        value.inference_url = "sglang-router:30000".to_owned();
        assert!(validate_args(&value).is_err());
    }

    #[test]
    fn invalid_environment_name_fails() {
        let mut value = args();
        value.environment = "Invalid Environment".to_owned();
        assert!(validate_args(&value).is_err());
    }

    #[test]
    fn timeouts_admit_a_1m_token_prefill_and_a_long_stream() {
        let mut value = args();
        value.first_token_timeout_seconds = 3_600;
        value.upstream_timeout_seconds = 14_400;
        assert!(validate_args(&value).is_ok());
        value.first_token_timeout_seconds = MAXIMUM_FIRST_TOKEN_TIMEOUT_SECONDS;
        value.upstream_timeout_seconds = MAXIMUM_UPSTREAM_TIMEOUT_SECONDS;
        assert!(validate_args(&value).is_ok());
        value.upstream_timeout_seconds = MAXIMUM_UPSTREAM_TIMEOUT_SECONDS + 1;
        assert!(validate_args(&value).is_err());
        value.upstream_timeout_seconds = MAXIMUM_UPSTREAM_TIMEOUT_SECONDS;
        value.first_token_timeout_seconds = MAXIMUM_FIRST_TOKEN_TIMEOUT_SECONDS + 1;
        assert!(validate_args(&value).is_err());
        // The first chunk cannot wait longer than the whole request.
        value.first_token_timeout_seconds = 901;
        value.upstream_timeout_seconds = 900;
        assert!(validate_args(&value).is_err());
        value.first_token_timeout_seconds = 0;
        assert!(validate_args(&value).is_err());
    }

    #[test]
    fn the_body_memory_budget_holds_one_request_of_the_largest_body() {
        let mut value = args();
        value.maximum_body_bytes = 32 * 1024 * 1024;
        value.body_memory_bytes =
            confidential_gateway::request_body::minimum_budget(value.maximum_body_bytes);
        assert!(validate_args(&value).is_ok());
        value.body_memory_bytes -= 1;
        assert!(validate_args(&value).is_err());
        value.body_memory_bytes = confidential_gateway::request_body::MAXIMUM_BODY_MEMORY_BYTES;
        assert!(validate_args(&value).is_ok());
        value.body_memory_bytes += 1;
        assert!(validate_args(&value).is_err());
    }

    #[test]
    fn per_key_and_per_address_concurrency_accept_up_to_1024() {
        let mut value = args();
        value.per_key_concurrency = 1_024;
        value.per_address_concurrency = 1_024;
        assert!(validate_args(&value).is_ok());
        value.per_key_concurrency = 1_025;
        assert!(validate_args(&value).is_err());
        value.per_key_concurrency = 1_024;
        value.per_address_concurrency = 1_025;
        assert!(validate_args(&value).is_err());
        value.per_address_concurrency = 0;
        assert!(validate_args(&value).is_err());
    }

    #[test]
    fn settings_set_the_first_token_timeout_and_the_body_memory() -> Result<()> {
        let mut value = args();
        // A settings file of an earlier chart: the first chunk keeps the
        // stream idle timeout, and the budget keeps the process default.
        apply_settings(&mut value, &settings(None))?;
        assert_eq!(value.first_token_timeout_seconds, 20);
        assert_eq!(value.body_memory_bytes, 268_435_456);
        let mut current = settings(None);
        current.upstream_timeout_seconds = 14_400;
        current.first_token_timeout_seconds = Some(3_600);
        current.body_memory_bytes = Some(4 << 30);
        apply_settings(&mut value, &current)?;
        assert_eq!(value.first_token_timeout_seconds, 3_600);
        assert_eq!(value.upstream_timeout_seconds, 14_400);
        assert_eq!(value.body_memory_bytes, 4 << 30);
        current.first_token_timeout_seconds = Some(14_401);
        assert!(apply_settings(&mut value, &current).is_err());
        Ok(())
    }

    #[test]
    fn body_limit_accepts_the_1m_context_value_and_the_ceiling_only() {
        let mut value = args();
        // Room for one request of the ceiling.
        value.body_memory_bytes = 1 << 30;
        // The documented limit for a 1M-token context.
        value.maximum_body_bytes = 32 * 1024 * 1024;
        assert!(validate_args(&value).is_ok());
        value.maximum_body_bytes = confidential_gateway::MAXIMUM_BODY_BYTES_CEILING;
        assert!(validate_args(&value).is_ok());
        value.maximum_body_bytes = confidential_gateway::MAXIMUM_BODY_BYTES_CEILING + 1;
        assert!(validate_args(&value).is_err());
        value.maximum_body_bytes = 1_023;
        assert!(validate_args(&value).is_err());
    }

    #[test]
    fn unsafe_secret_wait_fails() {
        let mut value = args();
        value.secret_wait_seconds = 0;
        assert!(validate_args(&value).is_err());
    }

    #[test]
    fn key_snapshot_max_age_is_bounded() {
        let mut value = args();
        assert_eq!(value.key_snapshot_max_age_seconds, 300);
        assert!(validate_args(&value).is_ok());
        value.key_snapshot_max_age_seconds = 60;
        assert!(validate_args(&value).is_ok());
        value.key_snapshot_max_age_seconds = 86_400;
        assert!(validate_args(&value).is_ok());
        value.key_snapshot_max_age_seconds = 59;
        assert!(validate_args(&value).is_err());
        value.key_snapshot_max_age_seconds = 86_401;
        assert!(validate_args(&value).is_err());
    }

    #[test]
    fn catalog_client_pins_the_admin_ca_only_with_the_admin_token() -> Result<()> {
        let ca = rcgen::generate_simple_self_signed(vec!["admin.example.com".to_owned()])?;
        let pem = ca.cert.pem();
        let mut value = args();
        value.admin_endpoint = "https://admin.example.com".to_owned();
        value.pricing_url = "https://admin.example.com/pricing".to_owned();
        value.admin_ca_pem = Some(pem.clone());

        let config = catalog_config(&value, None, Some("admin-token"))?;
        assert_eq!(config.token.as_deref(), Some("admin-token"));
        assert_eq!(config.tls_ca_pem.as_deref(), Some(pem.as_str()));

        let config = catalog_config(
            &value,
            Some("catalog-token".to_owned()),
            Some("admin-token"),
        )?;
        assert_eq!(config.token.as_deref(), Some("catalog-token"));
        assert!(config.tls_ca_pem.is_none());

        value.pricing_url = "https://catalog.example.com/pricing".to_owned();
        assert!(catalog_config(&value, None, Some("admin-token")).is_err());
        Ok(())
    }

    #[test]
    fn admin_ca_pem_pins_or_defaults_cleanly() -> Result<()> {
        let token = "a".repeat(40);
        let mut value = args();
        // Unset -> None, preserves default public roots.
        let config = build_admin_config(&value, token.clone())?;
        assert!(config.tls_ca_pem.is_none());
        assert!(AdminClient::new(&config).is_ok());

        // Empty string -> None, preserves default public roots.
        value.admin_ca_pem = Some(String::new());
        let config = build_admin_config(&value, token.clone())?;
        assert!(config.tls_ca_pem.is_none());
        assert!(AdminClient::new(&config).is_ok());

        // Valid PEM -> pinned in AdminClient.
        let cert = rcgen::generate_simple_self_signed(vec!["admin.example.com".to_owned()])?;
        let pem = cert.cert.pem();
        value.admin_ca_pem = Some(pem.clone());
        let config = build_admin_config(&value, token.clone())?;
        assert_eq!(config.tls_ca_pem.as_deref(), Some(pem.as_str()));
        assert!(AdminClient::new(&config).is_ok());

        // Non-empty invalid or whitespace PEM -> rejected (fails closed).
        for bad in ["not-a-pem", "   "] {
            value.admin_ca_pem = Some(bad.to_owned());
            let config = build_admin_config(&value, token.clone())?;
            assert!(
                AdminClient::new(&config).is_err(),
                "accepted invalid admin CA PEM: {bad:?}"
            );
        }
        Ok(())
    }

    #[test]
    fn absent_mounted_inputs_fail_closed() {
        let missing = PathBuf::from("/definitely-absent/confidential-gateway/pepper");
        assert!(read_bounded(&missing, 4_096).is_err());
    }

    // Build the kubelet atomic-writer layout: `<dir>/..2026_x/<name>`, then
    // `<dir>/..data -> ..2026_x` and `<dir>/<name> -> ..data/<name>`.
    #[cfg(unix)]
    /// Lay out a kubelet atomic-writer mount: `name` -> `..data/name`, and
    /// `..data` -> a timestamped directory that holds the file.
    #[cfg(unix)]
    fn kubelet_mount(directory: &Path, name: &str, contents: &[u8]) -> PathBuf {
        kubelet_data(directory, name, contents);
        kubelet_link(directory, name)
    }

    #[cfg(unix)]
    fn kubelet_data(directory: &Path, name: &str, contents: &[u8]) {
        let timestamped = directory.join("..2026_10_01_00_00_00.000000000");
        fs::create_dir(&timestamped).unwrap_or_else(|_| unreachable!());
        fs::write(timestamped.join(name), contents).unwrap_or_else(|_| unreachable!());
        std::os::unix::fs::symlink("..2026_10_01_00_00_00.000000000", directory.join("..data"))
            .unwrap_or_else(|_| unreachable!());
    }

    #[cfg(unix)]
    fn kubelet_link(directory: &Path, name: &str) -> PathBuf {
        let path = directory.join(name);
        std::os::unix::fs::symlink(Path::new("..data").join(name), &path)
            .unwrap_or_else(|_| unreachable!());
        path
    }

    #[test]
    #[cfg(unix)]
    fn kubelet_symlinked_file_is_accepted() {
        let directory = tempfile::tempdir().unwrap_or_else(|_| unreachable!());
        let path = kubelet_mount(directory.path(), "pepper", b"identity");
        let value = read_bounded(&path, 4_096).unwrap_or_else(|_| unreachable!());
        assert_eq!(value, b"identity");
    }

    #[test]
    #[cfg(unix)]
    fn kubelet_symlinked_file_over_the_limit_fails() {
        let directory = tempfile::tempdir().unwrap_or_else(|_| unreachable!());
        let path = kubelet_mount(directory.path(), "pepper", &[b'x'; 4_097]);
        assert!(read_bounded(&path, 4_096).is_err());
        assert!(read_bounded(&path, 4_097).is_ok());
    }

    #[test]
    #[cfg(unix)]
    fn symlink_outside_the_mount_directory_fails() {
        let root = tempfile::tempdir().unwrap_or_else(|_| unreachable!());
        let target = root.path().join("secret");
        fs::write(&target, b"outside").unwrap_or_else(|_| unreachable!());
        let directory = root.path().join("mount");
        fs::create_dir(&directory).unwrap_or_else(|_| unreachable!());
        let absolute = directory.join("absolute");
        std::os::unix::fs::symlink(&target, &absolute).unwrap_or_else(|_| unreachable!());
        assert!(read_bounded(&absolute, 4_096).is_err());
        let relative = directory.join("relative");
        std::os::unix::fs::symlink(Path::new("..").join("secret"), &relative)
            .unwrap_or_else(|_| unreachable!());
        assert!(read_bounded(&relative, 4_096).is_err());
        assert!(read_bounded(&target, 4_096).is_ok());
    }

    #[test]
    #[cfg(unix)]
    fn symlink_to_a_directory_fails() {
        let directory = tempfile::tempdir().unwrap_or_else(|_| unreachable!());
        let inner = directory.path().join("..data");
        fs::create_dir(&inner).unwrap_or_else(|_| unreachable!());
        let path = directory.path().join("pepper");
        std::os::unix::fs::symlink("..data", &path).unwrap_or_else(|_| unreachable!());
        assert!(read_bounded(&path, 4_096).is_err());
        assert!(read_bounded(directory.path(), 4_096).is_err());
    }

    #[test]
    #[cfg(unix)]
    fn dangling_kubelet_symlink_is_retried_until_the_target_appears() {
        let directory = tempfile::tempdir().unwrap_or_else(|_| unreachable!());
        let path = kubelet_link(directory.path(), "pepper");
        let mount = directory.path().to_path_buf();
        let handle = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(150));
            kubelet_data(&mount, "pepper", b"staging-pepper");
        });
        let value = wait_for_bounded_file(&path, 4_096, Duration::from_secs(2))
            .unwrap_or_else(|_| unreachable!());
        handle.join().unwrap_or_else(|_| unreachable!());
        assert_eq!(value, b"staging-pepper");
    }

    #[test]
    fn delayed_c8s_secret_is_accepted_within_the_startup_window() {
        let directory = tempfile::tempdir().unwrap_or_else(|_| unreachable!());
        let path = directory.path().join("pepper");
        let writer = path.clone();
        let handle = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(150));
            fs::write(writer, b"staging-pepper").unwrap_or_else(|_| unreachable!());
        });
        let value = wait_for_bounded_file(&path, 4_096, Duration::from_secs(2))
            .unwrap_or_else(|_| unreachable!());
        handle.join().unwrap_or_else(|_| unreachable!());
        assert_eq!(value, b"staging-pepper");
    }

    #[test]
    fn absent_c8s_secret_fails_after_the_startup_window() {
        let directory = tempfile::tempdir().unwrap_or_else(|_| unreachable!());
        let path = directory.path().join("pepper");
        assert!(wait_for_bounded_file(&path, 4_096, Duration::from_millis(100)).is_err());
    }
}
