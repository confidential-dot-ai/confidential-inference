//! Keys answered by a local HTTPS Confidential Cloud, through the key store.
use std::{
    collections::HashMap,
    net::SocketAddr,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    time::Duration,
};

use axum::{
    Router,
    body::{Body, to_bytes},
    extract::RawQuery,
    http::{HeaderMap, Request, StatusCode, header},
    response::IntoResponse,
    routing::{get, post},
};
use confidential_gateway::{
    ApiKeyVerifier, AuditEvent, AuditSink, GatewayConfig, NoAnswer,
    api_keys::KeyStore,
    cloud_keys::{CloudKeys, Config, WHOAMI_PATH, org_limit_key},
    key_limits::{KeyPolicy, LimitRejection, RateLimit},
    metrics::GatewayMetrics,
    protection::ProtectionConfig,
    router_with_admin,
};
use tower::ServiceExt;

fn key(c: char) -> String {
    format!("ci_{}", c.to_string().repeat(43))
}

/// A whoami: each listed key gets its listed status and body, any other
/// `401`. While `down`, every request gets `503`.
#[derive(Default)]
struct Cloud {
    answers: Mutex<HashMap<String, (StatusCode, String)>>,
    queries: Mutex<Vec<Option<String>>>,
    down: AtomicBool,
    slow: AtomicBool,
    served: AtomicUsize,
}

impl Cloud {
    fn answer(&self, key: &str, status: StatusCode, body: &str) {
        self.answers
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(key.to_owned(), (status, body.to_owned()));
    }

    fn served(&self) -> usize {
        self.served.load(Ordering::SeqCst)
    }

    fn queries(&self) -> Vec<Option<String>> {
        self.queries
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }
}

async fn start_cloud(
    cloud: Arc<Cloud>,
) -> Result<(SocketAddr, String), Box<dyn std::error::Error>> {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let certified = rcgen::generate_simple_self_signed(vec!["cloud.test".to_owned()])?;
    let certificate = certified.cert.pem();
    let tls = axum_server::tls_rustls::RustlsConfig::from_pem(
        certificate.clone().into_bytes(),
        certified.signing_key.serialize_pem().into_bytes(),
    )
    .await?;
    let app = Router::new().route(
        WHOAMI_PATH,
        get(
            move |headers: HeaderMap, RawQuery(query): RawQuery| async move {
                cloud.served.fetch_add(1, Ordering::SeqCst);
                cloud
                    .queries
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .push(query);
                if cloud.slow.load(Ordering::SeqCst) {
                    tokio::time::sleep(Duration::from_millis(300)).await;
                }
                if cloud.down.load(Ordering::SeqCst) {
                    return StatusCode::SERVICE_UNAVAILABLE.into_response();
                }
                let bearer = headers
                    .get(header::AUTHORIZATION)
                    .and_then(|v| v.to_str().ok())
                    .and_then(|v| v.strip_prefix("Bearer "))
                    .unwrap_or_default();
                let answer = cloud
                    .answers
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .get(bearer)
                    .cloned();
                match answer {
                    Some((status, body)) => (status, body).into_response(),
                    None => StatusCode::UNAUTHORIZED.into_response(),
                }
            },
        ),
    );
    let listener = std::net::TcpListener::bind("127.0.0.1:0")?;
    let address = listener.local_addr()?;
    tokio::spawn(axum_server::from_tcp_rustls(listener, tls).serve(app.into_make_service()));
    Ok((address, certificate))
}

async fn store(
    cloud: Arc<Cloud>,
    answer_ttl: Duration,
    stale_ttl: impl Into<Option<Duration>>,
    policy: KeyPolicy,
) -> Result<KeyStore, Box<dyn std::error::Error>> {
    store_of(cloud, answer_ttl, stale_ttl, policy, false, None).await
}

async fn store_of(
    cloud: Arc<Cloud>,
    answer_ttl: Duration,
    stale_ttl: impl Into<Option<Duration>>,
    policy: KeyPolicy,
    all_orgs: bool,
    deployment_id: Option<&str>,
) -> Result<KeyStore, Box<dyn std::error::Error>> {
    let (address, ca) = start_cloud(cloud).await?;
    let config = Config {
        origin: format!("https://cloud.test:{}", address.port()),
        allowed_orgs: if all_orgs {
            Vec::new()
        } else {
            vec!["org-tenant".into()]
        },
        all_orgs,
        deployment_id: deployment_id.map(str::to_owned),
        stale_ttl_seconds: None,
        monitoring_key_ids: vec!["ik-monitor".into()],
        // Every org's keys are served only with a limit per key.
        rate_limit: all_orgs.then_some(RateLimit {
            requests_per_minute: 1_000_000,
            burst: None,
        }),
        concurrency: None,
        usage_url: None,
        location: None,
    };
    let keys = CloudKeys::new(&config, Some(&ca), Some("127.0.0.1".parse()?))?
        .with_ttls(answer_ttl, stale_ttl);
    Ok(KeyStore::new(vec![7; 32], "")
        .map_err(|_| "pepper")?
        .with_cloud(keys, policy))
}

const LIVE: &str = r#"{"keyId":"ik-live","orgId":"org-tenant"}"#;

#[tokio::test]
async fn cloud_decides_for_the_allowed_orgs_and_answers_are_kept()
-> Result<(), Box<dyn std::error::Error>> {
    let cloud = Arc::new(Cloud::default());
    let keys: Vec<String> = "abcdefg".chars().map(key).collect();
    cloud.answer(&keys[0], StatusCode::OK, LIVE);
    cloud.answer(
        &keys[1],
        StatusCode::OK,
        r#"{"keyId":"ik-other","orgId":"org-other"}"#,
    );
    cloud.answer(&keys[2], StatusCode::OK, r#"{"keyId":"ik-no-org"}"#);
    cloud.answer(&keys[3], StatusCode::PAYMENT_REQUIRED, "");
    cloud.answer(&keys[4], StatusCode::INTERNAL_SERVER_ERROR, "");
    cloud.answer(&keys[6], StatusCode::TOO_MANY_REQUESTS, "");
    let ttl = Duration::from_secs(60);
    let store = store(cloud.clone(), ttl, ttl, KeyPolicy::default()).await?;
    assert!(store.is_ready());

    assert_eq!(store.lookup(&keys[0]).await, Ok(Some("ik-live".into())));
    for refused in &keys[1..4] {
        assert_eq!(store.lookup(refused).await, Ok(None));
    }
    assert_eq!(store.lookup(&keys[5]).await, Ok(None), "unknown: 401");
    assert_eq!(store.lookup(&keys[4]).await, Err(NoAnswer), "no answer");
    assert_eq!(
        store.lookup(&keys[6]).await,
        Err(NoAnswer),
        "429: no answer"
    );
    assert_eq!(cloud.served(), 7);
    // Not of an inference key's form: refused without a request.
    assert_eq!(store.lookup("sk-not-an-inference-key").await, Ok(None));
    // Answers are kept; a check that got none is asked again.
    assert_eq!(store.lookup(&keys[0]).await, Ok(Some("ik-live".into())));
    assert_eq!(store.lookup(&keys[1]).await, Ok(None));
    assert_eq!(store.lookup(&keys[4]).await, Err(NoAnswer));
    assert_eq!(cloud.served(), 8);
    Ok(())
}

#[tokio::test]
async fn with_all_orgs_every_org_s_live_key_is_served() -> Result<(), Box<dyn std::error::Error>> {
    let cloud = Arc::new(Cloud::default());
    let keys: Vec<String> = "abcde".chars().map(key).collect();
    cloud.answer(&keys[0], StatusCode::OK, LIVE);
    cloud.answer(
        &keys[4],
        StatusCode::OK,
        r#"{"keyId":"ik-empty-org","orgId":""}"#,
    );
    cloud.answer(
        &keys[1],
        StatusCode::OK,
        r#"{"keyId":"ik-other","orgId":"org-other"}"#,
    );
    cloud.answer(&keys[2], StatusCode::OK, r#"{"keyId":"ik-no-org"}"#);
    cloud.answer(&keys[3], StatusCode::PAYMENT_REQUIRED, "");
    let ttl = Duration::from_secs(60);
    let store = store_of(cloud.clone(), ttl, ttl, KeyPolicy::default(), true, None).await?;
    assert_eq!(store.lookup(&keys[0]).await, Ok(Some("ik-live".into())));
    assert_eq!(store.lookup(&keys[1]).await, Ok(Some("ik-other".into())));
    // A key Cloud places in no org (or an empty one) is still refused, as is
    // one out of credits.
    assert_eq!(store.lookup(&keys[2]).await, Ok(None));
    assert_eq!(store.lookup(&keys[4]).await, Ok(None));
    assert_eq!(store.lookup(&keys[3]).await, Ok(None));
    assert!(
        cloud
            .queries()
            .iter()
            .all(|q| q.as_deref() == Some("scope=public")),
        "allOrgs gateway sends scope=public: {:?}",
        cloud.queries()
    );
    Ok(())
}

#[tokio::test]
async fn a_live_key_outlasts_an_outage_until_the_stale_time()
-> Result<(), Box<dyn std::error::Error>> {
    let cloud = Arc::new(Cloud::default());
    let (live, refused, new) = (key('a'), key('b'), key('c'));
    cloud.answer(&live, StatusCode::OK, LIVE);
    let store = store(
        cloud.clone(),
        Duration::from_millis(100),
        Duration::from_millis(400),
        KeyPolicy::default(),
    )
    .await?;
    assert_eq!(store.lookup(&live).await, Ok(Some("ik-live".into())));
    assert_eq!(store.lookup(&refused).await, Ok(None));
    cloud.down.store(true, Ordering::SeqCst);
    tokio::time::sleep(Duration::from_millis(150)).await;
    assert_eq!(store.lookup(&live).await, Ok(Some("ik-live".into())));
    assert_eq!(
        store.lookup(&refused).await,
        Err(NoAnswer),
        "a refusal is not kept stale"
    );
    assert_eq!(store.lookup(&new).await, Err(NoAnswer));
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(store.lookup(&live).await, Err(NoAnswer));
    Ok(())
}

#[tokio::test]
async fn a_429_never_keeps_a_live_key_past_its_fresh_answer()
-> Result<(), Box<dyn std::error::Error>> {
    let cloud = Arc::new(Cloud::default());
    let live = key('a');
    cloud.answer(&live, StatusCode::OK, LIVE);
    let store = store(
        cloud.clone(),
        Duration::from_millis(100),
        Duration::from_secs(600),
        KeyPolicy::default(),
    )
    .await?;
    assert_eq!(store.lookup(&live).await, Ok(Some("ik-live".into())));
    // Revoked, and Cloud limits the gateway's address: no stale answer.
    cloud.answer(&live, StatusCode::TOO_MANY_REQUESTS, "");
    tokio::time::sleep(Duration::from_millis(150)).await;
    assert_eq!(store.lookup(&live).await, Err(NoAnswer));
    // A later outage does not bring the dropped answer back.
    cloud.down.store(true, Ordering::SeqCst);
    assert_eq!(store.lookup(&live).await, Err(NoAnswer));
    Ok(())
}

#[tokio::test]
async fn a_malformed_answer_is_no_answer() -> Result<(), Box<dyn std::error::Error>> {
    let cloud = Arc::new(Cloud::default());
    let (empty, odd, when) = (key('a'), key('b'), key('c'));
    cloud.answer(
        &when,
        StatusCode::OK,
        r#"{"keyId":"ik-live","orgId":"org-tenant","expiresAt":"tomorrow"}"#,
    );
    cloud.answer(
        &empty,
        StatusCode::OK,
        r#"{"keyId":"","orgId":"org-tenant"}"#,
    );
    cloud.answer(
        &odd,
        StatusCode::OK,
        r#"{"keyId":"ik live","orgId":"org-tenant"}"#,
    );
    let ttl = Duration::from_secs(60);
    let store = store(cloud.clone(), ttl, ttl, KeyPolicy::default()).await?;
    assert_eq!(store.lookup(&empty).await, Err(NoAnswer));
    assert_eq!(store.lookup(&odd).await, Err(NoAnswer));
    assert_eq!(
        store.lookup(&when).await,
        Err(NoAnswer),
        "expiresAt not RFC 3339"
    );
    // Not kept: the next request asks again.
    let served = cloud.served();
    assert_eq!(store.lookup(&empty).await, Err(NoAnswer));
    assert_eq!(cloud.served(), served + 1);
    Ok(())
}

#[tokio::test]
async fn a_monitoring_key_of_another_org_is_served_by_its_id()
-> Result<(), Box<dyn std::error::Error>> {
    let cloud = Arc::new(Cloud::default());
    let (customer, monitor, ours) = (key('a'), key('b'), key('c'));
    cloud.answer(&customer, StatusCode::OK, LIVE);
    cloud.answer(
        &monitor,
        StatusCode::OK,
        r#"{"keyId":"ik-monitor","orgId":"org-operator"}"#,
    );
    cloud.answer(
        &ours,
        StatusCode::OK,
        r#"{"keyId":"ik-other","orgId":"org-operator"}"#,
    );
    let ttl = Duration::from_secs(60);
    let store = store(cloud, ttl, ttl, KeyPolicy::default()).await?;
    assert_eq!(
        store.lookup(&customer).await,
        Ok(Some("ik-live".into())),
        "allowed by org"
    );
    assert_eq!(
        store.lookup(&monitor).await,
        Ok(Some("ik-monitor".into())),
        "allowed by key id"
    );
    assert_eq!(
        store.lookup(&ours).await,
        Ok(None),
        "another key of the operator's org"
    );
    Ok(())
}

#[tokio::test]
async fn every_cloud_org_gets_the_default_limits() -> Result<(), Box<dyn std::error::Error>> {
    let cloud = Arc::new(Cloud::default());
    let ttl = Duration::from_secs(60);
    let policy = KeyPolicy {
        rate_limit: Some(RateLimit {
            requests_per_minute: 1,
            burst: None,
        }),
        token_budget: None,
        concurrency: Some(8),
    };
    let store = store(cloud, ttl, ttl, policy).await?;
    let org_a = org_limit_key("org-a");
    let org_b = org_limit_key("org-b");
    assert_eq!(store.concurrency(&org_a), Some(8));
    assert_eq!(store.admit(&org_a), Ok(()));
    assert!(matches!(
        store.admit(&org_a),
        Err(LimitRejection::RateLimited { .. })
    ));
    assert_eq!(store.admit(&org_b), Ok(()));
    Ok(())
}

#[tokio::test]
async fn a_key_is_never_served_past_its_expiry() -> Result<(), Box<dyn std::error::Error>> {
    let cloud = Arc::new(Cloud::default());
    let (expiring, expired) = (key('a'), key('b'));
    let at = |ms: i64| {
        (time::OffsetDateTime::now_utc() + time::Duration::milliseconds(ms))
            .format(&time::format_description::well_known::Rfc3339)
            .unwrap_or_default()
    };
    let body =
        |at: String| format!(r#"{{"keyId":"ik-live","orgId":"org-tenant","expiresAt":"{at}"}}"#);
    cloud.answer(&expiring, StatusCode::OK, &body(at(300)));
    cloud.answer(&expired, StatusCode::OK, &body(at(-1_000)));
    let ttl = Duration::from_secs(60);
    let store = store(cloud.clone(), ttl, ttl, KeyPolicy::default()).await?;
    assert_eq!(store.lookup(&expiring).await, Ok(Some("ik-live".into())));
    assert_eq!(store.lookup(&expired).await, Ok(None));
    cloud.down.store(true, Ordering::SeqCst);
    tokio::time::sleep(Duration::from_millis(400)).await;
    // The kept answer is fresh, but the key expired.
    assert_eq!(store.lookup(&expiring).await, Ok(None));
    Ok(())
}

#[tokio::test]
async fn an_older_200_cannot_undo_a_newer_refusal() -> Result<(), Box<dyn std::error::Error>> {
    let cloud = Arc::new(Cloud::default());
    let revoked = key('a');
    cloud.answer(&revoked, StatusCode::OK, LIVE);
    let ttl = Duration::from_secs(60);
    let store = Arc::new(store(cloud.clone(), ttl, ttl, KeyPolicy::default()).await?);
    cloud.slow.store(true, Ordering::SeqCst);
    let earlier = {
        let (store, revoked) = (store.clone(), revoked.clone());
        tokio::spawn(async move { store.lookup(&revoked).await })
    };
    tokio::time::sleep(Duration::from_millis(100)).await;
    cloud.slow.store(false, Ordering::SeqCst);
    cloud.answer(&revoked, StatusCode::UNAUTHORIZED, "");
    assert_eq!(store.lookup(&revoked).await, Ok(None));
    assert_eq!(earlier.await?, Ok(None), "the delayed 200 does not decide");
    assert_eq!(store.lookup(&revoked).await, Ok(None));
    Ok(())
}

#[tokio::test]
async fn an_oversized_answer_is_no_answer() -> Result<(), Box<dyn std::error::Error>> {
    let cloud = Arc::new(Cloud::default());
    let big = key('a');
    cloud.answer(&big, StatusCode::OK, &" ".repeat(10 << 20));
    let ttl = Duration::from_secs(60);
    let store = store(cloud, ttl, ttl, KeyPolicy::default()).await?;
    assert_eq!(store.lookup(&big).await, Err(NoAnswer));
    Ok(())
}

#[tokio::test]
async fn proactive_refresh_and_expired_singleflight_prevent_whoami_stampedes()
-> Result<(), Box<dyn std::error::Error>> {
    let cloud = Arc::new(Cloud::default());
    let (warm, cold) = (key('a'), key('b'));
    cloud.answer(&warm, StatusCode::OK, LIVE);
    cloud.answer(&cold, StatusCode::OK, LIVE);
    let store = Arc::new(
        store(
            cloud.clone(),
            Duration::from_millis(400),
            Duration::from_secs(60),
            KeyPolicy::default(),
        )
        .await?,
    );

    // Warm key: lookup at >75% TTL triggers one background refresh so a burst
    // past the original TTL hits cache with zero extra upstream calls.
    assert_eq!(store.lookup(&warm).await, Ok(Some("ik-live".into())));
    assert_eq!(cloud.served(), 1);
    tokio::time::sleep(Duration::from_millis(320)).await;
    assert_eq!(store.lookup(&warm).await, Ok(Some("ik-live".into())));
    tokio::time::sleep(Duration::from_millis(120)).await;
    let mut tasks = Vec::new();
    for _ in 0..16 {
        let (store, warm) = (store.clone(), warm.clone());
        tasks.push(tokio::spawn(async move { store.lookup(&warm).await }));
    }
    for task in tasks {
        assert_eq!(task.await?, Ok(Some("ik-live".into())));
    }
    assert_eq!(cloud.served(), 2, "initial check + one proactive refresh");

    // Cold expired burst: 16 simultaneous callers coalesce into one whoami call.
    assert_eq!(store.lookup(&cold).await, Ok(Some("ik-live".into())));
    let before = cloud.served();
    cloud.slow.store(true, Ordering::SeqCst);
    tokio::time::sleep(Duration::from_millis(450)).await;
    let mut tasks = Vec::new();
    for _ in 0..16 {
        let (store, cold) = (store.clone(), cold.clone());
        tasks.push(tokio::spawn(async move { store.lookup(&cold).await }));
    }
    for task in tasks {
        assert_eq!(task.await?, Ok(Some("ik-live".into())));
    }
    assert_eq!(
        cloud.served(),
        before + 1,
        "expired burst coalesces into a single upstream whoami"
    );
    Ok(())
}

struct NoAudit;
impl AuditSink for NoAudit {
    fn record(&self, _: AuditEvent) {}
}

#[tokio::test]
async fn a_stream_of_a_cloud_key_runs_to_its_end() -> Result<(), Box<dyn std::error::Error>> {
    const CHUNK: &str = "data: {\"model\":\"m\",\"choices\":[{\"index\":0,\"delta\":{\"content\":\"hi\"},\"finish_reason\":\"stop\"}]}\n\n";
    let cloud = Arc::new(Cloud::default());
    cloud.answer(&key('a'), StatusCode::OK, LIVE);
    let ttl = Duration::from_secs(60);
    let keys = store(cloud, ttl, ttl, KeyPolicy::default()).await?;

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let upstream = listener.local_addr()?;
    let router = Router::new().route(
        "/v1/chat/completions",
        post(|| async {
            let chunks = async_stream::stream! {
                yield Ok::<_, std::io::Error>(CHUNK);
                tokio::time::sleep(Duration::from_millis(50)).await;
                yield Ok("data: [DONE]\n\n");
            };
            (
                [(header::CONTENT_TYPE, "text/event-stream")],
                Body::from_stream(chunks),
            )
        }),
    );
    tokio::spawn(async move { axum::serve(listener, router).await });

    let app = router_with_admin(
        GatewayConfig {
            catalog_model_ids: vec!["m".to_owned()],
            inference_model_ids: vec!["m".to_owned()],
            upstream_base_url: format!("http://{upstream}"),
            maximum_body_bytes: 1_048_576,
            upstream_timeout: Duration::from_secs(30),
            protection: ProtectionConfig::default(),
            supported_parameters: Vec::new(),
            provider_feed: None,
        },
        Arc::new(keys),
        Arc::new(NoAudit),
        Arc::new(GatewayMetrics::new("test")),
        reqwest::Client::new(),
        None,
        Router::new(),
    );
    let response = app
        .oneshot(
            Request::post("/v1/chat/completions")
                .header(header::AUTHORIZATION, format!("Bearer {}", key('a')))
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    r#"{"model":"m","stream":true,"messages":[{"role":"user","content":"hi"}]}"#,
                ))?,
        )
        .await?;
    assert_eq!(response.status(), StatusCode::OK);
    let body = to_bytes(response.into_body(), 1 << 20).await?;
    let body = std::str::from_utf8(&body)?;
    assert!(body.ends_with("data: [DONE]\n\n"), "{body}");
    Ok(())
}

#[tokio::test]
async fn unbounded_stale_ttl_outlasts_outage_until_cloud_recovers_or_key_expires()
-> Result<(), Box<dyn std::error::Error>> {
    let cloud = Arc::new(Cloud::default());
    let (live, expiring) = (key('a'), key('b'));
    let at = |ms: i64| {
        (time::OffsetDateTime::now_utc() + time::Duration::milliseconds(ms))
            .format(&time::format_description::well_known::Rfc3339)
            .unwrap_or_default()
    };
    cloud.answer(&live, StatusCode::OK, LIVE);
    cloud.answer(
        &expiring,
        StatusCode::OK,
        &format!(
            r#"{{"keyId":"ik-expiring","orgId":"org-tenant","expiresAt":"{}"}}"#,
            at(250)
        ),
    );
    let store = store(
        cloud.clone(),
        Duration::from_millis(80),
        None,
        KeyPolicy::default(),
    )
    .await?;
    assert_eq!(store.lookup(&live).await, Ok(Some("ik-live".into())));
    assert_eq!(
        store.lookup(&expiring).await,
        Ok(Some("ik-expiring".into()))
    );

    // Cloud goes down past multiple answer_ttl windows: live key stays live,
    // expiring key stops once expiresAt passes.
    cloud.down.store(true, Ordering::SeqCst);
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(store.lookup(&live).await, Ok(Some("ik-live".into())));
    assert_eq!(store.lookup(&expiring).await, Ok(None));

    // When Cloud recovers, revocation takes effect on the next check.
    cloud.answer(&live, StatusCode::UNAUTHORIZED, "");
    cloud.down.store(false, Ordering::SeqCst);
    assert_eq!(store.lookup(&live).await, Ok(None));
    Ok(())
}

#[tokio::test]
async fn dedicated_deployment_sends_deployment_query_param()
-> Result<(), Box<dyn std::error::Error>> {
    let cloud = Arc::new(Cloud::default());
    let live = key('a');
    cloud.answer(&live, StatusCode::OK, LIVE);
    let ttl = Duration::from_secs(60);
    let store = store_of(
        cloud.clone(),
        ttl,
        ttl,
        KeyPolicy::default(),
        false,
        Some("dep-dedicated-1"),
    )
    .await?;
    assert_eq!(store.lookup(&live).await, Ok(Some("ik-live".into())));
    assert_eq!(
        cloud.queries(),
        vec![Some("checkCredits=false&deployment=dep-dedicated-1".into())]
    );
    Ok(())
}

#[tokio::test]
async fn whoami_per_org_limits_override_defaults_and_reject_invalid_values()
-> Result<(), Box<dyn std::error::Error>> {
    let cloud = Arc::new(Cloud::default());
    let (default_key, custom_key, partial_key, bad_rate_key, bad_conc_key) =
        (key('a'), key('b'), key('c'), key('d'), key('e'));
    cloud.answer(
        &default_key,
        StatusCode::OK,
        r#"{"keyId":"ik-default","orgId":"org-default"}"#,
    );
    cloud.answer(
        &custom_key,
        StatusCode::OK,
        r#"{"keyId":"ik-custom","orgId":"org-custom","limits":{"rateLimit":{"requestsPerMinute":60,"burst":3},"concurrency":32}}"#,
    );
    cloud.answer(
        &partial_key,
        StatusCode::OK,
        r#"{"keyId":"ik-partial","orgId":"org-partial","limits":{"concurrency":16}}"#,
    );
    cloud.answer(
        &bad_rate_key,
        StatusCode::OK,
        r#"{"keyId":"ik-bad-rate","orgId":"org-bad-rate","limits":{"rateLimit":{"requestsPerMinute":0}}}"#,
    );
    cloud.answer(
        &bad_conc_key,
        StatusCode::OK,
        r#"{"keyId":"ik-bad-conc","orgId":"org-bad-conc","limits":{"concurrency":0}}"#,
    );

    let defaults = KeyPolicy {
        rate_limit: Some(RateLimit {
            requests_per_minute: 60,
            burst: Some(1),
        }),
        token_budget: None,
        concurrency: Some(4),
    };
    let store = store_of(
        cloud.clone(),
        Duration::from_millis(80),
        Duration::from_secs(60),
        defaults,
        true,
        None,
    )
    .await?;

    // Org without limits uses keyDefaults.
    assert_eq!(
        store.lookup(&default_key).await,
        Ok(Some("ik-default".into()))
    );
    let org_default = org_limit_key("org-default");
    assert_eq!(store.concurrency(&org_default), Some(4));
    assert_eq!(store.admit(&org_default), Ok(()));
    assert!(matches!(
        store.admit(&org_default),
        Err(LimitRejection::RateLimited { .. })
    ));

    // Org with custom limits overrides both rateLimit and concurrency.
    assert_eq!(
        store.lookup(&custom_key).await,
        Ok(Some("ik-custom".into()))
    );
    let org_custom = org_limit_key("org-custom");
    assert_eq!(store.concurrency(&org_custom), Some(32));
    for _ in 0..3 {
        assert_eq!(store.admit(&org_custom), Ok(()));
    }
    assert!(matches!(
        store.admit(&org_custom),
        Err(LimitRejection::RateLimited { .. })
    ));

    // Org with only concurrency falls back to keyDefaults.rateLimit.
    assert_eq!(
        store.lookup(&partial_key).await,
        Ok(Some("ik-partial".into()))
    );
    let org_partial = org_limit_key("org-partial");
    assert_eq!(store.concurrency(&org_partial), Some(16));
    assert_eq!(store.admit(&org_partial), Ok(()));
    assert!(matches!(
        store.admit(&org_partial),
        Err(LimitRejection::RateLimited { .. })
    ));

    // Invalid limits in whoami are treated as NoAnswer (503), not cached.
    assert_eq!(store.lookup(&bad_rate_key).await, Err(NoAnswer));
    assert_eq!(store.lookup(&bad_conc_key).await, Err(NoAnswer));

    // When whoami removes limits on refresh, org falls back to keyDefaults.
    cloud.answer(
        &custom_key,
        StatusCode::OK,
        r#"{"keyId":"ik-custom","orgId":"org-custom"}"#,
    );
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(
        store.lookup(&custom_key).await,
        Ok(Some("ik-custom".into()))
    );
    assert_eq!(store.concurrency(&org_custom), Some(4));
    Ok(())
}

#[tokio::test]
async fn invalid_or_malformed_limits_never_override_org_or_expiry_denial()
-> Result<(), Box<dyn std::error::Error>> {
    let cloud = Arc::new(Cloud::default());
    let (org_denied, expired_key) = (key('d'), key('e'));
    cloud.answer(&org_denied, StatusCode::OK, LIVE);
    cloud.answer(&expired_key, StatusCode::OK, LIVE);

    // Unbounded stale serving (None): if a denial were misclassified as Down,
    // the warm cache would keep serving forever.
    let store = store(
        cloud.clone(),
        Duration::from_millis(40),
        None,
        KeyPolicy::default(),
    )
    .await?;

    assert_eq!(store.lookup(&org_denied).await, Ok(Some("ik-live".into())));
    assert_eq!(store.lookup(&expired_key).await, Ok(Some("ik-live".into())));

    // Now Cloud returns unauthorized org with invalid limits (concurrency: 0),
    // and past expiresAt with malformed limits type.
    cloud.answer(
        &org_denied,
        StatusCode::OK,
        r#"{"keyId":"ik-live","orgId":"org-other","limits":{"concurrency":0}}"#,
    );
    let past = (time::OffsetDateTime::now_utc() - time::Duration::seconds(10))
        .format(&time::format_description::well_known::Rfc3339)
        .unwrap_or_default();
    cloud.answer(
        &expired_key,
        StatusCode::OK,
        &format!(
            r#"{{"keyId":"ik-live","orgId":"org-tenant","expiresAt":"{past}","limits":"bad"}}"#
        ),
    );
    tokio::time::sleep(Duration::from_millis(60)).await;

    assert_eq!(
        store.lookup(&org_denied).await,
        Ok(None),
        "org denial must replace warm cache even when limits are invalid"
    );
    assert_eq!(
        store.lookup(&expired_key).await,
        Ok(None),
        "expiry denial must replace warm cache even when limits are malformed"
    );
    Ok(())
}

const CHAT_OK: &str = r#"{"id":"cmpl-1","object":"chat.completion","model":"m","choices":[{"index":0,"message":{"role":"assistant","content":"ok"},"finish_reason":"stop"}]}"#;

async fn start_instant_upstream() -> Result<SocketAddr, Box<dyn std::error::Error>> {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let router = Router::new().route(
        "/v1/chat/completions",
        post(|| async { ([(header::CONTENT_TYPE, "application/json")], CHAT_OK) }),
    );
    tokio::spawn(async move { axum::serve(listener, router).await });
    Ok(addr)
}

/// Upstream that gates requests while `hold` is true, notifying `entered` for
/// each held request and waiting on `release` before answering `200 OK`.
struct GatedUpstream {
    hold: AtomicBool,
    entered: tokio::sync::Notify,
    release: tokio::sync::Notify,
}

impl Default for GatedUpstream {
    fn default() -> Self {
        Self {
            hold: AtomicBool::new(true),
            entered: tokio::sync::Notify::new(),
            release: tokio::sync::Notify::new(),
        }
    }
}

async fn start_gated_upstream(
    gate: Arc<GatedUpstream>,
) -> Result<SocketAddr, Box<dyn std::error::Error>> {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let router = Router::new().route(
        "/v1/chat/completions",
        post(move || {
            let gate = gate.clone();
            async move {
                if gate.hold.load(Ordering::SeqCst) {
                    let notified = gate.release.notified();
                    gate.entered.notify_one();
                    notified.await;
                }
                ([(header::CONTENT_TYPE, "application/json")], CHAT_OK)
            }
        }),
    );
    tokio::spawn(async move { axum::serve(listener, router).await });
    Ok(addr)
}

fn gateway_app(keys: KeyStore, upstream: SocketAddr) -> Router {
    router_with_admin(
        GatewayConfig {
            catalog_model_ids: vec!["m".to_owned()],
            inference_model_ids: vec!["m".to_owned()],
            upstream_base_url: format!("http://{upstream}"),
            maximum_body_bytes: 1_048_576,
            upstream_timeout: Duration::from_secs(30),
            protection: ProtectionConfig {
                global_request_concurrency: 64,
                per_address_concurrency: 64,
                inference_concurrency: 64,
                inference_queue: 64,
                per_key_concurrency: 8,
                requests_per_address_per_second: 1_000,
                ..ProtectionConfig::default()
            },
            supported_parameters: Vec::new(),
            provider_feed: None,
        },
        Arc::new(keys),
        Arc::new(NoAudit),
        Arc::new(GatewayMetrics::new("test")),
        reqwest::Client::new(),
        None,
        Router::new(),
    )
}

async fn send_chat(
    app: &Router,
    bearer: &str,
) -> Result<axum::http::Response<Body>, Box<dyn std::error::Error>> {
    let response = app
        .clone()
        .oneshot(
            Request::post("/v1/chat/completions")
                .header(header::AUTHORIZATION, format!("Bearer {bearer}"))
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    r#"{"model":"m","messages":[{"role":"user","content":"hi"}]}"#,
                ))?,
        )
        .await?;
    Ok(response)
}

#[tokio::test]
async fn same_org_keys_share_one_rpm_bucket_and_cannot_bypass_limit()
-> Result<(), Box<dyn std::error::Error>> {
    let cloud = Arc::new(Cloud::default());
    let (key_a, key_b) = (key('a'), key('b'));
    cloud.answer(
        &key_a,
        StatusCode::OK,
        r#"{"keyId":"ik-a","orgId":"org-alpha"}"#,
    );
    cloud.answer(
        &key_b,
        StatusCode::OK,
        r#"{"keyId":"ik-b","orgId":"org-alpha"}"#,
    );
    let defaults = KeyPolicy {
        rate_limit: Some(RateLimit {
            requests_per_minute: 2,
            burst: Some(2),
        }),
        token_budget: None,
        concurrency: Some(8),
    };
    let keys = store_of(
        cloud,
        Duration::from_secs(60),
        Duration::from_secs(60),
        defaults,
        true,
        None,
    )
    .await?;
    let app = gateway_app(keys, start_instant_upstream().await?);

    // 1 request on Key A + 1 request on Key B exhaust the shared org burst of 2.
    assert_eq!(send_chat(&app, &key_a).await?.status(), StatusCode::OK);
    assert_eq!(send_chat(&app, &key_b).await?.status(), StatusCode::OK);

    // The 3rd request on Key A or Key B is rejected with 429 + Retry-After.
    for bearer in [&key_a, &key_b] {
        let resp = send_chat(&app, bearer).await?;
        assert_eq!(resp.status(), StatusCode::TOO_MANY_REQUESTS);
        assert!(
            resp.headers().contains_key(header::RETRY_AFTER),
            "429 must include Retry-After header"
        );
        let body = to_bytes(resp.into_body(), 1 << 16).await?;
        let text = std::str::from_utf8(&body)?;
        assert!(text.contains("rate_limit_exceeded"), "{text}");
    }
    Ok(())
}

#[tokio::test]
async fn same_org_keys_share_one_concurrency_pool_and_release_cleanly()
-> Result<(), Box<dyn std::error::Error>> {
    let cloud = Arc::new(Cloud::default());
    let (key_a, key_b) = (key('a'), key('b'));
    cloud.answer(
        &key_a,
        StatusCode::OK,
        r#"{"keyId":"ik-a","orgId":"org-alpha"}"#,
    );
    cloud.answer(
        &key_b,
        StatusCode::OK,
        r#"{"keyId":"ik-b","orgId":"org-alpha"}"#,
    );
    let defaults = KeyPolicy {
        rate_limit: Some(RateLimit {
            requests_per_minute: 1_000,
            burst: Some(1_000),
        }),
        token_budget: None,
        concurrency: Some(1),
    };
    let keys = store_of(
        cloud,
        Duration::from_secs(60),
        Duration::from_secs(60),
        defaults,
        true,
        None,
    )
    .await?;
    let gate = Arc::new(GatedUpstream::default());
    let app = gateway_app(keys, start_gated_upstream(gate.clone()).await?);

    // Key A acquires the single org concurrency slot and blocks at upstream.
    let app_a = app.clone();
    let bearer_a = key_a.clone();
    let entered = gate.entered.notified();
    let in_flight = tokio::spawn(async move {
        let resp = send_chat(&app_a, &bearer_a)
            .await
            .map_err(|e| e.to_string())?;
        let status = resp.status();
        let _ = to_bytes(resp.into_body(), 1 << 16).await;
        Ok::<_, String>(status)
    });
    entered.await;

    // While Key A is in flight, Key B of the same org gets 429 inference_capacity.
    let rejected = send_chat(&app, &key_b).await?;
    assert_eq!(rejected.status(), StatusCode::TOO_MANY_REQUESTS);
    assert!(rejected.headers().contains_key(header::RETRY_AFTER));
    let body = to_bytes(rejected.into_body(), 1 << 16).await?;
    let text = std::str::from_utf8(&body)?;
    assert!(text.contains("inference_capacity"), "{text}");

    // Release Key A; once it finishes, Key B succeeds.
    gate.hold.store(false, Ordering::SeqCst);
    gate.release.notify_waiters();
    assert_eq!(in_flight.await??, StatusCode::OK);
    assert_eq!(send_chat(&app, &key_b).await?.status(), StatusCode::OK);
    Ok(())
}

#[tokio::test]
async fn cross_org_isolation_for_rpm_and_concurrency() -> Result<(), Box<dyn std::error::Error>> {
    // Part 1: RPM isolation between Org A and Org B.
    let cloud = Arc::new(Cloud::default());
    let (alpha_key, beta_key) = (key('a'), key('b'));
    cloud.answer(
        &alpha_key,
        StatusCode::OK,
        r#"{"keyId":"ik-a1","orgId":"org-a"}"#,
    );
    cloud.answer(
        &beta_key,
        StatusCode::OK,
        r#"{"keyId":"ik-b1","orgId":"org-b"}"#,
    );
    let rpm_defaults = KeyPolicy {
        rate_limit: Some(RateLimit {
            requests_per_minute: 1,
            burst: Some(1),
        }),
        token_budget: None,
        concurrency: Some(4),
    };
    let keys = store_of(
        cloud,
        Duration::from_secs(60),
        Duration::from_secs(60),
        rpm_defaults,
        true,
        None,
    )
    .await?;
    let app = gateway_app(keys, start_instant_upstream().await?);

    assert_eq!(send_chat(&app, &alpha_key).await?.status(), StatusCode::OK);
    assert_eq!(
        send_chat(&app, &alpha_key).await?.status(),
        StatusCode::TOO_MANY_REQUESTS
    );
    // Org B is unaffected by Org A exhausting its RPM bucket.
    assert_eq!(send_chat(&app, &beta_key).await?.status(), StatusCode::OK);

    // Part 2: Concurrency isolation between Org A and Org B.
    let cloud = Arc::new(Cloud::default());
    let (alpha_first, alpha_second, beta_first) = (key('c'), key('d'), key('e'));
    cloud.answer(
        &alpha_first,
        StatusCode::OK,
        r#"{"keyId":"ik-a1","orgId":"org-a"}"#,
    );
    cloud.answer(
        &alpha_second,
        StatusCode::OK,
        r#"{"keyId":"ik-a2","orgId":"org-a"}"#,
    );
    cloud.answer(
        &beta_first,
        StatusCode::OK,
        r#"{"keyId":"ik-b1","orgId":"org-b"}"#,
    );
    let conc_defaults = KeyPolicy {
        rate_limit: Some(RateLimit {
            requests_per_minute: 1_000,
            burst: Some(1_000),
        }),
        token_budget: None,
        concurrency: Some(1),
    };
    let keys = store_of(
        cloud,
        Duration::from_secs(60),
        Duration::from_secs(60),
        conc_defaults,
        true,
        None,
    )
    .await?;
    let gate = Arc::new(GatedUpstream::default());
    let app = gateway_app(keys, start_gated_upstream(gate.clone()).await?);

    // Hold Org A's single concurrency slot.
    let app_a = app.clone();
    let k_a = alpha_first.clone();
    let entered = gate.entered.notified();
    let in_flight_a = tokio::spawn(async move {
        let resp = send_chat(&app_a, &k_a).await.map_err(|e| e.to_string())?;
        let status = resp.status();
        let _ = to_bytes(resp.into_body(), 1 << 16).await;
        Ok::<_, String>(status)
    });
    entered.await;

    // Org A's second key is blocked with 429, while Org B succeeds immediately.
    assert_eq!(
        send_chat(&app, &alpha_second).await?.status(),
        StatusCode::TOO_MANY_REQUESTS
    );
    gate.hold.store(false, Ordering::SeqCst);
    assert_eq!(send_chat(&app, &beta_first).await?.status(), StatusCode::OK);

    gate.release.notify_waiters();
    assert_eq!(in_flight_a.await??, StatusCode::OK);
    Ok(())
}

#[tokio::test]
async fn org_custom_whoami_limits_higher_and_lower_than_defaults_across_keys()
-> Result<(), Box<dyn std::error::Error>> {
    let cloud = Arc::new(Cloud::default());
    let (h1, h2, l1, l2, d1, d2) = (key('a'), key('b'), key('c'), key('d'), key('e'), key('f'));
    // Org High: burst 4 (higher than default 2).
    cloud.answer(
        &h1,
        StatusCode::OK,
        r#"{"keyId":"ik-h1","orgId":"org-high","limits":{"rateLimit":{"requestsPerMinute":60,"burst":4},"concurrency":4}}"#,
    );
    cloud.answer(
        &h2,
        StatusCode::OK,
        r#"{"keyId":"ik-h2","orgId":"org-high","limits":{"rateLimit":{"requestsPerMinute":60,"burst":4},"concurrency":4}}"#,
    );
    // Org Low: burst 1 (lower than default 2).
    cloud.answer(
        &l1,
        StatusCode::OK,
        r#"{"keyId":"ik-l1","orgId":"org-low","limits":{"rateLimit":{"requestsPerMinute":60,"burst":1},"concurrency":1}}"#,
    );
    cloud.answer(
        &l2,
        StatusCode::OK,
        r#"{"keyId":"ik-l2","orgId":"org-low","limits":{"rateLimit":{"requestsPerMinute":60,"burst":1},"concurrency":1}}"#,
    );
    // Org Default: no limits in whoami -> keyDefaults (burst 2).
    cloud.answer(
        &d1,
        StatusCode::OK,
        r#"{"keyId":"ik-d1","orgId":"org-default"}"#,
    );
    cloud.answer(
        &d2,
        StatusCode::OK,
        r#"{"keyId":"ik-d2","orgId":"org-default"}"#,
    );

    let defaults = KeyPolicy {
        rate_limit: Some(RateLimit {
            requests_per_minute: 60,
            burst: Some(2),
        }),
        token_budget: None,
        concurrency: Some(2),
    };
    let keys = store_of(
        cloud,
        Duration::from_secs(60),
        Duration::from_secs(60),
        defaults,
        true,
        None,
    )
    .await?;
    let app = gateway_app(keys, start_instant_upstream().await?);

    // Org High gets 4 across its two keys, then 429.
    assert_eq!(send_chat(&app, &h1).await?.status(), StatusCode::OK);
    assert_eq!(send_chat(&app, &h2).await?.status(), StatusCode::OK);
    assert_eq!(send_chat(&app, &h1).await?.status(), StatusCode::OK);
    assert_eq!(send_chat(&app, &h2).await?.status(), StatusCode::OK);
    assert_eq!(
        send_chat(&app, &h1).await?.status(),
        StatusCode::TOO_MANY_REQUESTS
    );

    // Org Low gets 1 across its two keys, then 429 on Key L2.
    assert_eq!(send_chat(&app, &l1).await?.status(), StatusCode::OK);
    assert_eq!(
        send_chat(&app, &l2).await?.status(),
        StatusCode::TOO_MANY_REQUESTS
    );

    // Org Default gets 2 across its two keys, then 429.
    assert_eq!(send_chat(&app, &d1).await?.status(), StatusCode::OK);
    assert_eq!(send_chat(&app, &d2).await?.status(), StatusCode::OK);
    assert_eq!(
        send_chat(&app, &d1).await?.status(),
        StatusCode::TOO_MANY_REQUESTS
    );
    Ok(())
}

#[tokio::test]
async fn dynamic_org_limit_update_and_clear_without_leaking_permits_or_stale_revert()
-> Result<(), Box<dyn std::error::Error>> {
    let cloud = Arc::new(Cloud::default());
    let (key_a, key_b) = (key('a'), key('b'));
    // Initially Org Alpha has custom concurrency: 2 (default is 1).
    cloud.answer(
        &key_a,
        StatusCode::OK,
        r#"{"keyId":"ik-a","orgId":"org-alpha","limits":{"concurrency":2}}"#,
    );
    cloud.answer(
        &key_b,
        StatusCode::OK,
        r#"{"keyId":"ik-b","orgId":"org-alpha","limits":{"concurrency":2}}"#,
    );
    let defaults = KeyPolicy {
        rate_limit: Some(RateLimit {
            requests_per_minute: 1_000,
            burst: Some(1_000),
        }),
        token_budget: None,
        concurrency: Some(1),
    };
    let keys = store_of(
        cloud.clone(),
        Duration::from_millis(80),
        Duration::from_secs(60),
        defaults,
        true,
        None,
    )
    .await?;
    let gate = Arc::new(GatedUpstream::default());
    let app = gateway_app(keys, start_gated_upstream(gate.clone()).await?);

    // Key A holds 1 in-flight request (under custom concurrency: 2).
    let app_a = app.clone();
    let k_a = key_a.clone();
    let entered = gate.entered.notified();
    let in_flight_a = tokio::spawn(async move {
        let resp = send_chat(&app_a, &k_a).await.map_err(|e| e.to_string())?;
        let status = resp.status();
        let _ = to_bytes(resp.into_body(), 1 << 16).await;
        Ok::<_, String>(status)
    });
    entered.await;

    // While Key A is in flight, Key B can also run concurrently because limit is 2.
    gate.hold.store(false, Ordering::SeqCst);
    assert_eq!(send_chat(&app, &key_b).await?.status(), StatusCode::OK);

    // Cloud clears Org Alpha's custom limits (back to default concurrency: 1)
    // while Key A is still in flight. Wait past answer_ttl and refresh via Key B.
    // Key A is still active (in-flight count == 1 >= new limit 1), so Key B
    // must NOT get an extra slot until Key A finishes.
    cloud.answer(
        &key_b,
        StatusCode::OK,
        r#"{"keyId":"ik-b","orgId":"org-alpha"}"#,
    );
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(
        send_chat(&app, &key_b).await?.status(),
        StatusCode::TOO_MANY_REQUESTS
    );

    // Release Key A: its slot drops cleanly to 0, so Key B now succeeds.
    gate.release.notify_waiters();
    assert_eq!(in_flight_a.await??, StatusCode::OK);
    assert_eq!(send_chat(&app, &key_b).await?.status(), StatusCode::OK);

    // Now Cloud keeps key_a returning cleared limits too; verify Org Alpha is
    // back to default concurrency 1 with zero leaked permits.
    cloud.answer(
        &key_a,
        StatusCode::OK,
        r#"{"keyId":"ik-a","orgId":"org-alpha"}"#,
    );
    gate.hold.store(true, Ordering::SeqCst);
    let app_a2 = app.clone();
    let k_a2 = key_a.clone();
    let entered2 = gate.entered.notified();
    let in_flight_a2 = tokio::spawn(async move {
        let resp = send_chat(&app_a2, &k_a2).await.map_err(|e| e.to_string())?;
        let status = resp.status();
        let _ = to_bytes(resp.into_body(), 1 << 16).await;
        Ok::<_, String>(status)
    });
    entered2.await;

    // Key B is rejected with 429 because cleared limits reverted to concurrency 1.
    assert_eq!(
        send_chat(&app, &key_b).await?.status(),
        StatusCode::TOO_MANY_REQUESTS
    );

    // Release Key A; Key B succeeds immediately (no permit leaked).
    gate.hold.store(false, Ordering::SeqCst);
    gate.release.notify_waiters();
    assert_eq!(in_flight_a2.await??, StatusCode::OK);
    assert_eq!(send_chat(&app, &key_b).await?.status(), StatusCode::OK);
    Ok(())
}

#[tokio::test]
async fn warm_cache_hit_on_older_key_never_reverts_newer_org_limit()
-> Result<(), Box<dyn std::error::Error>> {
    let cloud = Arc::new(Cloud::default());
    let (key_a, key_b) = (key('a'), key('b'));
    // Key A is cached at t0 with burst 10.
    cloud.answer(
        &key_a,
        StatusCode::OK,
        r#"{"keyId":"ik-a","orgId":"org-alpha","limits":{"rateLimit":{"requestsPerMinute":60,"burst":10}}}"#,
    );
    let defaults = KeyPolicy {
        rate_limit: Some(RateLimit {
            requests_per_minute: 60,
            burst: Some(1),
        }),
        token_budget: None,
        concurrency: Some(4),
    };
    let keys = store_of(
        cloud.clone(),
        Duration::from_secs(60),
        Duration::from_secs(60),
        defaults,
        true,
        None,
    )
    .await?;
    let app = gateway_app(keys, start_instant_upstream().await?);

    // Key A warms its cache at t0 (burst 10 -> 9 remaining).
    assert_eq!(send_chat(&app, &key_a).await?.status(), StatusCode::OK);

    // Later at t1, Key B authenticates and Cloud returns burst 2 for the org.
    tokio::time::sleep(Duration::from_millis(10)).await;
    cloud.answer(
        &key_b,
        StatusCode::OK,
        r#"{"keyId":"ik-b","orgId":"org-alpha","limits":{"rateLimit":{"requestsPerMinute":60,"burst":2}}}"#,
    );
    // Key B caps org bucket to 2 and consumes 1 (1 remaining).
    assert_eq!(send_chat(&app, &key_b).await?.status(), StatusCode::OK);

    // Key A hits its warm t0 cache: must NOT revert org burst back to 10!
    // Consumes the 1 remaining token (0 remaining), then next request gets 429.
    assert_eq!(send_chat(&app, &key_a).await?.status(), StatusCode::OK);
    assert_eq!(
        send_chat(&app, &key_a).await?.status(),
        StatusCode::TOO_MANY_REQUESTS
    );
    Ok(())
}

#[tokio::test]
async fn background_refresh_publishes_reduced_org_limits_immediately_to_other_keys()
-> Result<(), Box<dyn std::error::Error>> {
    let cloud = Arc::new(Cloud::default());
    let (key_a, key_b) = (key('a'), key('b'));
    cloud.answer(
        &key_a,
        StatusCode::OK,
        r#"{"keyId":"ik-a","orgId":"org-alpha","limits":{"concurrency":2}}"#,
    );
    cloud.answer(
        &key_b,
        StatusCode::OK,
        r#"{"keyId":"ik-b","orgId":"org-alpha","limits":{"concurrency":2}}"#,
    );
    let defaults = KeyPolicy {
        rate_limit: Some(RateLimit {
            requests_per_minute: 1_000,
            burst: Some(1_000),
        }),
        token_budget: None,
        concurrency: Some(1),
    };
    let keys = store_of(
        cloud.clone(),
        Duration::from_millis(400),
        Duration::from_secs(60),
        defaults,
        true,
        None,
    )
    .await?;
    let gate = Arc::new(GatedUpstream::default());
    let app = gateway_app(keys, start_gated_upstream(gate.clone()).await?);

    // Warm Key A at t0, then Key B at t0 + 150ms so Key B stays outside its
    // proactive-refresh window while Key A enters its last quarter.
    gate.hold.store(false, Ordering::SeqCst);
    assert_eq!(send_chat(&app, &key_a).await?.status(), StatusCode::OK);
    tokio::time::sleep(Duration::from_millis(150)).await;
    assert_eq!(send_chat(&app, &key_b).await?.status(), StatusCode::OK);
    assert_eq!(cloud.served(), 2);

    // Cloud reduces Org Alpha's concurrency to 1 for Key A.
    cloud.answer(
        &key_a,
        StatusCode::OK,
        r#"{"keyId":"ik-a","orgId":"org-alpha","limits":{"concurrency":1}}"#,
    );

    // Enter last quarter of Key A's answer_ttl (310ms >= 300ms, < 400ms; Key B
    // is only ~160ms old) and send one warm-cache request on Key A to trigger a
    // proactive background refresh.
    tokio::time::sleep(Duration::from_millis(160)).await;
    assert_eq!(send_chat(&app, &key_a).await?.status(), StatusCode::OK);

    // Wait for the background refresh to hit Cloud and publish into KeyLimits.
    let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    while cloud.served() < 3 && tokio::time::Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    assert_eq!(cloud.served(), 3);
    tokio::time::sleep(Duration::from_millis(15)).await;

    // Without Key A sending another foreground request, Key B immediately
    // observes the reduced concurrency 1: one in-flight Key B request blocks
    // a second concurrent Key B request with 429.
    gate.hold.store(true, Ordering::SeqCst);
    let app_b = app.clone();
    let k_b = key_b.clone();
    let entered = gate.entered.notified();
    let in_flight_b = tokio::spawn(async move {
        let resp = send_chat(&app_b, &k_b).await.map_err(|e| e.to_string())?;
        let status = resp.status();
        let _ = to_bytes(resp.into_body(), 1 << 16).await;
        Ok::<_, String>(status)
    });
    entered.await;

    assert_eq!(
        send_chat(&app, &key_b).await?.status(),
        StatusCode::TOO_MANY_REQUESTS
    );
    assert_eq!(cloud.served(), 3);

    gate.hold.store(false, Ordering::SeqCst);
    gate.release.notify_waiters();
    assert_eq!(in_flight_b.await??, StatusCode::OK);
    Ok(())
}

#[tokio::test]
async fn deeply_nested_limits_never_blocks_org_or_expiry_denial()
-> Result<(), Box<dyn std::error::Error>> {
    let cloud = Arc::new(Cloud::default());
    let (k_org, k_exp) = (key('o'), key('e'));
    cloud.answer(&k_org, StatusCode::OK, LIVE);
    cloud.answer(&k_exp, StatusCode::OK, LIVE);
    let store = store(
        cloud.clone(),
        Duration::from_millis(60),
        Duration::from_secs(60),
        KeyPolicy::default(),
    )
    .await?;

    // Cache both keys as live first.
    assert_eq!(store.lookup(&k_org).await, Ok(Some("ik-live".into())));
    assert_eq!(store.lookup(&k_exp).await, Ok(Some("ik-live".into())));

    // Build a 200-level nested JSON subtree (exceeds Serde's default 128 depth).
    let deep = format!("{}{}", "[".repeat(200), "]".repeat(200));
    cloud.answer(
        &k_org,
        StatusCode::OK,
        &format!(r#"{{"keyId":"ik-live","orgId":"org-other","limits":{deep}}}"#),
    );
    cloud.answer(
        &k_exp,
        StatusCode::OK,
        &format!(
            r#"{{"keyId":"ik-live","orgId":"org-tenant","expiresAt":"2020-01-01T00:00:00Z","limits":{deep}}}"#
        ),
    );

    tokio::time::sleep(Duration::from_millis(80)).await;
    assert_eq!(store.lookup(&k_org).await, Ok(None));
    assert_eq!(store.lookup(&k_exp).await, Ok(None));
    Ok(())
}

#[tokio::test]
async fn malformed_limits_still_persists_newly_imposed_expires_at_for_outage()
-> Result<(), Box<dyn std::error::Error>> {
    let cloud = Arc::new(Cloud::default());
    let k = key('x');
    cloud.answer(&k, StatusCode::OK, LIVE);
    // Unbounded stale_ttl (None) so only expiresAt can bound outage serving.
    let store = store(
        cloud.clone(),
        Duration::from_millis(60),
        None,
        KeyPolicy::default(),
    )
    .await?;

    // Cache non-expiring live key.
    assert_eq!(store.lookup(&k).await, Ok(Some("ik-live".into())));

    // Cloud adds a valid future expiresAt (+250ms) alongside invalid concurrency: 0.
    let expires_at = time::OffsetDateTime::now_utc() + time::Duration::milliseconds(250);
    let expires_rfc3339 = expires_at
        .format(&time::format_description::well_known::Rfc3339)
        .map_err(|e| e.to_string())?;
    cloud.answer(
        &k,
        StatusCode::OK,
        &format!(
            r#"{{"keyId":"ik-live","orgId":"org-tenant","expiresAt":"{expires_rfc3339}","limits":{{"concurrency":0}}}}"#
        ),
    );

    // Wait past answer_ttl (but before expiresAt): malformed limits triggers
    // stale fallback while persisting the tighter expiresAt on the cache entry.
    tokio::time::sleep(Duration::from_millis(80)).await;
    assert_eq!(store.lookup(&k).await, Ok(Some("ik-live".into())));

    // Subsequent Cloud outage + time passes beyond expiresAt: must be refused.
    cloud.down.store(true, Ordering::SeqCst);
    tokio::time::sleep(Duration::from_millis(250)).await;
    assert_eq!(store.lookup(&k).await, Ok(None));
    Ok(())
}
