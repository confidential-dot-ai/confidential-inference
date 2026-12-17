//! Prices read from a local HTTPS Confidential Cloud's usage listener: asked
//! at most once a minute, kept while Cloud gives no answer, asked one at a
//! time, and only in US dollars.
use std::{
    net::SocketAddr,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    time::Duration,
};

use axum::{Router, http::StatusCode, response::IntoResponse, routing::get};
use confidential_gateway::{
    cloud_prices::CloudPrices,
    provider_feed::{PriceList, Pricing},
    reporter::ReporterKey,
    usage_client::{self, MODELS_PATH, UsageClient},
};

/// A model list: `body` while up, `503` while `down`.
struct Cloud {
    body: Mutex<String>,
    down: AtomicBool,
    delay: Duration,
    served: AtomicUsize,
}

impl Cloud {
    fn new(body: &str, delay: Duration) -> Arc<Self> {
        Arc::new(Self {
            body: Mutex::new(body.to_owned()),
            down: AtomicBool::new(false),
            delay,
            served: AtomicUsize::new(0),
        })
    }

    fn list(&self, body: &str) {
        body.clone_into(
            &mut self
                .body
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner),
        );
    }

    fn served(&self) -> usize {
        self.served.load(Ordering::SeqCst)
    }
}

async fn start_cloud(
    cloud: Arc<Cloud>,
) -> Result<(SocketAddr, String), Box<dyn std::error::Error>> {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let certified = rcgen::generate_simple_self_signed(vec!["usage.test".to_owned()])?;
    let certificate = certified.cert.pem();
    let tls = axum_server::tls_rustls::RustlsConfig::from_pem(
        certificate.clone().into_bytes(),
        certified.signing_key.serialize_pem().into_bytes(),
    )
    .await?;
    let app = Router::new().route(
        MODELS_PATH,
        get(move || async move {
            cloud.served.fetch_add(1, Ordering::SeqCst);
            tokio::time::sleep(cloud.delay).await;
            if cloud.down.load(Ordering::SeqCst) {
                return StatusCode::SERVICE_UNAVAILABLE.into_response();
            }
            let body = cloud
                .body
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .clone();
            (StatusCode::OK, body).into_response()
        }),
    );
    let listener = std::net::TcpListener::bind("127.0.0.1:0")?;
    let address = listener.local_addr()?;
    tokio::spawn(axum_server::from_tcp_rustls(listener, tls).serve(app.into_make_service()));
    Ok((address, certificate))
}

async fn prices(
    cloud: Arc<Cloud>,
    answer_ttl: Duration,
    stale_ttl: Duration,
) -> Result<CloudPrices, Box<dyn std::error::Error>> {
    let (address, ca) = start_cloud(cloud).await?;
    let client = UsageClient::new(&usage_client::Config {
        origin: format!("https://usage.test:{}", address.port()),
        identity_pem: ReporterKey::from_secret(&[7; 32])?
            .identity_pem()
            .to_owned(),
        tls_ca_pem: Some(ca),
        connect_address: Some("127.0.0.1".parse()?),
    })?;
    Ok(CloudPrices::new(Arc::new(client), answer_ttl, stale_ttl))
}

fn list(input: &str, currency: &str) -> String {
    serde_json::json!({"items": [
        {"id": "example/model", "name": "Example", "price": {
            "currency": "USD", "startsOn": "2026-12-01", "inputPerMillionTokens": input,
            "cachedInputPerMillionTokens": "0.003", "outputPerMillionTokens": "1.20"},
         "nextPrice": {
            "currency": "USD", "startsOn": "2027-01-01", "inputPerMillionTokens": "9.00",
            "cachedInputPerMillionTokens": "0.90", "outputPerMillionTokens": "9.00"}},
        {"id": "other/model", "name": "Other", "price": {
            "currency": currency, "startsOn": "2026-12-01", "inputPerMillionTokens": "1.00",
            "cachedInputPerMillionTokens": "0.10", "outputPerMillionTokens": "2.00"}},
    ]})
    .to_string()
}

fn input_price(prices: Option<Arc<confidential_gateway::provider_feed::Prices>>) -> Option<String> {
    prices?
        .get("example/model")
        .map(|pricing| pricing.prompt.clone())
}

#[tokio::test]
async fn the_price_in_effect_is_read_and_kept() -> Result<(), Box<dyn std::error::Error>> {
    let cloud = Cloud::new(&list("0.30", "EUR"), Duration::ZERO);
    let prices = prices(
        cloud.clone(),
        Duration::from_secs(1),
        Duration::from_secs(3),
    )
    .await?;

    let read = prices.prices().await.ok_or("no prices")?;
    assert_eq!(
        read.get("example/model"),
        Some(&Pricing {
            prompt: "0.30".into(),
            cached_prompt: "0.003".into(),
            completion: "1.20".into(),
        })
    );
    // Only US dollars.
    assert_eq!(read.len(), 1);
    // Kept: no second ask.
    cloud.list(&list("0.40", "USD"));
    assert_eq!(input_price(prices.prices().await).as_deref(), Some("0.30"));
    assert_eq!(cloud.served(), 1);
    // A new price shows once the answer is old.
    tokio::time::sleep(Duration::from_millis(1500)).await;
    let read = prices.prices().await.ok_or("no prices")?;
    assert_eq!(
        read.get("example/model").map(|p| p.prompt.as_str()),
        Some("0.40")
    );
    assert_eq!(read.len(), 2);
    assert_eq!(cloud.served(), 2);
    // While Cloud gives no answer, the last one is used until it is stale.
    cloud.down.store(true, Ordering::SeqCst);
    tokio::time::sleep(Duration::from_millis(1500)).await;
    assert_eq!(input_price(prices.prices().await).as_deref(), Some("0.40"));
    tokio::time::sleep(Duration::from_millis(2000)).await;
    assert_eq!(prices.prices().await, None);
    assert_eq!(cloud.served(), 4);
    // Asked at most once a minute, answered or not.
    cloud.down.store(false, Ordering::SeqCst);
    assert_eq!(prices.prices().await, None);
    assert_eq!(cloud.served(), 4);
    tokio::time::sleep(Duration::from_millis(1500)).await;
    assert_eq!(input_price(prices.prices().await).as_deref(), Some("0.40"));
    assert_eq!(cloud.served(), 5);
    Ok(())
}

#[tokio::test]
async fn no_answer_is_no_prices() -> Result<(), Box<dyn std::error::Error>> {
    for body in ["", "{}", r#"{"items": [{"id": "example/model"}]}"#] {
        let cloud = Cloud::new(body, Duration::ZERO);
        let prices = prices(
            cloud.clone(),
            Duration::from_secs(60),
            Duration::from_secs(600),
        )
        .await?;
        assert_eq!(prices.prices().await, None, "{body}");
    }
    let cloud = Cloud::new(&list("0.30", "USD"), Duration::ZERO);
    cloud.down.store(true, Ordering::SeqCst);
    let prices = prices(
        cloud.clone(),
        Duration::from_secs(60),
        Duration::from_secs(600),
    )
    .await?;
    assert_eq!(prices.prices().await, None);
    Ok(())
}

#[tokio::test]
async fn one_ask_is_in_flight() -> Result<(), Box<dyn std::error::Error>> {
    let cloud = Cloud::new(&list("0.30", "USD"), Duration::from_millis(200));
    let prices = Arc::new(
        prices(
            cloud.clone(),
            Duration::from_secs(60),
            Duration::from_secs(600),
        )
        .await?,
    );
    let asks: Vec<_> = (0..8)
        .map(|_| {
            let prices = prices.clone();
            tokio::spawn(async move { input_price(prices.prices().await) })
        })
        .collect();
    for ask in asks {
        assert_eq!(ask.await?.as_deref(), Some("0.30"));
    }
    assert_eq!(cloud.served(), 1);
    Ok(())
}
