//! The prices of the provider models feed: the ones Confidential Cloud
//! bills.
//!
//! Confidential Cloud lists each model it bills and its price in effect at
//! `GET /inference/models` on its usage origin, to a bound usage reporter
//! only ([`crate::usage_client`]). The gateway asks it only when the feed is
//! asked for.
//!
//! - Confidential Cloud is asked at most once a minute, answered or not, so
//!   a price it starts shows in the feed within a minute. One ask is in
//!   flight at a time; feed requests meanwhile wait for its answer.
//! - When Confidential Cloud gives no answer, the last answer stays in use
//!   for ten minutes, as a live key's does (`crate::cloud_keys`). After that
//!   the feed has no prices.
//! - Only prices in US dollars are kept.

use std::{
    sync::Arc,
    time::{Duration, Instant},
};

use futures_util::future::BoxFuture;
use serde::Deserialize;
use tokio::sync::Mutex;

use crate::{
    provider_feed::{PriceList, Prices, Pricing},
    usage_client::UsageClient,
};

/// How often Confidential Cloud is asked.
pub const ANSWER_TTL: Duration = Duration::from_secs(60);
/// How long the last answer is used while Confidential Cloud gives none.
pub const STALE_TTL: Duration = Duration::from_secs(600);

#[derive(Deserialize)]
struct ModelList {
    items: Vec<Model>,
}

#[derive(Deserialize)]
struct Model {
    id: String,
    price: Price,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Price {
    currency: String,
    input_per_million_tokens: String,
    cached_input_per_million_tokens: String,
    output_per_million_tokens: String,
}

#[derive(Default)]
struct Kept {
    /// When Confidential Cloud was last asked.
    asked: Option<Instant>,
    /// The last answer and when it was asked for.
    answer: Option<(Instant, Arc<Prices>)>,
}

/// The prices, as Confidential Cloud bills them.
pub struct CloudPrices {
    client: Arc<UsageClient>,
    /// Held across an ask, so one is in flight at a time.
    kept: Mutex<Kept>,
    answer_ttl: Duration,
    stale_ttl: Duration,
}

impl CloudPrices {
    /// [`ANSWER_TTL`] and [`STALE_TTL`], except in tests.
    #[must_use]
    pub fn new(client: Arc<UsageClient>, answer_ttl: Duration, stale_ttl: Duration) -> Self {
        Self {
            client,
            kept: Mutex::new(Kept::default()),
            answer_ttl,
            stale_ttl,
        }
    }

    async fn current(&self) -> Option<Arc<Prices>> {
        let mut kept = self.kept.lock().await;
        if kept
            .asked
            .is_none_or(|asked| asked.elapsed() >= self.answer_ttl)
        {
            let asked = Instant::now();
            kept.asked = Some(asked);
            match self.ask().await {
                Some(prices) => kept.answer = Some((asked, Arc::new(prices))),
                None => {
                    tracing::warn!(
                        "the provider models feed got no prices from Confidential Cloud"
                    );
                }
            }
        }
        kept.answer
            .as_ref()
            .filter(|(asked, _)| asked.elapsed() < self.stale_ttl)
            .map(|(_, prices)| prices.clone())
    }

    /// Ask Confidential Cloud for its prices. `None` is no answer, or one
    /// that is not a model list.
    async fn ask(&self) -> Option<Prices> {
        let list: ModelList = serde_json::from_slice(&self.client.models().await?).ok()?;
        Some(
            list.items
                .into_iter()
                .filter(|model| model.price.currency == "USD")
                .map(|model| {
                    let price = model.price;
                    let pricing = Pricing {
                        prompt: price.input_per_million_tokens,
                        cached_prompt: price.cached_input_per_million_tokens,
                        completion: price.output_per_million_tokens,
                    };
                    (model.id, pricing)
                })
                .collect(),
        )
    }
}

impl PriceList for CloudPrices {
    fn prices(&self) -> BoxFuture<'_, Option<Arc<Prices>>> {
        Box::pin(self.current())
    }
}
