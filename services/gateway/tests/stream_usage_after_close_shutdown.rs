//! The shutdown deadline ends a stream the gateway reads on after its client
//! closed it, and its usage event is still queued. Its own test binary: the
//! signal is process-wide.
mod common;

use std::time::Duration;

use common::{Step, TestResult, content, finish, request, script, start, until};
use confidential_gateway::{end_streams, protection::ProtectionConfig, usage::Outcome};
use serde_json::json;

#[tokio::test]
async fn the_shutdown_deadline_ends_a_read_after_close_and_keeps_its_event() -> TestResult {
    // The usage frame never comes.
    let steps = vec![content(""), finish(), Step::Hang];
    let protection = ProtectionConfig {
        stream_keep_alive: Duration::from_millis(20),
        ..ProtectionConfig::default()
    };
    let gateway = start(script(steps), protection).await?;
    let route = "/v1/chat/completions";
    gateway
        .read(route, &request(route, &json!({})), Some("\"stop\""))
        .await?;
    until("the read after the close", || async { gateway.reading() }).await?;
    assert_eq!(gateway.recorder.pending(), 0);

    end_streams();
    tokio::time::timeout(Duration::from_secs(5), gateway.recorder.records_closed()).await?;
    let event = gateway.event(Outcome::Cancelled).await?;
    assert_eq!(event.input_tokens, None);
    Ok(())
}
