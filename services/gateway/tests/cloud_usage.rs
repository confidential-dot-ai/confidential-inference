//! Usage reports to a local HTTPS Confidential Cloud, from the usage recorder.
use std::{
    collections::BTreeMap,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicU16, Ordering},
    },
};

use axum::{Json, Router, http::StatusCode, response::IntoResponse, routing::post};
use confidential_gateway::{
    cloud_usage::{CloudUsage, PUBLIC_KEY_PATH, ReporterKey, USAGE_PATH, public_key_routes},
    metrics::{GatewayMetrics, MetricsSource},
    usage::{Model, Observation, Outcome, Recorder},
};
use serde_json::{Value, json};

#[derive(Default)]
struct Cloud {
    status: AtomicU16,
    refuse: AtomicBool,
    /// 1: a body that is not JSON; 2: a body over the answer cap; 3: JSON
    /// with no `refused`; 4: an empty 200.
    odd: AtomicU16,
    reports: Mutex<Vec<Value>>,
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn the_recorder_reports_to_cloud_and_keeps_events_until_it_answers()
-> Result<(), Box<dyn std::error::Error>> {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let certified = rcgen::generate_simple_self_signed(vec!["usage.test".to_owned()])?;
    let tls = axum_server::tls_rustls::RustlsConfig::from_pem(
        certified.cert.pem().into_bytes(),
        certified.signing_key.serialize_pem().into_bytes(),
    )
    .await?;
    let cloud = Arc::new(Cloud::default());
    cloud.status.store(401, Ordering::SeqCst);
    let state = cloud.clone();
    let app = Router::new().route(
        USAGE_PATH,
        post(move |Json(report): Json<Value>| async move {
            let status = state.status.load(Ordering::SeqCst);
            state
                .reports
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .push(report.clone());
            match state.odd.load(Ordering::SeqCst) {
                1 => return (StatusCode::OK, "not json").into_response(),
                3 => return (StatusCode::OK, "{}").into_response(),
                4 => return StatusCode::OK.into_response(),
                2 => return (StatusCode::OK, " ".repeat(300 * 1024)).into_response(),
                _ => {}
            }
            let refused = if state.refuse.load(Ordering::SeqCst) {
                json!({"refused": [{"id": report["requests"][0]["id"], "reason": "unknown_key"}]})
            } else {
                json!({"refused": []})
            };
            (
                StatusCode::from_u16(status).unwrap_or(StatusCode::OK),
                Json(refused),
            )
                .into_response()
        }),
    );
    let listener = std::net::TcpListener::bind("127.0.0.1:0")?;
    let port = listener.local_addr()?.port();
    tokio::spawn(axum_server::from_tcp_rustls(listener, tls).serve(app.into_make_service()));

    let key = ReporterKey::from_secret(&[7; 32])?;
    let metrics = Arc::new(GatewayMetrics::new("staging"));
    let sink = CloudUsage::new(
        &format!("https://usage.test:{port}"),
        "us-southwest-1",
        &key,
        metrics.clone(),
        Some(&certified.cert.pem()),
        Some("127.0.0.1".parse()?),
    )?;
    let model = Model {
        served_model: "model-a".into(),
        served_models: Vec::new(),
        model_revision: "revision-1".into(),
    };
    let recorder = Recorder::new(
        "gateway-0",
        BTreeMap::from([("model-a".into(), model)]),
        16,
        metrics.clone(),
    );
    let serve = || -> Result<(), &'static str> {
        let mut served = recorder.reserve("ik-live", "model-a").ok_or("no usage")?;
        served.observation = Observation {
            input: Some(100),
            output: Some(7),
            cached: Some(40),
            reasoning: None,
            final_usage: true,
            model_mismatch: false,
        };
        served.finish(Outcome::Completed);
        Ok(())
    };
    serve()?;
    // No tokens: Cloud would refuse it, so it is not sent.
    drop(recorder.reserve("ik-live", "model-a").ok_or("no usage")?);

    // Not bound yet: 401 keeps the events.
    assert_eq!(recorder.send_pending(&sink).await, Err("unauthorized"));
    assert_eq!(recorder.pending(), 2);
    cloud.status.store(200, Ordering::SeqCst);
    assert_eq!(recorder.send_pending(&sink).await, Ok(()));
    assert_eq!(recorder.pending(), 0);

    // A refused batch is halved; a refused single event is dropped.
    serve()?;
    serve()?;
    cloud.status.store(422, Ordering::SeqCst);
    assert_eq!(recorder.send_pending(&sink).await, Ok(()));
    assert_eq!(recorder.pending(), 0);
    // A 200 that refuses some requests acknowledges the batch.
    serve()?;
    cloud.status.store(200, Ordering::SeqCst);
    cloud.refuse.store(true, Ordering::SeqCst);
    assert_eq!(recorder.send_pending(&sink).await, Ok(()));
    assert_eq!(recorder.pending(), 0);
    assert!(metrics.render_prometheus().lines().any(|line| {
        line.starts_with("gateway_usage_events_rejected_total")
            && line.contains("status=\"200\"")
            && line.ends_with(" 1")
    }));
    // Any 2xx delivers, with or without a body.
    serve()?;
    cloud.refuse.store(false, Ordering::SeqCst);
    cloud.status.store(204, Ordering::SeqCst);
    assert_eq!(recorder.send_pending(&sink).await, Ok(()));
    assert_eq!(recorder.pending(), 0);

    let reports = cloud
        .reports
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .clone();
    assert_eq!(
        reports.len(),
        7,
        "401, 200, 422 of 2, 422 of 1 twice, 200, 204"
    );
    let sizes: Vec<_> = reports
        .iter()
        .map(|report| report["requests"].as_array().map_or(0, Vec::len))
        .collect();
    assert_eq!(
        sizes,
        [1, 1, 2, 1, 1, 1, 1],
        "the zero-token event is never sent"
    );
    // The halved retries carry the two events of the refused pair, in order.
    let id = |report: &Value| report["requests"][0]["id"].clone();
    assert_eq!(
        [id(&reports[3]), id(&reports[4])],
        [
            reports[2]["requests"][0]["id"].clone(),
            reports[2]["requests"][1]["id"].clone()
        ]
    );
    let requests = reports[1]["requests"].as_array().ok_or("no requests")?;
    assert_eq!(requests.len(), 1);
    let request = &requests[0];
    assert_eq!(request["key"], "ik-live");
    assert_eq!(request["model"], "model-a");
    assert_eq!(request["location"], "us-southwest-1");
    assert_eq!(
        (
            &request["inputTokens"],
            &request["cachedInputTokens"],
            &request["outputTokens"]
        ),
        (&json!(60), &json!(40), &json!(7))
    );
    assert!(
        request["startedAt"]
            .as_str()
            .is_some_and(|at| at.ends_with('Z'))
    );
    // A 2xx delivers even when its answer cannot be read.
    cloud.refuse.store(false, Ordering::SeqCst);
    cloud.status.store(200, Ordering::SeqCst);
    for odd in [1, 2, 3, 4] {
        cloud.odd.store(odd, Ordering::SeqCst);
        serve()?;
        assert_eq!(
            recorder.send_pending(&sink).await,
            Ok(()),
            "odd answer {odd}"
        );
        assert_eq!(recorder.pending(), 0);
    }
    assert!(metrics.render_prometheus().lines().any(|line| {
        line.starts_with("gateway_usage_send_failed_total")
            && line.contains("unreadable_answer")
            && line.ends_with(" 4")
    }));
    Ok(())
}

#[tokio::test]
async fn every_replica_serves_the_reporter_public_key_without_a_credential()
-> Result<(), Box<dyn std::error::Error>> {
    use tower::ServiceExt;
    let key = ReporterKey::from_secret(&[7; 32])?;
    for replica in [&[7_u8; 32], &[7_u8; 32]] {
        let routes = public_key_routes(&ReporterKey::from_secret(replica)?);
        let response = routes
            .oneshot(axum::http::Request::get(PUBLIC_KEY_PATH).body(axum::body::Body::empty())?)
            .await?;
        assert_eq!(response.status(), StatusCode::OK);
        let body = axum::body::to_bytes(response.into_body(), 4_096).await?;
        assert_eq!(std::str::from_utf8(&body)?, key.public_key_pem);
        assert!(key.public_key_pem.starts_with("-----BEGIN PUBLIC KEY-----"));
    }
    Ok(())
}

/// The public key that `docs/runbooks/cloud-key-source.md` derives from a
/// secret of 32 bytes of 0x07: the documented derivation stays the gateway's.
#[test]
fn the_documented_derivation_gives_the_reporter_public_key() -> Result<(), String> {
    let key = ReporterKey::from_secret(&[7; 32])?;
    assert_eq!(
        key.public_key_pem.trim_end(),
        "-----BEGIN PUBLIC KEY-----\nMCowBQYDK2VwAyEA7WbmhgeKjSU9/2x8Wl5BTiPC+lPlADUvttlx9nJIaeA=\n-----END PUBLIC KEY-----"
    );
    Ok(())
}

#[tokio::test]
async fn an_unreachable_cloud_keeps_the_events() -> Result<(), Box<dyn std::error::Error>> {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let closed = std::net::TcpListener::bind("127.0.0.1:0")?;
    let port = closed.local_addr()?.port();
    drop(closed);
    let key = ReporterKey::from_secret(&[7; 32])?;
    let metrics = Arc::new(GatewayMetrics::new("staging"));
    let sink = CloudUsage::new(
        &format!("https://usage.test:{port}"),
        "us-southwest-1",
        &key,
        metrics.clone(),
        None,
        Some("127.0.0.1".parse()?),
    )?;
    let model = Model {
        served_model: "model-a".into(),
        served_models: Vec::new(),
        model_revision: "revision-1".into(),
    };
    let recorder = Recorder::new(
        "gateway-0",
        BTreeMap::from([("model-a".into(), model)]),
        16,
        metrics.clone(),
    );
    let mut served = recorder.reserve("ik-live", "model-a").ok_or("no usage")?;
    served.observation = Observation {
        input: Some(10),
        output: Some(1),
        cached: None,
        reasoning: None,
        final_usage: true,
        model_mismatch: false,
    };
    served.finish(Outcome::Completed);
    drop(served);
    assert_eq!(recorder.send_pending(&sink).await, Err("unreachable"));
    assert_eq!(recorder.pending(), 1);
    assert!(metrics.render_prometheus().lines().any(|line| {
        line.starts_with("gateway_usage_send_failed_total") && line.contains("unreachable")
    }));
    Ok(())
}
