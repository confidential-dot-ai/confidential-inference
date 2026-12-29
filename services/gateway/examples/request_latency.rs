//! CPU time for memory accounting, JSON decoding, routing and JSON encoding.
//! Run with `cargo run --release -p confidential-gateway --example request_latency`.
//! Synthetic single-turn requests exclude networking, queuing and inference.

use confidential_gateway::{request_body::shape, routing_key::RoutingPepper};
use serde_json::{Value, json};
use std::{hint::black_box, time::Instant};

fn main() -> anyhow::Result<()> {
    let pepper = RoutingPepper::new(b"test pepper");
    for (name, unit, count, repetitions) in [
        ("short", "hello ", 32, 5000),
        ("text", "some words here ", 65_536, 24),
        ("code", "let x = \"test\";\n", 65_536, 24),
        ("long", "a", 8_388_608, 5),
    ] {
        let bytes = serde_json::to_vec(&json!({
            "model":"m", "messages":[{"role":"user","content":unit.repeat(count)}]
        }))?;
        let mut samples = Vec::new();
        for _ in 0..7 {
            let start = Instant::now();
            for _ in 0..repetitions {
                black_box(shape(black_box(&bytes)));
                let payload: Value = serde_json::from_slice(&bytes)?;
                let keys = pepper.routing_keys(black_box("bearer"));
                black_box(keys.derive("key", "/v1/chat/completions", &payload));
                let mut out = Vec::with_capacity(bytes.len() + 256);
                serde_json::to_writer(&mut out, &payload)?;
                black_box(out);
            }
            samples.push(start.elapsed() / repetitions);
        }
        samples.sort_unstable();
        println!("{name} {} bytes, median {:?}", bytes.len(), samples[3]);
    }
    Ok(())
}
