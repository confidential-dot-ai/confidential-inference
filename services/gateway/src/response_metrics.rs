//! Metrics consume decoded values and the same bounded numeric observations
//! as usage accounting. This module never reads or retains response bytes.
use crate::{metrics::GatewayMetrics, usage::Observation};
use serde_json::Value;
use std::time::Instant;

pub(crate) struct ResponseMetrics {
    usage: Observation,
    first_output_at: Option<Instant>,
    last_output_at: Option<Instant>,
    ttft_seconds: Option<f64>,
}

impl ResponseMetrics {
    pub(crate) fn new() -> Self {
        Self {
            usage: Observation::default(),
            first_output_at: None,
            last_output_at: None,
            ttft_seconds: None,
        }
    }
    pub(crate) fn observe(
        &mut self,
        value: &Value,
        usage: Observation,
        metrics: &GatewayMetrics,
        model: &str,
        key_id: &str,
        started: Instant,
    ) {
        // Counts are cumulative. Replace them and publish once on stream end.
        // Counts from an unapproved model are not published under the
        // approved model's label.
        self.usage = if usage.model_mismatch {
            Observation::default()
        } else {
            usage
        };
        record_finish_reasons(metrics, model, value);
        if has_output_delta(value) {
            let now = Instant::now();
            if let Some(previous) = self.last_output_at.replace(now) {
                metrics.observe_time_per_output_token(
                    model,
                    key_id,
                    now.duration_since(previous).as_secs_f64(),
                );
            } else {
                self.first_output_at = Some(now);
                let seconds = started.elapsed().as_secs_f64();
                self.ttft_seconds = Some(seconds);
                metrics.observe_time_to_first_token(model, key_id, seconds);
            }
        }
    }
    pub(crate) fn finish(&self, metrics: &GatewayMetrics, model: &str, key_id: &str) {
        for (kind, count) in [("input", self.usage.input), ("output", self.usage.output)] {
            if let Some(count) = count {
                metrics.add_token_usage(model, key_id, kind, count);
            }
        }
        if let Some(count) = self.usage.cached {
            metrics.add_cache_read_input_tokens(model, key_id, count);
        }
        if let (Some(ttft), Some(cached)) = (self.ttft_seconds, self.usage.cached) {
            metrics.observe_cache_classified_time_to_first_token(model, key_id, cached > 0, ttft);
        }
        if let (Some(tokens), Some(first), Some(last)) =
            (self.usage.output, self.first_output_at, self.last_output_at)
        {
            let seconds = last.duration_since(first).as_secs_f64();
            if tokens > 1 && seconds > 0.0 {
                let generated = u32::try_from(tokens - 1).map_or(f64::from(u32::MAX), f64::from);
                metrics.observe_tokens_per_second(model, key_id, generated / seconds);
            }
        }
    }
}

fn record_finish_reasons(metrics: &GatewayMetrics, model: &str, value: &Value) {
    let Some(choices) = value.get("choices").and_then(Value::as_array) else {
        return;
    };
    for choice in choices {
        if let Some(reason) = choice.get("finish_reason").and_then(Value::as_str) {
            metrics.record_finish_reason(model, reason);
        }
    }
}

fn nonempty(value: &Value, field: &str) -> bool {
    value
        .get(field)
        .and_then(Value::as_str)
        .is_some_and(|s| !s.is_empty())
}

fn has_output_delta(value: &Value) -> bool {
    value
        .get("choices")
        .and_then(Value::as_array)
        .is_some_and(|choices| {
            choices.iter().any(|choice| {
                let delta = &choice["delta"];
                nonempty(delta, "content")
                    || nonempty(delta, "reasoning_content")
                    || delta
                        .get("tool_calls")
                        .and_then(Value::as_array)
                        .is_some_and(|calls| {
                            // IDs and indices are framing. Count generated names and
                            // argument fragments once per chunk, even for parallel calls.
                            calls.iter().any(|call| {
                                let function = &call["function"];
                                nonempty(function, "name") || nonempty(function, "arguments")
                            })
                        })
            })
        })
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use crate::{metrics::MetricsSource, model_response::ModelResponse};
    use serde_json::json;

    fn sample(text: &str, name: &str, label: &str) -> u64 {
        text.lines()
            .find(|line| line.starts_with(name) && line.contains(label))
            .unwrap()
            .rsplit_once(' ')
            .unwrap()
            .1
            .parse()
            .unwrap()
    }

    #[test]
    fn shared_decode_preserves_split_utf8_and_counts_cumulative_usage_once() {
        let metrics = GatewayMetrics::new("test");
        let mut facts = ResponseMetrics::new();
        let mut response = ModelResponse::new("public".into(), true);
        let input = concat!(
            "data: {\"model\":\"backend\",\"choices\":[{\"delta\":{\"content\":\"日\"}}],\"usage\":{\"prompt_tokens\":10,\"completion_tokens\":1}}\r\n\r\n",
            "data: {\"model\":\"backend\",\"choices\":[{\"delta\":{\"content\":\"private\"},\"finish_reason\":\"stop\"}],\"usage\":{\"prompt_tokens\":10,\"completion_tokens\":2}}\n\n",
            "data: {\"model\":\"backend\",\"choices\":[],\"usage\":{\"prompt_tokens\":10,\"completion_tokens\":2,\"prompt_tokens_details\":{\"cached_tokens\":4}}}\n\n",
            "data: [DONE]\n\n"
        );
        let started = Instant::now();
        let mut observe =
            |v: &Value, usage| facts.observe(v, usage, &metrics, "public", "key", started);
        for byte in input.as_bytes() {
            response.push_observed(&[*byte], &mut observe).unwrap();
        }
        response.finish_observed(&mut observe).unwrap();
        facts.finish(&metrics, "public", "key");
        let text = metrics.render_prometheus();
        let key_label = format!("key_id=\"{}\"", metrics.key_pseudonym("key"));
        assert!(!text.contains("key_id=\"key\""));
        assert_eq!(
            sample(&text, "gen_ai_client_token_usage{", "type=\"input\""),
            10
        );
        assert_eq!(
            sample(&text, "gen_ai_client_token_usage{", "type=\"output\""),
            2
        );
        assert_eq!(
            sample(&text, "gateway_input_tokens_per_request_count{", &key_label),
            1
        );
        assert_eq!(
            sample(
                &text,
                "gen_ai_server_time_to_first_token_count{",
                &key_label
            ),
            1
        );
        assert_eq!(
            sample(&text, "gen_ai_usage_cache_read_input_tokens{", &key_label),
            4
        );
        assert!(!text.contains("private"));
    }

    #[test]
    fn model_identity_and_numeric_bounds_are_shared_with_metrics() {
        for (model, usage) in [
            (
                "approved",
                json!({"prompt_tokens":-1,"completion_tokens":9_007_199_254_740_992_u64}),
            ),
            ("wrong", json!({"prompt_tokens":10,"completion_tokens":2})),
        ] {
            let metrics = GatewayMetrics::new("test");
            let mut facts = ResponseMetrics::new();
            let mut response =
                ModelResponse::new("public".into(), false).expected_model(Some("approved".into()));
            let body = json!({"model":model,"choices":[],"usage":usage}).to_string();
            response.push(body.as_bytes()).unwrap();
            response
                .finish_observed(&mut |v, observation| {
                    facts.observe(v, observation, &metrics, "public", "key", Instant::now());
                })
                .unwrap();
            facts.finish(&metrics, "public", "key");
            assert!(
                !metrics
                    .render_prometheus()
                    .contains("gen_ai_client_token_usage{")
            );
        }
    }

    #[test]
    fn large_json_responses_keep_their_numeric_metrics() {
        let metrics = GatewayMetrics::new("test");
        let mut facts = ResponseMetrics::new();
        let mut response = ModelResponse::new("public".into(), false);
        let body = json!({"model":"backend","choices":[{"message":{"content":"x".repeat(1_100_000)},"finish_reason":"stop"}],"usage":{"prompt_tokens":10,"completion_tokens":2,"prompt_tokens_details":null}}).to_string();
        for chunk in body.as_bytes().chunks(4096) {
            response.push(chunk).unwrap();
        }
        response
            .finish_observed(&mut |v, observation| {
                facts.observe(v, observation, &metrics, "public", "key", Instant::now());
            })
            .unwrap();
        facts.finish(&metrics, "public", "key");
        let text = metrics.render_prometheus();
        let key_label = format!("key_id=\"{}\"", metrics.key_pseudonym("key"));
        assert_eq!(
            sample(&text, "gen_ai_client_token_usage{", "type=\"input\""),
            10
        );
        assert_eq!(
            sample(&text, "gen_ai_usage_cache_read_input_tokens{", &key_label),
            0
        );
    }

    #[test]
    fn tool_only_stream_times_generated_deltas_once_per_chunk() {
        let metrics = GatewayMetrics::new("test");
        let mut facts = ResponseMetrics::new();
        let started = Instant::now();
        for calls in [
            json!([{"index":0,"id":"private_id","function":{"arguments":""}}]),
            json!([{"index":0,"function":{"name":"private_tool"}}]),
            json!([{"index":0,"function":{"arguments":"{"}},
                {"index":1,"function":{"name":"parallel"}}]),
            json!([{"index":0,"function":{"arguments":"}"}}]),
        ] {
            let frame = json!({"choices":[{"delta":{"tool_calls":calls}}]});
            facts.observe(
                &frame,
                Observation::default(),
                &metrics,
                "public",
                "key",
                started,
            );
        }
        let text = metrics.render_prometheus();
        let key_label = format!("key_id=\"{}\"", metrics.key_pseudonym("key"));
        for (metric, count) in [
            ("gen_ai_server_time_to_first_token_count{", 1),
            ("gen_ai_server_time_per_output_token_count{", 2),
        ] {
            assert_eq!(sample(&text, metric, &key_label), count);
        }
        assert!(!text.contains("private"));
    }

    #[test]
    fn reasoning_only_deltas_record_ttft_and_reasoning_tokens() {
        let metrics = GatewayMetrics::new("test");
        let mut facts = ResponseMetrics::new();
        let mut response = ModelResponse::new("public".into(), true);
        let input = concat!(
            "data: {\"model\":\"backend\",\"choices\":[{\"delta\":{\"reasoning_content\":\"step 1\"}}]}\n\n",
            "data: {\"model\":\"backend\",\"choices\":[{\"delta\":{\"reasoning_content\":\" step 2\"},\"finish_reason\":\"length\"}]}\n\n",
            "data: {\"model\":\"backend\",\"choices\":[],\"usage\":{\"prompt_tokens\":10,\"completion_tokens\":4,\"completion_tokens_details\":{\"reasoning_tokens\":4}}}\n\n",
            "data: [DONE]\n\n"
        );
        let started = Instant::now();
        let mut observe =
            |v: &Value, usage| facts.observe(v, usage, &metrics, "public", "key", started);
        response
            .push_observed(input.as_bytes(), &mut observe)
            .unwrap();
        response.finish_observed(&mut observe).unwrap();
        facts.finish(&metrics, "public", "key");
        assert_eq!(response.observation().reasoning, Some(4));
        let text = metrics.render_prometheus();
        let key_label = format!("key_id=\"{}\"", metrics.key_pseudonym("key"));
        assert_eq!(
            sample(
                &text,
                "gen_ai_server_time_to_first_token_count{",
                &key_label
            ),
            1
        );
    }
}
