//! Keep internal model aliases out of public completion responses.
use crate::usage::Observation;
use serde_json::Value;
use std::{collections::BTreeMap, io};

pub(crate) const MAXIMUM_PENDING_BYTES: usize = 16 * 1024 * 1024;

const MAXIMUM_TOKENS: u64 = 9_007_199_254_740_991;

/// Bounds the per-choice usage a stream keeps: the choice index comes from
/// the upstream.
const MAXIMUM_CHOICES: usize = 4096;

/// What a client gets in place of a per-chunk `usage` object that the
/// gateway asked for and the client did not.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) enum IntermediateUsage {
    /// The client asked for it too: pass it on.
    #[default]
    Pass,
    /// A chat completion chunk without the option has no `usage` member,
    /// except one whose delta has `"role": null`: it has `"usage": null`.
    Remove,
    /// A text completion chunk without the option has `"usage": null`.
    Null,
}

/// An error object the upstream sent inside a stream, such as a prompt over
/// the context length found after the stream began. The client gets the
/// API's own fixed error event; the upstream text never passes.
#[derive(Debug)]
pub(crate) struct UpstreamErrorEvent {
    /// The upstream status was 4xx other than 429: the request, not the
    /// service, failed.
    pub(crate) client_error: bool,
    /// The upstream status was 429: a retryable rate-limit refusal, which
    /// becomes an in-stream rate-limit error rather than a server error.
    pub(crate) rate_limited: bool,
}

impl std::fmt::Display for UpstreamErrorEvent {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("upstream error event")
    }
}

impl std::error::Error for UpstreamErrorEvent {}

pub(crate) fn upstream_error_event(error: &io::Error) -> Option<&UpstreamErrorEvent> {
    error.get_ref()?.downcast_ref()
}

/// Serialize a borrowed delta straight into the chunk being sent.
pub(crate) fn write_event(
    out: &mut Vec<u8>,
    kind: &'static str,
    payload: &impl serde::Serialize,
) -> io::Result<()> {
    out.reserve(256);
    out.extend_from_slice(b"event: ");
    out.extend_from_slice(kind.as_bytes());
    out.extend_from_slice(b"\ndata: ");
    serde_json::to_writer(&mut *out, payload).map_err(io::Error::other)?;
    out.extend_from_slice(b"\n\n");
    Ok(())
}

/// Output consumes parsed values. It does not read or parse response bytes.
pub(crate) trait Output {
    fn value(
        &mut self,
        value: Value,
        usage: Observation,
        streaming: bool,
        ending: &[u8],
    ) -> io::Result<Vec<u8>>;
    fn raw(&mut self, bytes: &[u8]) -> io::Result<Vec<u8>> {
        Ok(bytes.to_vec())
    }
    fn done(&mut self, bytes: &[u8]) -> io::Result<Vec<u8>> {
        self.raw(bytes)
    }
    fn finish(&mut self) -> io::Result<Vec<u8>> {
        Ok(Vec::new())
    }
    fn failure(&mut self, error: io::Error) -> io::Result<Vec<u8>> {
        Err(error)
    }
}

#[derive(Default)]
pub(crate) struct OpenAiOutput {
    exclude_reasoning: bool,
    streaming: bool,
}

impl OpenAiOutput {
    pub(crate) fn new(exclude_reasoning: bool, streaming: bool) -> Self {
        Self {
            exclude_reasoning,
            streaming,
        }
    }
}

fn strip_reasoning_fields(value: &mut Value) {
    let Some(choices) = value.get_mut("choices").and_then(Value::as_array_mut) else {
        return;
    };
    for choice in choices {
        for container in ["message", "delta"] {
            if let Some(object) = choice.get_mut(container).and_then(Value::as_object_mut) {
                object.remove("reasoning_content");
                object.remove("reasoning");
            }
        }
    }
}

impl Output for OpenAiOutput {
    fn value(
        &mut self,
        mut value: Value,
        _usage: Observation,
        streaming: bool,
        ending: &[u8],
    ) -> io::Result<Vec<u8>> {
        if self.exclude_reasoning {
            strip_reasoning_fields(&mut value);
        }
        // Leave room for a typical delta and its event separator.
        let mut output = Vec::with_capacity(256);
        if streaming {
            output.extend_from_slice(b"data: ");
        }
        serde_json::to_writer(&mut output, &value).map_err(io::Error::other)?;
        output.extend_from_slice(ending);
        Ok(output)
    }

    // A stream ends with an error event and a clean end of the body, so a
    // client sees an upstream failure, not a dropped connection.
    fn failure(&mut self, error: io::Error) -> io::Result<Vec<u8>> {
        if !self.streaming {
            return Err(error);
        }
        let incomplete = "The inference response failed before it was complete.";
        let (message, code, kind) = if error.kind() == io::ErrorKind::PermissionDenied {
            (
                "The API key is no longer active.",
                "invalid_api_key",
                "authentication_error",
            )
        } else if error.kind() == io::ErrorKind::TimedOut {
            (incomplete, "upstream_timeout", "server_error")
        } else if upstream_error_event(&error).is_some_and(|event| event.rate_limited) {
            (
                "The service is busy. Wait, then retry the request.",
                "rate_limited",
                "rate_limit_error",
            )
        } else if upstream_error_event(&error).is_some_and(|event| event.client_error) {
            (incomplete, "invalid_request", "invalid_request_error")
        } else {
            (incomplete, "upstream_error", "server_error")
        };
        let event = serde_json::json!({"error": {
            "message": message,
            "type": kind,
            "code": code,
        }});
        Ok(format!("data: {event}\n\n").into_bytes())
    }
}

// The cache counts (`prompt_tokens_details.cached_tokens`) pass through:
// every inference request carries the key's cache salt (`crate::proxy_inference`),
// so a cache hit can only come from the same key's earlier requests.
fn rewrite_value(value: &mut Value, model: &str) {
    if let Some(name) = value.get_mut("model") {
        if let Value::String(name) = name {
            model.clone_into(name);
        } else {
            *name = Value::String(model.to_owned());
        }
    }
}

// These flags describe independent wire-format and accounting state.
#[allow(clippy::struct_excessive_bools)]
pub(crate) struct ModelResponse<W = OpenAiOutput> {
    output: W,
    model: String,
    event_stream: bool,
    pending: Vec<u8>,
    observation: Observation,
    hide_final_usage: bool,
    intermediate_usage: IntermediateUsage,
    /// The latest per-chunk usage of each choice index, until the final
    /// aggregate arrives.
    choices: ChoiceSum,
    /// A choice past `MAXIMUM_CHOICES` reported usage that the observation
    /// leaves out, until the final aggregate arrives.
    untracked_choices: bool,
    /// The request's `n`: choices `i * n .. (i + 1) * n` share prompt `i`.
    choices_per_prompt: u64,
    /// The choices of the request: `n` for each prompt.
    expected_choices: u64,
    /// A choice reported its `finish_reason`.
    choice_finished: bool,
    stream_done: bool,
    expected_model: Option<String>,
    model_mismatch: bool,
}

impl ModelResponse<OpenAiOutput> {
    pub(crate) fn new(model: String, event_stream: bool) -> Self {
        Self {
            output: OpenAiOutput::default(),
            model,
            event_stream,
            pending: Vec::new(),
            observation: Observation::default(),
            hide_final_usage: false,
            intermediate_usage: IntermediateUsage::Pass,
            choices: ChoiceSum::default(),
            untracked_choices: false,
            choices_per_prompt: 1,
            expected_choices: 1,
            choice_finished: false,
            stream_done: false,
            expected_model: None,
            model_mismatch: false,
        }
    }
}

impl<W: Output> ModelResponse<W> {
    pub(crate) fn with_output<T: Output>(self, output: T) -> ModelResponse<T> {
        let Self {
            model,
            event_stream,
            pending,
            observation,
            hide_final_usage,
            intermediate_usage,
            choices,
            untracked_choices,
            choices_per_prompt,
            expected_choices,
            choice_finished,
            stream_done,
            expected_model,
            model_mismatch,
            ..
        } = self;
        ModelResponse {
            output,
            model,
            event_stream,
            pending,
            observation,
            hide_final_usage,
            intermediate_usage,
            choices,
            untracked_choices,
            choices_per_prompt,
            expected_choices,
            choice_finished,
            stream_done,
            expected_model,
            model_mismatch,
        }
    }

    pub(crate) fn failure(&mut self, error: io::Error) -> io::Result<Vec<u8>> {
        self.output.failure(error)
    }

    pub(crate) fn hide_final_usage(mut self, hide: bool) -> Self {
        self.hide_final_usage = hide;
        self
    }

    pub(crate) fn intermediate_usage(mut self, usage: IntermediateUsage) -> Self {
        self.intermediate_usage = usage;
        self
    }

    pub(crate) fn choices_per_prompt(mut self, n: u64) -> Self {
        self.choices_per_prompt = n.max(1);
        self
    }

    pub(crate) fn expected_choices(mut self, choices: u64) -> Self {
        self.expected_choices = choices.max(1);
        self
    }

    pub(crate) fn observation(&self) -> Observation {
        self.observation
    }
    pub(crate) fn expected_model(mut self, model: Option<String>) -> Self {
        self.expected_model = model;
        self
    }
    pub(crate) fn stream_done(&self) -> bool {
        self.stream_done
    }
    pub(crate) fn choice_finished(&self) -> bool {
        self.choice_finished
    }
    /// The observation counts every choice: the final aggregate, or the
    /// per-chunk usage of each expected choice.
    pub(crate) fn usage_complete(&self) -> bool {
        self.observation.final_usage
            || (!self.untracked_choices
                && self.choices.choices.len() as u64 >= self.expected_choices)
    }

    fn observe(&mut self, value: &Value, final_usage: bool) {
        if self.expected_model.as_ref().is_some_and(|expected| {
            value.get("model").and_then(Value::as_str) != Some(expected.as_str())
        }) {
            if !self.model_mismatch {
                tracing::warn!("usage model identity did not match its approved binding");
            }
            self.model_mismatch = true;
        }
        self.observation.model_mismatch = self.model_mismatch;
        let Some(usage) = value.get("usage").filter(|v| v.is_object()) else {
            return;
        };
        if final_usage {
            self.choices.clear();
            self.untracked_choices = false;
            self.observation = Observation {
                final_usage: true,
                model_mismatch: self.model_mismatch,
                ..counts(usage)
            };
        } else if !self.observation.final_usage {
            // Per-chunk usage counts one choice. Sum the latest of each so a
            // stream cut before the final aggregate is not undercounted.
            let index = value["choices"][0]["index"].as_u64().unwrap_or(0);
            if !self
                .choices
                .update(index / self.choices_per_prompt, index, counts(usage))
            {
                self.untracked_choices = true;
            }
            self.observation = Observation {
                model_mismatch: self.model_mismatch,
                ..self.choices.observation()
            };
        }
        let observation = &mut self.observation;
        if observation.input.is_none() || observation.cached > observation.input {
            observation.cached = None;
        }
        if observation.output.is_none() || observation.reasoning > observation.output {
            observation.reasoning = None;
        }
    }

    #[cfg(test)]
    pub(crate) fn push(&mut self, bytes: &[u8]) -> io::Result<Vec<u8>> {
        self.push_observed(bytes, &mut |_, _| {})
    }

    pub(crate) fn push_observed(
        &mut self,
        bytes: &[u8],
        observe: &mut impl FnMut(&Value, Observation),
    ) -> io::Result<Vec<u8>> {
        let mut output = Vec::new();
        if self.event_stream {
            // Process lines as they arrive, including split UTF-8 and CRLF.
            let mut start = 0;
            for end in memchr::memchr_iter(b'\n', bytes) {
                let segment = &bytes[start..=end];
                start = end + 1;
                // Borrow intact lines from the upstream chunk. Only a line
                // spanning chunks needs a separate assembly buffer.
                let rendered = if self.pending.is_empty() {
                    Self::check_size(segment.len())?;
                    self.line(segment, observe)?
                } else {
                    self.append(segment)?;
                    let mut line = std::mem::take(&mut self.pending);
                    let rendered = self.line(&line, observe)?;
                    line.clear();
                    self.pending = line;
                    rendered
                };
                if output.is_empty() {
                    output = rendered;
                } else {
                    output.extend(rendered);
                }
            }
            if start < bytes.len() {
                self.append(&bytes[start..])?;
            }
        } else {
            self.append(bytes)?;
        }
        Ok(output)
    }

    fn check_size(size: usize) -> io::Result<()> {
        if size > MAXIMUM_PENDING_BYTES {
            return Err(io::Error::other(
                "upstream completion exceeds response limit",
            ));
        }
        Ok(())
    }

    fn append(&mut self, bytes: &[u8]) -> io::Result<()> {
        Self::check_size(self.pending.len().saturating_add(bytes.len()))?;
        self.pending.extend_from_slice(bytes);
        Ok(())
    }

    fn line(
        &mut self,
        line: &[u8],
        observe: &mut impl FnMut(&Value, Observation),
    ) -> io::Result<Vec<u8>> {
        let Some(data) = line.strip_prefix(b"data:") else {
            return self.output.raw(line);
        };
        let data = data.strip_prefix(b" ").unwrap_or(data);
        let payload = data.strip_suffix(b"\n").unwrap_or(data);
        let payload = payload.strip_suffix(b"\r").unwrap_or(payload);
        if payload == b"[DONE]" {
            let output = self.output.done(line)?;
            self.stream_done = true;
            return Ok(output);
        }
        if payload.is_empty() {
            return self.output.raw(line);
        }
        let mut value: Value = serde_json::from_slice(payload)
            .map_err(|_| io::Error::other("invalid upstream completion JSON"))?;
        if value.get("choices").is_none() && value.get("error").is_some_and(Value::is_object) {
            let code = value["error"]["code"].as_u64();
            let rate_limited = code == Some(429);
            let client_error = code.is_some_and(|code| (400..500).contains(&code) && code != 429);
            return Err(io::Error::other(UpstreamErrorEvent {
                client_error,
                rate_limited,
            }));
        }
        let final_usage = value
            .get("choices")
            .and_then(Value::as_array)
            .is_some_and(Vec::is_empty)
            && value.get("usage").is_some_and(Value::is_object);
        self.observe(&value, final_usage);
        observe(&value, self.observation);
        self.choice_finished |= value["choices"]
            .as_array()
            .is_some_and(|choices| choices.iter().any(|c| c["finish_reason"].is_string()));
        if final_usage && self.hide_final_usage {
            return Ok(Vec::new());
        }
        if !final_usage && value.get("usage").is_some_and(Value::is_object) {
            let null = match self.intermediate_usage {
                IntermediateUsage::Pass => None,
                IntermediateUsage::Remove => Some(
                    value["choices"][0]["delta"]
                        .get("role")
                        .is_some_and(Value::is_null),
                ),
                IntermediateUsage::Null => Some(true),
            };
            if let (Some(null), Some(object)) = (null, value.as_object_mut()) {
                if null {
                    object.insert("usage".to_owned(), Value::Null);
                } else {
                    object.remove("usage");
                }
            }
        }
        rewrite_value(&mut value, &self.model);
        let ending: &[u8] = if line.ends_with(b"\r\n") {
            b"\r\n"
        } else if line.ends_with(b"\n") {
            b"\n"
        } else {
            b""
        };
        self.output.value(value, self.observation, true, ending)
    }

    #[cfg(test)]
    pub(crate) fn finish(&mut self) -> io::Result<Vec<u8>> {
        self.finish_observed(&mut |_, _| {})
    }

    pub(crate) fn finish_observed(
        &mut self,
        observe: &mut impl FnMut(&Value, Observation),
    ) -> io::Result<Vec<u8>> {
        let mut output = if self.event_stream {
            // Consume the final pending line only once.
            let line = std::mem::take(&mut self.pending);
            let result = self.line(&line, observe)?;
            // A stream that ends before `[DONE]` was cut upstream; the
            // caller turns this into the API's error event.
            if !self.stream_done {
                return Err(io::Error::other("upstream stream ended early"));
            }
            result
        } else {
            let mut value: Value = serde_json::from_slice(&self.pending)
                .map_err(|_| io::Error::other("invalid upstream completion JSON"))?;
            self.pending.clear();
            self.observe(&value, true);
            observe(&value, self.observation);
            rewrite_value(&mut value, &self.model);
            self.output.value(value, self.observation, false, b"")?
        };
        output.extend(self.output.finish()?);
        Ok(output)
    }
}

fn counts(usage: &Value) -> Observation {
    let number = |field: &str| {
        usage
            .get(field)
            .and_then(Value::as_u64)
            .filter(|n| *n <= MAXIMUM_TOKENS)
    };
    Observation {
        input: number("prompt_tokens"),
        output: number("completion_tokens"),
        cached: usage
            .get("prompt_tokens_details")
            .and_then(|d| {
                if d.is_null() {
                    Some(0)
                } else {
                    d.get("cached_tokens").and_then(Value::as_u64)
                }
            })
            .or_else(|| number("cache_read_input_tokens"))
            .filter(|n| *n <= MAXIMUM_TOKENS),
        reasoning: number("reasoning_tokens")
            .or_else(|| {
                usage
                    .get("completion_tokens_details")
                    .and_then(|d| d.get("reasoning_tokens"))
                    .and_then(Value::as_u64)
            })
            .filter(|n| *n <= MAXIMUM_TOKENS),
        final_usage: false,
        model_mismatch: false,
    }
}

/// The per-chunk usage of a stream's choices: completion counts add up over
/// all choices, the prompt counts once. Running totals keep each update
/// independent of the number of choices.
#[derive(Default)]
struct ChoiceSum {
    choices: BTreeMap<u64, Observation>,
    /// The latest input and cached counts reported for each prompt.
    prompts: BTreeMap<u64, (Option<u64>, Option<u64>)>,
    input: Total,
    output: Total,
    cached: Total,
    reasoning: Total,
}

impl ChoiceSum {
    /// Replace the counts of choice `index` of `prompt`. Returns false when
    /// the choice is new and `MAXIMUM_CHOICES` are already tracked.
    fn update(&mut self, prompt: u64, index: u64, counts: Observation) -> bool {
        if self.choices.len() >= MAXIMUM_CHOICES && !self.choices.contains_key(&index) {
            return false;
        }
        let old = self.choices.insert(index, counts).unwrap_or_default();
        self.output.replace(old.output, counts.output);
        self.reasoning.replace(old.reasoning, counts.reasoning);
        if counts.input.is_some() {
            let (input, cached) = self
                .prompts
                .insert(prompt, (counts.input, counts.cached))
                .unwrap_or_default();
            self.input.replace(input, counts.input);
            self.cached.replace(cached, counts.cached);
        }
        true
    }

    fn clear(&mut self) {
        *self = Self::default();
    }

    fn observation(&self) -> Observation {
        Observation {
            input: self.input.value(),
            output: self.output.value(),
            cached: self.cached.value(),
            reasoning: self.reasoning.value(),
            final_usage: false,
            model_mismatch: false,
        }
    }
}

/// A sum of optional counts: none until one is reported.
#[derive(Default)]
struct Total {
    sum: u128,
    reported: usize,
}

impl Total {
    fn replace(&mut self, old: Option<u64>, new: Option<u64>) {
        if let Some(old) = old {
            self.sum -= u128::from(old);
            self.reported -= 1;
        }
        if let Some(new) = new {
            self.sum += u128::from(new);
            self.reported += 1;
        }
    }

    fn value(&self) -> Option<u64> {
        (self.reported > 0)
            .then(|| u64::try_from(self.sum).map_or(MAXIMUM_TOKENS, |sum| sum.min(MAXIMUM_TOKENS)))
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn observers_and_output_share_one_value_before_and_after_model_rewrite() {
        #[derive(Default)]
        struct Inspect {
            values: Vec<Value>,
        }
        impl Output for Inspect {
            fn value(
                &mut self,
                value: Value,
                _: Observation,
                _: bool,
                _: &[u8],
            ) -> io::Result<Vec<u8>> {
                self.values.push(value);
                Ok(b"converted".to_vec())
            }
        }
        let mut response =
            ModelResponse::new("public".into(), false).with_output(Inspect::default());
        let value =
            json!({"model":"backend","extension":{"keep":true},"usage":{"prompt_tokens":10}});
        response.push(&serde_json::to_vec(&value).unwrap()).unwrap();
        let mut count = 0;
        let bytes = response
            .finish_observed(&mut |seen, usage| {
                count += 1;
                assert_eq!(seen["model"], "backend");
                assert_eq!(usage.input, Some(10));
            })
            .unwrap();
        assert_eq!(bytes, b"converted");
        assert_eq!(count, 1);
        assert_eq!(response.output.values.len(), 1);
        assert_eq!(response.output.values[0]["model"], "public");
        assert_eq!(response.output.values[0]["extension"], value["extension"]);
    }

    #[test]
    fn json_preserves_content_usage_and_other_fields() {
        let mut response = ModelResponse::new("public".into(), false);
        let original = json!({"model":"backend-version", "choices":[{"message":{"content":"hello"},"finish_reason":"stop"}],"usage":{"completion_tokens":2},"id":"same"});
        let bytes = serde_json::to_vec(&original).unwrap();
        for chunk in bytes.chunks(3) {
            assert!(response.push(chunk).unwrap().is_empty());
        }
        let actual: Value = serde_json::from_slice(&response.finish().unwrap()).unwrap();
        let mut expected = original;
        expected["model"] = json!("public");
        assert_eq!(actual, expected);
    }

    #[test]
    fn stream_preserves_split_unicode_comments_usage_and_done() {
        let input = "data: {\"model\":\"backend\",\"choices\":[{\"delta\":{\"content\":\"日\"}}]}\r\n\r\n: heartbeat\n\ndata: {\"model\":\"backend\",\"choices\":[],\"usage\":{\"completion_tokens\":1}}\n\ndata: [DONE]\n\n";
        let mut response = ModelResponse::new("public".into(), true);
        let mut output = Vec::new();
        for byte in input.as_bytes() {
            output.extend(response.push(&[*byte]).unwrap());
        }
        output.extend(response.finish().unwrap());
        let text = String::from_utf8(output).unwrap();
        assert!(!text.contains("backend"));
        assert!(text.contains("日"));
        assert!(text.contains(": heartbeat\n\n"));
        assert!(text.ends_with("data: [DONE]\n\n"));
        assert_eq!(text.matches("\"model\":\"public\"").count(), 2);
        assert!(text.contains("\"completion_tokens\":1"));
    }

    #[test]
    fn split_and_intact_lines_share_one_chunk_in_order() {
        let mut response = ModelResponse::new("public".into(), true);
        assert!(response.push(b"data: {\"model\":").unwrap().is_empty());
        let chunk = b"\"backend\"}\r\n\r\ndata: {\"model\":\"b\"}\n\ndata: [DO";
        assert_eq!(
            response.push(chunk).unwrap(),
            b"data: {\"model\":\"public\"}\r\n\r\ndata: {\"model\":\"public\"}\n\n"
        );
        assert!(response.push(b"NE]").unwrap().is_empty());
        assert_eq!(response.finish().unwrap(), b"data: [DONE]");
    }

    #[test]
    fn complete_and_fragmented_stream_lines_obey_the_same_limit() {
        let mut line = vec![b' '; MAXIMUM_PENDING_BYTES + 1];
        line[MAXIMUM_PENDING_BYTES] = b'\n';
        let mut response = ModelResponse::new("public".into(), true);
        assert!(response.push(&line).is_err());
        assert!(response.push(&line[..1]).unwrap().is_empty());
        assert!(response.push(&line[1..]).is_err());
    }

    #[test]
    fn messages_and_responses_streams_pass_upstream_comments() {
        let input = b": keep-alive\n\n";
        let mut messages = ModelResponse::new("public".into(), true)
            .with_output(crate::messages::MessagesOutput::new(true));
        let mut responses = ModelResponse::new("public".into(), true)
            .with_output(crate::responses::ResponsesOutput::new(true));
        let messages = messages.push(input).unwrap();
        let responses = responses.push(input).unwrap();
        assert_eq!(messages, input);
        assert_eq!(responses, input);
    }

    #[test]
    fn bounded_invalid_response_fails() {
        let mut response = ModelResponse::new("public".into(), false);
        assert!(response.push(&vec![0; MAXIMUM_PENDING_BYTES + 1]).is_err());
        let mut response = ModelResponse::new("public".into(), true);
        assert!(response.push(b"data: invalid\n").is_err());
    }

    #[test]
    fn final_usage_replaces_intermediate_totals_and_hidden_frame_stays_private() {
        let data = "data: {\"model\":\"backend\",\"choices\":[{\"delta\":{\"content\":\"日\"}}],\"usage\":{\"prompt_tokens\":10,\"completion_tokens\":2}}\n\ndata:{\"model\":\"backend\",\"choices\":[],\"usage\":{\"prompt_tokens\":10,\"completion_tokens\":5,\"prompt_tokens_details\":{\"cached_tokens\":4},\"reasoning_tokens\":2}}\n\ndata: [DONE]\n\n";
        let mut response = ModelResponse::new("public".into(), true).hide_final_usage(true);
        let mut output = Vec::new();
        for chunk in data.as_bytes().chunks(1) {
            output.extend(response.push(chunk).unwrap());
        }
        output.extend(response.finish().unwrap());
        let text = String::from_utf8(output).unwrap();
        assert!(text.contains("日"));
        assert!(text.contains("[DONE]"));
        assert!(!text.contains("\"completion_tokens\":5"));
        assert_eq!(response.observation().input, Some(10));
        assert_eq!(response.observation().output, Some(5));
        assert_eq!(response.observation().cached, Some(4));
        assert_eq!(response.observation().reasoning, Some(2));
        assert!(response.observation().final_usage);
        assert!(response.stream_done());
    }

    #[test]
    fn per_chunk_usage_sums_the_choices_and_counts_the_prompt_once() {
        let chunk = |index: u64, prompt: u64, completion: u64| {
            format!(
                "data: {{\"model\":\"backend\",\"choices\":[{{\"index\":{index},\"delta\":{{\"content\":\"x\"}}}}],\"usage\":{{\"prompt_tokens\":{prompt},\"completion_tokens\":{completion},\"prompt_tokens_details\":{{\"cached_tokens\":3}},\"reasoning_tokens\":1}}}}\n\n"
            )
        };
        // Two prompts with n = 2: choices 0 and 1 share prompt 0.
        let mut response = ModelResponse::new("public".into(), true).choices_per_prompt(2);
        for (index, prompt, completion) in
            [(0, 10, 1), (1, 10, 1), (0, 10, 4), (2, 7, 2), (1, 10, 3)]
        {
            response
                .push(chunk(index, prompt, completion).as_bytes())
                .unwrap();
        }
        let observation = response.observation();
        assert_eq!(observation.input, Some(17));
        assert_eq!(observation.output, Some(9));
        assert_eq!(observation.cached, Some(6));
        assert_eq!(observation.reasoning, Some(3));
        assert!(!observation.final_usage);

        response
            .push(b"data: {\"model\":\"backend\",\"choices\":[],\"usage\":{\"prompt_tokens\":17,\"completion_tokens\":11}}\n\n")
            .unwrap();
        // A late per-chunk object does not undo the final aggregate.
        response.push(chunk(0, 10, 1).as_bytes()).unwrap();
        assert_eq!(response.observation().output, Some(11));
        assert!(response.observation().final_usage);
    }

    #[test]
    fn per_chunk_usage_the_client_did_not_ask_for_keeps_the_upstream_shape() {
        let input = "data: {\"model\":\"backend\",\"choices\":[{\"index\":0,\"text\":\"x\"}],\"usage\":{\"prompt_tokens\":3,\"completion_tokens\":1}}\n\ndata: {\"model\":\"backend\",\"choices\":[],\"usage\":{\"prompt_tokens\":3,\"completion_tokens\":1}}\n\ndata: [DONE]\n\n";
        for (usage, expected) in [
            (
                IntermediateUsage::Remove,
                "data: {\"choices\":[{\"index\":0,\"text\":\"x\"}],\"model\":\"public\"}\n\n",
            ),
            (
                IntermediateUsage::Null,
                "data: {\"choices\":[{\"index\":0,\"text\":\"x\"}],\"model\":\"public\",\"usage\":null}\n\n",
            ),
            (
                IntermediateUsage::Pass,
                "data: {\"choices\":[{\"index\":0,\"text\":\"x\"}],\"model\":\"public\",\"usage\":{\"completion_tokens\":1,\"prompt_tokens\":3}}\n\n",
            ),
        ] {
            let mut response = ModelResponse::new("public".into(), true)
                .hide_final_usage(true)
                .intermediate_usage(usage);
            let mut output = response.push(input.as_bytes()).unwrap();
            output.extend(response.finish().unwrap());
            assert_eq!(
                String::from_utf8(output).unwrap(),
                // The hidden final frame leaves its empty line.
                format!("{expected}\ndata: [DONE]\n\n"),
                "{usage:?}"
            );
            assert_eq!(response.observation().output, Some(1));
        }
    }

    #[test]
    fn per_chunk_usage_on_a_chat_chunk_with_a_null_role_becomes_null() {
        let mut response =
            ModelResponse::new("public".into(), true).intermediate_usage(IntermediateUsage::Remove);
        let output = response
            .push(b"data: {\"model\":\"backend\",\"choices\":[{\"index\":0,\"delta\":{\"role\":null,\"content\":null,\"tool_calls\":[]}}],\"usage\":{\"prompt_tokens\":3,\"completion_tokens\":1}}\n\n")
            .unwrap();
        assert_eq!(
            String::from_utf8(output).unwrap(),
            "data: {\"choices\":[{\"delta\":{\"content\":null,\"role\":null,\"tool_calls\":[]},\"index\":0}],\"model\":\"public\",\"usage\":null}\n\n"
        );
        assert_eq!(response.observation().output, Some(1));
    }

    #[test]
    fn per_chunk_usage_keeps_a_bounded_number_of_choices() {
        let chunk = |index: usize, completion: u64| {
            format!(
                "data: {{\"model\":\"backend\",\"choices\":[{{\"index\":{index},\"text\":\"x\"}}],\"usage\":{{\"prompt_tokens\":0,\"completion_tokens\":{completion}}}}}\n\n"
            )
        };
        let mut response = ModelResponse::new("public".into(), true);
        for index in 0..=MAXIMUM_CHOICES {
            response.push(chunk(index, 1).as_bytes()).unwrap();
        }
        let tracked = u64::try_from(MAXIMUM_CHOICES).unwrap();
        assert_eq!(response.observation().output, Some(tracked));
        assert!(response.untracked_choices);
        // A tracked choice still moves on.
        response.push(chunk(0, 5).as_bytes()).unwrap();
        assert_eq!(response.observation().output, Some(tracked + 4));
        response
            .push(b"data: {\"model\":\"backend\",\"choices\":[],\"usage\":{\"prompt_tokens\":0,\"completion_tokens\":9000}}\n\n")
            .unwrap();
        assert!(!response.untracked_choices);
    }

    #[test]
    fn per_chunk_usage_of_many_choices_costs_one_update_per_chunk() {
        let stream: String = (1..=2)
            .flat_map(|completion| {
                (0..MAXIMUM_CHOICES).map(move |index| format!(
                    "data: {{\"model\":\"backend\",\"choices\":[{{\"index\":{index},\"text\":\"x\"}}],\"usage\":{{\"prompt_tokens\":3,\"completion_tokens\":{completion}}}}}\n\n"
                ))
            })
            .collect();
        let mut response = ModelResponse::new("public".into(), true);
        let started = std::time::Instant::now();
        response.push(stream.as_bytes()).unwrap();
        // Rescanning every tracked choice on each chunk takes several
        // seconds here; one update per chunk takes a fraction of one.
        assert!(
            started.elapsed() < std::time::Duration::from_secs(2),
            "{:?}",
            started.elapsed()
        );
        let choices = u64::try_from(MAXIMUM_CHOICES).unwrap();
        assert_eq!(response.observation().output, Some(2 * choices));
        assert_eq!(response.observation().input, Some(3 * choices));
    }

    #[test]
    fn usage_survives_a_response_larger_than_the_old_metric_buffer() {
        let mut response = ModelResponse::new("public".into(), false);
        let body = serde_json::to_vec(&json!({"model":"backend", "choices":[{"message":{"content":"x".repeat(1_100_000)}}],"usage":{"prompt_tokens":10,"completion_tokens":500}})).unwrap();
        for chunk in body.chunks(4096) {
            response.push(chunk).unwrap();
        }
        response.finish().unwrap();
        assert_eq!(response.observation().output, Some(500));
        assert!(response.observation().final_usage);
    }

    #[test]
    fn an_unapproved_backend_model_keeps_its_counts_and_is_marked() {
        let mut response = ModelResponse::new("public".into(), false)
            .expected_model(Some("approved-backend".into()));
        response.push(br#"{"model":"unapproved-backend","choices":[],"usage":{"prompt_tokens":10,"completion_tokens":5}}"#).unwrap();
        response.finish().unwrap();
        assert_eq!(response.observation().input, Some(10));
        assert_eq!(response.observation().output, Some(5));
        assert!(response.observation().model_mismatch);
    }

    #[test]
    fn a_mismatch_in_one_stream_frame_marks_the_whole_response() {
        let data = "data: {\"model\":\"other\",\"choices\":[{\"delta\":{\"content\":\"x\"}}]}\n\ndata: {\"model\":\"approved\",\"choices\":[],\"usage\":{\"prompt_tokens\":7,\"completion_tokens\":3}}\n\ndata: [DONE]\n\n";
        let mut response =
            ModelResponse::new("public".into(), true).expected_model(Some("approved".into()));
        response.push(data.as_bytes()).unwrap();
        response.finish().unwrap();
        assert_eq!(response.observation().input, Some(7));
        assert!(response.observation().model_mismatch);
    }

    #[test]
    fn a_late_upstream_429_is_a_retryable_in_stream_rate_limit_error() {
        let mut response =
            ModelResponse::new("public".into(), true).with_output(OpenAiOutput::new(false, true));
        let event = response
            .failure(io::Error::other(UpstreamErrorEvent {
                client_error: false,
                rate_limited: true,
            }))
            .unwrap();
        let text = String::from_utf8(event).unwrap();
        assert!(text.contains("\"type\":\"rate_limit_error\""), "{text}");
        assert!(text.contains("\"code\":\"rate_limited\""), "{text}");
        assert!(!text.contains("server_error"), "{text}");
        // A non-429 upstream failure after the early 200 stays a server error.
        let mut response =
            ModelResponse::new("public".into(), true).with_output(OpenAiOutput::new(false, true));
        let other = response
            .failure(io::Error::other(UpstreamErrorEvent {
                client_error: false,
                rate_limited: false,
            }))
            .unwrap();
        assert!(
            String::from_utf8(other)
                .unwrap()
                .contains("\"code\":\"upstream_error\"")
        );
    }

    #[test]
    fn an_in_stream_429_error_object_renders_a_rate_limit_event() {
        let mut response =
            ModelResponse::new("public".into(), true).with_output(OpenAiOutput::new(false, true));
        let error = response
            .push(b"data: {\"error\":{\"message\":\"x\",\"code\":429}}\n\n")
            .unwrap_err();
        let text = String::from_utf8(response.failure(error).unwrap()).unwrap();
        assert!(text.contains("\"type\":\"rate_limit_error\""), "{text}");
        assert!(text.contains("\"code\":\"rate_limited\""), "{text}");
    }
}
