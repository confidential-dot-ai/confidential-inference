//! Translate the `OpenAI` Responses API at the gateway boundary.
//!
//! The inference router and GPU workers receive only Chat Completions.
//! No conversation state survives a request: stateful fields are refused
//! before translation and every turn sends its full `input`.

use std::{
    collections::BTreeMap,
    io,
    time::{SystemTime, UNIX_EPOCH},
};

use axum::{
    Json,
    body::Body,
    http::{Response, StatusCode, header},
    response::IntoResponse,
};
use serde_json::{Value, json};
use uuid::Uuid;

use crate::{
    inference_api::tag_error,
    model_response::{Output, upstream_error_event},
    usage::Observation,
};

#[derive(Debug)]
pub(crate) enum ResponsesError {
    Stateful(&'static str),
    Invalid(&'static str),
}

impl ResponsesError {
    pub(crate) fn code(&self) -> &'static str {
        match self {
            Self::Stateful(_) => "stateful_responses_request",
            Self::Invalid(code) => code,
        }
    }

    pub(crate) fn response(self) -> Response<Body> {
        match self {
            Self::Stateful(field) => stateful_responses_request(field),
            Self::Invalid(code) => crate::client_error(StatusCode::BAD_REQUEST, code),
        }
    }
}

fn stateful_responses_request(field: &'static str) -> Response<Body> {
    let or_false = if matches!(field, "store" | "background") {
        " or set it to false"
    } else {
        ""
    };
    let message = format!(
        "The gateway keeps no response state. Remove `{field}`{or_false}, and send the full input with each request."
    );
    tag_error(
        (
            StatusCode::BAD_REQUEST,
            Json(json!({"error":{
                "code":"stateful_responses_not_supported",
                "message":message,
            }})),
        )
            .into_response(),
        "stateful_responses_not_supported",
    )
}

/// The Responses API asks for output logprobs with this `include` item.
const RESPONSES_LOGPROBS: &str = "message.output_text.logprobs";

fn non_empty_str<'a>(value: &'a Value, field: &str) -> Result<&'a str, ResponsesError> {
    value
        .get(field)
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .ok_or(ResponsesError::Invalid("invalid_responses_request"))
}

fn parse_content_part(part: &Value, allow_images: bool) -> Result<Value, ResponsesError> {
    match part.get("type").and_then(Value::as_str) {
        Some("input_text" | "output_text" | "text") => {
            let text = part
                .get("text")
                .and_then(Value::as_str)
                .ok_or(ResponsesError::Invalid("invalid_responses_input"))?;
            Ok(json!({"type": "text", "text": text}))
        }
        Some("refusal") => {
            let text = part
                .get("refusal")
                .and_then(Value::as_str)
                .ok_or(ResponsesError::Invalid("invalid_responses_input"))?;
            Ok(json!({"type": "text", "text": text}))
        }
        Some("input_image") if allow_images => {
            let url = part
                .get("image_url")
                .and_then(|v| v.as_str().or_else(|| v.get("url").and_then(Value::as_str)))
                .ok_or(ResponsesError::Invalid("invalid_responses_input"))?;
            if !crate::inference_api::is_valid_inline_image_data_url(url) {
                return Err(ResponsesError::Invalid("unsupported_modality"));
            }
            let mut image_url = json!({"url": url});
            if let Some(detail) = part.get("detail").and_then(Value::as_str) {
                image_url["detail"] = json!(detail);
            }
            Ok(json!({"type": "image_url", "image_url": image_url}))
        }
        Some("input_image" | "input_audio" | "input_file") => {
            Err(ResponsesError::Invalid("unsupported_modality"))
        }
        _ => Err(ResponsesError::Invalid("unsupported_responses_content")),
    }
}

fn convert_content(content: &Value, allow_images: bool) -> Result<Value, ResponsesError> {
    if content.is_string() {
        return Ok(content.clone());
    }
    let parts = content
        .as_array()
        .ok_or(ResponsesError::Invalid("invalid_responses_input"))?;
    let mut converted = Vec::with_capacity(parts.len());
    for part in parts {
        converted.push(parse_content_part(part, allow_images)?);
    }
    Ok(Value::Array(converted))
}

fn extract_reasoning_text(item: &Value) -> String {
    let mut chunks = Vec::new();
    for field in ["content", "summary"] {
        if let Some(parts) = item.get(field).and_then(Value::as_array) {
            for part in parts {
                if let Some(text) = part
                    .get("text")
                    .and_then(Value::as_str)
                    .filter(|s| !s.is_empty())
                {
                    chunks.push(text);
                }
            }
        }
    }
    chunks.join("\n")
}

#[allow(clippy::too_many_lines)]
fn convert_input(
    input: &Value,
    instructions: Option<&str>,
    allow_images: bool,
) -> Result<Vec<Value>, ResponsesError> {
    let mut messages = Vec::new();
    if let Some(inst) = instructions
        && !inst.is_empty()
    {
        messages.push(json!({"role": "system", "content": inst}));
    }
    if let Some(text) = input.as_str() {
        messages.push(json!({"role": "user", "content": text}));
        return Ok(messages);
    }
    let items = input
        .as_array()
        .filter(|arr| !arr.is_empty())
        .ok_or(ResponsesError::Invalid("invalid_responses_input"))?;
    let mut pending_reasoning: Vec<String> = Vec::new();
    for item in items {
        let object = item
            .as_object()
            .ok_or(ResponsesError::Invalid("invalid_responses_input"))?;
        match object.get("type").and_then(Value::as_str) {
            Some("reasoning") => {
                let text = extract_reasoning_text(item);
                if !text.is_empty() {
                    pending_reasoning.push(text);
                }
            }
            Some("function_call") => {
                let call_id =
                    non_empty_str(item, "call_id").or_else(|_| non_empty_str(item, "id"))?;
                let name = non_empty_str(item, "name")?;
                let arguments = item
                    .get("arguments")
                    .and_then(Value::as_str)
                    .ok_or(ResponsesError::Invalid("invalid_responses_input"))?;
                let call = json!({
                    "id": call_id,
                    "type": "function",
                    "function": {"name": name, "arguments": arguments}
                });
                let attach_to_last = messages.last().is_some_and(|m| m["role"] == "assistant");
                if attach_to_last && let Some(last) = messages.last_mut() {
                    if !pending_reasoning.is_empty() {
                        let extra = std::mem::take(&mut pending_reasoning).join("\n");
                        match last.get_mut("reasoning_content") {
                            Some(Value::String(prev)) if !prev.is_empty() => {
                                prev.push('\n');
                                prev.push_str(&extra);
                            }
                            _ => last["reasoning_content"] = json!(extra),
                        }
                    }
                    if let Some(calls) = last.get_mut("tool_calls").and_then(Value::as_array_mut) {
                        calls.push(call);
                    } else {
                        last["tool_calls"] = json!([call]);
                    }
                } else {
                    let mut msg = json!({"role": "assistant", "content": "", "tool_calls": [call]});
                    if !pending_reasoning.is_empty() {
                        msg["reasoning_content"] =
                            json!(std::mem::take(&mut pending_reasoning).join("\n"));
                    }
                    messages.push(msg);
                }
            }
            Some("function_call_output") => {
                if !pending_reasoning.is_empty() {
                    messages.push(json!({
                        "role": "assistant",
                        "content": "",
                        "reasoning_content": std::mem::take(&mut pending_reasoning).join("\n")
                    }));
                }
                let call_id = non_empty_str(item, "call_id")?;
                let output = item
                    .get("output")
                    .ok_or(ResponsesError::Invalid("invalid_responses_input"))?;
                let content = if output.is_string() {
                    output.clone()
                } else {
                    convert_content(output, allow_images)?
                };
                messages.push(json!({
                    "role": "tool",
                    "tool_call_id": call_id,
                    "content": content
                }));
            }
            None | Some("message") => {
                let role = non_empty_str(item, "role")?;
                let mapped_role = match role {
                    "user" | "assistant" | "system" => role,
                    "developer" => "system",
                    _ => return Err(ResponsesError::Invalid("invalid_responses_role")),
                };
                let content = item
                    .get("content")
                    .ok_or(ResponsesError::Invalid("invalid_responses_input"))?;
                let mut msg = json!({"role": mapped_role, "content": convert_content(content, allow_images)?});
                if role == "assistant" && !pending_reasoning.is_empty() {
                    msg["reasoning_content"] =
                        json!(std::mem::take(&mut pending_reasoning).join("\n"));
                }
                messages.push(msg);
            }
            Some(_) => return Err(ResponsesError::Invalid("unsupported_responses_input")),
        }
    }
    if !pending_reasoning.is_empty() {
        messages.push(json!({
            "role": "assistant",
            "content": "",
            "reasoning_content": pending_reasoning.join("\n")
        }));
    }
    Ok(messages)
}

fn parse_reasoning(value: &Value) -> Result<Option<(&'static str, bool)>, ResponsesError> {
    if value.is_null() {
        return Ok(None);
    }
    let object = value
        .as_object()
        .ok_or(ResponsesError::Invalid("invalid_responses_reasoning"))?;
    if let Some(summary) = object.get("summary").filter(|v| !v.is_null())
        && !matches!(summary.as_str(), Some("auto" | "concise" | "detailed"))
    {
        return Err(ResponsesError::Invalid("invalid_responses_reasoning"));
    }
    // OpenAI defaults `reasoning.effort` to `"medium"` when `reasoning` is
    // provided without an explicit `effort`.
    let effort = match object.get("effort").filter(|v| !v.is_null()) {
        None => "medium",
        Some(v) => match v.as_str() {
            Some("none") => "none",
            Some("minimal") => "minimal",
            Some("low") => "low",
            Some("medium") => "medium",
            Some("high") => "high",
            Some("xhigh") => "xhigh",
            Some("max") => "max",
            _ => return Err(ResponsesError::Invalid("invalid_responses_reasoning")),
        },
    };
    Ok(Some((effort, effort != "none")))
}

fn convert_tools(value: &mut Value) -> Result<Vec<Value>, ResponsesError> {
    let tools = value
        .as_array_mut()
        .ok_or(ResponsesError::Invalid("invalid_responses_tools"))?;
    let mut converted = Vec::with_capacity(tools.len());
    for tool in tools {
        if tool.get("type").and_then(Value::as_str) != Some("function") {
            continue;
        }
        let name = non_empty_str(tool, "name")?;
        let mut converted_tool = json!({"type":"function","function":{"name":name}});
        for field in ["description", "parameters", "strict"] {
            if let Some(v) = tool.get_mut(field).filter(|v| !v.is_null()) {
                converted_tool["function"][field] = v.take();
            }
        }
        converted.push(converted_tool);
    }
    Ok(converted)
}

fn convert_tool_choice(value: &Value) -> Result<Value, ResponsesError> {
    if let Some(mode) = value.as_str() {
        return match mode {
            "auto" | "none" | "required" => Ok(json!(mode)),
            _ => Err(ResponsesError::Invalid("invalid_responses_tool_choice")),
        };
    }
    if value.get("type").and_then(Value::as_str) == Some("function") {
        let name = non_empty_str(value, "name")?;
        return Ok(json!({"type": "function", "function": {"name": name}}));
    }
    Err(ResponsesError::Invalid("invalid_responses_tool_choice"))
}

fn convert_text_format(value: &Value) -> Result<Option<Value>, ResponsesError> {
    if value.is_null() {
        return Ok(None);
    }
    let object = value
        .as_object()
        .ok_or(ResponsesError::Invalid("invalid_responses_text"))?;
    let Some(format) = object.get("format").filter(|v| !v.is_null()) else {
        return Ok(None);
    };
    match format.get("type").and_then(Value::as_str) {
        Some("text") => Ok(None),
        Some("json_object") => Ok(Some(json!({"type": "json_object"}))),
        Some("json_schema") => {
            let name = non_empty_str(format, "name")?;
            let schema = format
                .get("schema")
                .filter(|v| v.is_object())
                .ok_or(ResponsesError::Invalid("invalid_responses_text"))?;
            let mut json_schema = json!({"name": name, "schema": schema});
            for field in ["description", "strict"] {
                if let Some(v) = format.get(field).filter(|v| !v.is_null()) {
                    json_schema[field] = v.clone();
                }
            }
            Ok(Some(
                json!({"type": "json_schema", "json_schema": json_schema}),
            ))
        }
        _ => Err(ResponsesError::Invalid("invalid_responses_text")),
    }
}

/// Validate a stateless Responses API request and translate it to Chat
/// Completions for the upstream router and GPU workers.
#[allow(clippy::too_many_lines)]
pub(crate) fn request(mut payload: Value, allow_images: bool) -> Result<Value, ResponsesError> {
    let object = payload
        .as_object()
        .ok_or(ResponsesError::Invalid("invalid_responses_request"))?;
    for field in ["previous_response_id", "conversation"] {
        if object.get(field).is_some_and(|value| !value.is_null()) {
            return Err(ResponsesError::Stateful(field));
        }
    }
    for field in ["store", "background"] {
        match object.get(field) {
            None | Some(Value::Null | Value::Bool(false)) => {}
            Some(_) => return Err(ResponsesError::Stateful(field)),
        }
    }
    let model = non_empty_str(&payload, "model")?;
    let stream = match object.get("stream") {
        None | Some(Value::Null) => false,
        Some(value) => value
            .as_bool()
            .ok_or(ResponsesError::Invalid("invalid_responses_stream"))?,
    };
    let instructions = match object.get("instructions") {
        None | Some(Value::Null) => None,
        Some(value) => Some(
            value
                .as_str()
                .ok_or(ResponsesError::Invalid("invalid_responses_instructions"))?,
        ),
    };
    let input = object
        .get("input")
        .filter(|v| !v.is_null())
        .ok_or(ResponsesError::Invalid("input_required"))?;
    let messages = convert_input(input, instructions, allow_images)?;

    let mut result = json!({
        "model": model,
        "stream": stream,
    });
    result["messages"] = Value::Array(messages);
    if let Some(max_tokens) = object.get("max_output_tokens").filter(|v| !v.is_null()) {
        if max_tokens.as_u64().is_none_or(|n| n == 0) {
            return Err(ResponsesError::Invalid("invalid_max_output_tokens"));
        }
        result["max_tokens"] = max_tokens.clone();
    }
    // `prompt_cache_key` is read by `proxy_inference` before translation to
    // partition the prefix-cache salt and is intentionally not forwarded.
    for key in [
        "temperature",
        "top_p",
        "top_k",
        "parallel_tool_calls",
        "presence_penalty",
        "frequency_penalty",
        "seed",
        "user",
        "min_p",
        "logprobs",
        "top_logprobs",
    ] {
        if let Some(value) = object.get(key).filter(|v| !v.is_null()) {
            result[key] = value.clone();
        }
    }
    if let Some(stop) = object.get("stop").filter(|v| !v.is_null()) {
        if let Some(s) = stop.as_str() {
            result["stop"] = json!([s]);
        } else if stop
            .as_array()
            .is_some_and(|arr| arr.iter().all(Value::is_string))
        {
            result["stop"] = stop.clone();
        } else {
            return Err(ResponsesError::Invalid("invalid_responses_stop"));
        }
    }
    // `include: ["message.output_text.logprobs"]` asks for output logprobs on
    // Responses. Normalize it to `logprobs: true` here so the shared
    // `unsupported_parameter` check enforces the recipe's logprobs policy on
    // the translated Chat Completions body.
    if let Some(include) = object.get("include").filter(|v| !v.is_null()) {
        let items = include
            .as_array()
            .ok_or(ResponsesError::Invalid("invalid_responses_include"))?;
        if items.iter().any(|item| item == RESPONSES_LOGPROBS) {
            result["logprobs"] = Value::Bool(true);
        }
    }
    if let Some(reasoning) = object.get("reasoning").filter(|v| !v.is_null())
        && let Some((effort, thinking)) = parse_reasoning(reasoning)?
    {
        result["reasoning_effort"] = json!(effort);
        result["chat_template_kwargs"] = json!({
            "thinking": thinking,
            "enable_thinking": thinking
        });
    }
    if let Some(tools) = payload.get_mut("tools").filter(|v| !v.is_null()) {
        let converted = convert_tools(tools)?;
        if !converted.is_empty() {
            result["tools"] = Value::Array(converted);
        }
    }
    if result.get("tools").is_some()
        && let Some(choice) = payload.get("tool_choice").filter(|v| !v.is_null())
    {
        result["tool_choice"] = convert_tool_choice(choice)?;
    }
    if let Some(text) = payload.get("text")
        && let Some(response_format) = convert_text_format(text)?
    {
        result["response_format"] = response_format;
    }
    Ok(result)
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

fn invalid_upstream() -> io::Error {
    io::Error::other("invalid upstream Responses completion")
}

fn status_from_finish_reason(reason: Option<&str>) -> (&'static str, Value) {
    match reason {
        Some("length") => ("incomplete", json!({"reason": "max_output_tokens"})),
        Some("content_filter") => ("incomplete", json!({"reason": "content_filter"})),
        _ => ("completed", Value::Null),
    }
}

fn responses_usage(observation: Observation) -> Value {
    let input = observation.input.unwrap_or(0);
    let output = observation.output.unwrap_or(0);
    let reasoning = observation.reasoning.unwrap_or(0).min(output);
    let cached = observation.cached.unwrap_or(0).min(input);
    json!({
        "input_tokens": input,
        "input_tokens_details": {"cached_tokens": cached},
        "output_tokens": output,
        "output_tokens_details": {"reasoning_tokens": reasoning},
        "total_tokens": input.saturating_add(output)
    })
}

fn response_envelope(
    id: &str,
    created_at: u64,
    model: &str,
    status: &str,
    incomplete_details: &Value,
    output: &[Value],
    usage: &Value,
) -> Value {
    json!({
        "id": id,
        "object": "response",
        "created_at": created_at,
        "status": status,
        "incomplete_details": incomplete_details,
        "model": model,
        "store": false,
        "output": output,
        "usage": usage,
    })
}

fn response_from_chat(value: &Value, observation: Observation) -> io::Result<Value> {
    let model = value["model"].as_str().ok_or_else(invalid_upstream)?;
    let choice = value["choices"].get(0).ok_or_else(invalid_upstream)?;
    let (status, incomplete_details) = status_from_finish_reason(choice["finish_reason"].as_str());
    let mut output = Vec::new();
    if let Some(reasoning) = choice["message"]["reasoning_content"]
        .as_str()
        .filter(|s| !s.is_empty())
    {
        output.push(json!({
            "id": format!("rs_{}", Uuid::new_v4().simple()),
            "type": "reasoning",
            "status": status,
            "summary": [],
            "content": [{"type": "reasoning_text", "text": reasoning}]
        }));
    }
    if let Some(text) = choice["message"]["content"]
        .as_str()
        .filter(|s| !s.is_empty())
    {
        output.push(json!({
            "id": format!("msg_{}", Uuid::new_v4().simple()),
            "type": "message",
            "status": status,
            "role": "assistant",
            "content": [{"type": "output_text", "text": text, "annotations": []}]
        }));
    }
    if let Some(calls) = choice["message"]["tool_calls"].as_array() {
        for call in calls {
            let call_id = call["id"].as_str().ok_or_else(invalid_upstream)?;
            let name = call["function"]["name"]
                .as_str()
                .ok_or_else(invalid_upstream)?;
            let arguments = call["function"]["arguments"]
                .as_str()
                .ok_or_else(invalid_upstream)?;
            output.push(json!({
                "id": format!("fc_{}", Uuid::new_v4().simple()),
                "type": "function_call",
                "status": status,
                "call_id": call_id,
                "name": name,
                "arguments": arguments
            }));
        }
    }
    Ok(response_envelope(
        &format!("resp_{}", Uuid::new_v4().simple()),
        unix_now(),
        model,
        status,
        &incomplete_details,
        &output,
        &responses_usage(observation),
    ))
}

/// Wait for non-streaming Responses JSON so a failed translation returns 502
/// before response headers are sent.
pub(crate) async fn complete_json(response: Response<Body>) -> Response<Body> {
    if !response.status().is_success()
        || response
            .headers()
            .get(header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .is_some_and(|v| v.starts_with("text/event-stream"))
    {
        return response;
    }
    if !response
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.starts_with("application/json"))
    {
        return crate::client_error(StatusCode::BAD_GATEWAY, "invalid_upstream_response");
    }
    let (parts, body) = response.into_parts();
    match axum::body::to_bytes(body, crate::model_response::MAXIMUM_PENDING_BYTES).await {
        Ok(bytes) => Response::from_parts(parts, Body::from(bytes)),
        Err(_) => crate::client_error(StatusCode::BAD_GATEWAY, "invalid_upstream_response"),
    }
}

#[derive(Default)]
pub(crate) struct ResponsesOutput {
    stream: ResponsesStream,
    streaming: bool,
}

impl ResponsesOutput {
    pub(crate) fn new(streaming: bool) -> Self {
        Self {
            streaming,
            stream: ResponsesStream::default(),
        }
    }
}

impl Output for ResponsesOutput {
    fn value(
        &mut self,
        value: Value,
        observation: Observation,
        streaming: bool,
        _: &[u8],
    ) -> io::Result<Vec<u8>> {
        self.streaming = streaming;
        if streaming {
            if self.stream.done {
                return Ok(Vec::new());
            }
            self.stream.value(&value, observation)
        } else {
            serde_json::to_vec(&response_from_chat(&value, observation)?).map_err(io::Error::other)
        }
    }

    // An SSE comment, such as an upstream keep-alive, passes as its own
    // block; other lines outside the converted events do not.
    fn raw(&mut self, bytes: &[u8]) -> io::Result<Vec<u8>> {
        Ok(if bytes.starts_with(b":") {
            [bytes, b"\n"].concat()
        } else {
            Vec::new()
        })
    }

    fn done(&mut self, _: &[u8]) -> io::Result<Vec<u8>> {
        self.stream.finish()
    }

    #[allow(clippy::too_many_lines)]
    fn finish(&mut self) -> io::Result<Vec<u8>> {
        if self.streaming && !self.stream.done {
            return Err(invalid_upstream());
        }
        Ok(Vec::new())
    }

    fn failure(&mut self, failure: io::Error) -> io::Result<Vec<u8>> {
        if self.streaming {
            let code = if failure.kind() == io::ErrorKind::PermissionDenied {
                "invalid_api_key"
            } else if upstream_error_event(&failure).is_some_and(|event| event.rate_limited) {
                "rate_limited"
            } else if upstream_error_event(&failure).is_some_and(|event| event.client_error) {
                "invalid_request"
            } else {
                "server_error"
            };
            Ok(self.stream.failed_event(code))
        } else {
            Err(invalid_upstream())
        }
    }
}

#[derive(Default)]
struct StreamTool {
    output_index: Option<usize>,
    item_id: String,
    call_id: String,
    name: String,
    arguments: String,
}

#[derive(Default)]
#[allow(clippy::struct_excessive_bools)]
struct ResponsesStream {
    started: bool,
    done: bool,
    response_id: String,
    created_at: u64,
    model: String,
    sequence: u64,
    next_output_index: usize,
    reasoning_index: Option<usize>,
    reasoning_item_id: String,
    reasoning_text: String,
    reasoning_closed: bool,
    message_index: Option<usize>,
    message_item_id: String,
    message_text: String,
    message_closed: bool,
    tools: BTreeMap<u64, StreamTool>,
    finish_reason: Option<String>,
    usage: Observation,
}

fn write_delta(
    out: &mut Vec<u8>,
    sequence: &mut u64,
    kind: &'static str,
    item_id: &str,
    output_index: usize,
    content_index: Option<usize>,
    delta: &str,
) -> io::Result<()> {
    #[derive(serde::Serialize)]
    struct DeltaEvent<'a> {
        #[serde(skip_serializing_if = "Option::is_none")]
        content_index: Option<usize>,
        delta: &'a str,
        item_id: &'a str,
        output_index: usize,
        sequence_number: u64,
        r#type: &'static str,
    }
    let payload = DeltaEvent {
        content_index,
        delta,
        item_id,
        output_index,
        sequence_number: *sequence,
        r#type: kind,
    };
    *sequence += 1;
    crate::model_response::write_event(out, kind, &payload)
}

impl ResponsesStream {
    fn emit(&mut self, kind: &str, mut payload: Value) -> Vec<u8> {
        let seq = self.sequence;
        self.sequence += 1;
        payload["type"] = json!(kind);
        payload["sequence_number"] = json!(seq);
        format!("event: {kind}\ndata: {payload}\n\n").into_bytes()
    }

    fn close_reasoning(&mut self, out: &mut Vec<u8>) {
        if let Some(output_index) = self.reasoning_index
            && !self.reasoning_closed
        {
            self.reasoning_closed = true;
            let item_id = self.reasoning_item_id.clone();
            let text = self.reasoning_text.clone();
            out.extend(self.emit(
                "response.reasoning_text.done",
                json!({
                    "item_id": item_id,
                    "output_index": output_index,
                    "content_index": 0,
                    "text": text
                }),
            ));
            out.extend(self.emit(
                "response.content_part.done",
                json!({
                    "item_id": item_id,
                    "output_index": output_index,
                    "content_index": 0,
                    "part": {"type": "reasoning_text", "text": text}
                }),
            ));
            out.extend(self.emit(
                "response.output_item.done",
                json!({
                    "output_index": output_index,
                    "item": {
                        "id": item_id,
                        "type": "reasoning",
                        "status": "completed",
                        "summary": [],
                        "content": [{"type": "reasoning_text", "text": text}]
                    }
                }),
            ));
        }
    }

    fn close_message(&mut self, out: &mut Vec<u8>) {
        if let Some(output_index) = self.message_index
            && !self.message_closed
        {
            self.message_closed = true;
            let item_id = self.message_item_id.clone();
            let text = self.message_text.clone();
            out.extend(self.emit(
                "response.output_text.done",
                json!({
                    "item_id": item_id,
                    "output_index": output_index,
                    "content_index": 0,
                    "text": text
                }),
            ));
            out.extend(self.emit(
                "response.content_part.done",
                json!({
                    "item_id": item_id,
                    "output_index": output_index,
                    "content_index": 0,
                    "part": {"type": "output_text", "text": text, "annotations": []}
                }),
            ));
            out.extend(self.emit(
                "response.output_item.done",
                json!({
                    "output_index": output_index,
                    "item": {
                        "id": item_id,
                        "type": "message",
                        "status": "completed",
                        "role": "assistant",
                        "content": [{"type": "output_text", "text": text, "annotations": []}]
                    }
                }),
            ));
        }
    }

    #[allow(clippy::too_many_lines)]
    fn value(&mut self, value: &Value, observation: Observation) -> io::Result<Vec<u8>> {
        let mut out = Vec::new();
        if !self.started {
            let model = value["model"].as_str().ok_or_else(invalid_upstream)?;
            self.started = true;
            self.response_id = format!("resp_{}", Uuid::new_v4().simple());
            self.created_at = unix_now();
            model.clone_into(&mut self.model);
            let initial = response_envelope(
                &self.response_id,
                self.created_at,
                &self.model,
                "in_progress",
                &Value::Null,
                &[],
                &Value::Null,
            );
            out.extend(self.emit("response.created", json!({"response": initial})));
            out.extend(self.emit("response.in_progress", json!({"response": initial})));
        }
        self.usage = observation;
        let Some(choice) = value["choices"].get(0) else {
            return Ok(out);
        };
        if let Some(reason) = choice["finish_reason"].as_str() {
            self.finish_reason = Some(reason.to_owned());
        }
        let delta = &choice["delta"];
        if let Some(reasoning) = delta["reasoning_content"]
            .as_str()
            .filter(|s| !s.is_empty())
        {
            let output_index = if let Some(idx) = self.reasoning_index {
                idx
            } else {
                let idx = self.next_output_index;
                self.next_output_index += 1;
                self.reasoning_index = Some(idx);
                self.reasoning_item_id = format!("rs_{}", Uuid::new_v4().simple());
                let item_id = self.reasoning_item_id.clone();
                out.extend(self.emit(
                    "response.output_item.added",
                    json!({
                        "output_index": idx,
                        "item": {
                            "id": item_id,
                            "type": "reasoning",
                            "status": "in_progress",
                            "summary": [],
                            "content": []
                        }
                    }),
                ));
                out.extend(self.emit(
                    "response.content_part.added",
                    json!({
                        "item_id": item_id,
                        "output_index": idx,
                        "content_index": 0,
                        "part": {"type": "reasoning_text", "text": ""}
                    }),
                ));
                idx
            };
            self.reasoning_text.push_str(reasoning);
            write_delta(
                &mut out,
                &mut self.sequence,
                "response.reasoning_text.delta",
                &self.reasoning_item_id,
                output_index,
                Some(0),
                reasoning,
            )?;
        }
        if let Some(text) = delta["content"].as_str().filter(|s| !s.is_empty()) {
            self.close_reasoning(&mut out);
            let output_index = if let Some(idx) = self.message_index {
                idx
            } else {
                let idx = self.next_output_index;
                self.next_output_index += 1;
                self.message_index = Some(idx);
                self.message_item_id = format!("msg_{}", Uuid::new_v4().simple());
                let item_id = self.message_item_id.clone();
                out.extend(self.emit(
                    "response.output_item.added",
                    json!({
                        "output_index": idx,
                        "item": {
                            "id": item_id,
                            "type": "message",
                            "status": "in_progress",
                            "role": "assistant",
                            "content": []
                        }
                    }),
                ));
                out.extend(self.emit(
                    "response.content_part.added",
                    json!({
                        "item_id": item_id,
                        "output_index": idx,
                        "content_index": 0,
                        "part": {"type": "output_text", "text": "", "annotations": []}
                    }),
                ));
                idx
            };
            self.message_text.push_str(text);
            write_delta(
                &mut out,
                &mut self.sequence,
                "response.output_text.delta",
                &self.message_item_id,
                output_index,
                Some(0),
                text,
            )?;
        }
        if let Some(calls) = delta["tool_calls"].as_array() {
            self.close_reasoning(&mut out);
            self.close_message(&mut out);
            for call in calls {
                let key = call["index"].as_u64().ok_or_else(invalid_upstream)?;
                if !self.tools.contains_key(&key) && self.tools.len() >= 1024 {
                    return Err(invalid_upstream());
                }
                let mut added: Option<(usize, String, String, String)> = None;
                let mut arg_delta = None;
                {
                    let tool = self.tools.entry(key).or_default();
                    if let Some(id) = call["id"].as_str() {
                        tool.call_id.push_str(id);
                    }
                    if let Some(name) = call["function"]["name"].as_str() {
                        tool.name.push_str(name);
                    }
                    if tool.call_id.len() > 1024 || tool.name.len() > 1024 {
                        return Err(invalid_upstream());
                    }
                    if let Some(arguments) = call["function"]["arguments"].as_str() {
                        let idx = if let Some(idx) = tool.output_index {
                            idx
                        } else {
                            if tool.call_id.is_empty() || tool.name.is_empty() {
                                return Err(invalid_upstream());
                            }
                            let idx = self.next_output_index;
                            self.next_output_index += 1;
                            tool.output_index = Some(idx);
                            tool.item_id = format!("fc_{}", Uuid::new_v4().simple());
                            added = Some((
                                idx,
                                tool.item_id.clone(),
                                tool.call_id.clone(),
                                tool.name.clone(),
                            ));
                            idx
                        };
                        if !arguments.is_empty() {
                            tool.arguments.push_str(arguments);
                            arg_delta = Some((idx, arguments));
                        }
                    }
                }
                if let Some((idx, item_id, call_id, name)) = added {
                    out.extend(self.emit(
                        "response.output_item.added",
                        json!({
                            "output_index": idx,
                            "item": {
                                "id": item_id,
                                "type": "function_call",
                                "status": "in_progress",
                                "call_id": call_id,
                                "name": name,
                                "arguments": ""
                            }
                        }),
                    ));
                }
                if let Some((idx, delta_args)) = arg_delta
                    && let Some(tool) = self.tools.get(&key)
                {
                    write_delta(
                        &mut out,
                        &mut self.sequence,
                        "response.function_call_arguments.delta",
                        &tool.item_id,
                        idx,
                        None,
                        delta_args,
                    )?;
                }
            }
        }
        Ok(out)
    }

    #[allow(clippy::too_many_lines)]
    fn finish(&mut self) -> io::Result<Vec<u8>> {
        if !self.started {
            return Err(invalid_upstream());
        }
        let mut out = Vec::new();
        self.close_reasoning(&mut out);
        self.close_message(&mut out);

        // Emit any tool calls that arrived without argument deltas and close all tool calls.
        let mut pending_adds = Vec::new();
        let mut tool_dones = Vec::new();
        for tool in self.tools.values_mut() {
            let idx = if let Some(idx) = tool.output_index {
                idx
            } else {
                if tool.call_id.is_empty() || tool.name.is_empty() {
                    return Err(invalid_upstream());
                }
                let idx = self.next_output_index;
                self.next_output_index += 1;
                tool.output_index = Some(idx);
                tool.item_id = format!("fc_{}", Uuid::new_v4().simple());
                pending_adds.push((
                    idx,
                    tool.item_id.clone(),
                    tool.call_id.clone(),
                    tool.name.clone(),
                ));
                idx
            };
            tool_dones.push((
                idx,
                tool.item_id.clone(),
                tool.call_id.clone(),
                tool.name.clone(),
                std::mem::take(&mut tool.arguments),
            ));
        }
        for (idx, item_id, call_id, name) in pending_adds {
            out.extend(self.emit(
                "response.output_item.added",
                json!({
                    "output_index": idx,
                    "item": {
                        "id": item_id,
                        "type": "function_call",
                        "status": "in_progress",
                        "call_id": call_id,
                        "name": name,
                        "arguments": ""
                    }
                }),
            ));
        }
        for (idx, item_id, call_id, name, arguments) in &tool_dones {
            out.extend(self.emit(
                "response.function_call_arguments.done",
                json!({
                    "item_id": item_id,
                    "output_index": idx,
                    "arguments": arguments
                }),
            ));
            out.extend(self.emit(
                "response.output_item.done",
                json!({
                    "output_index": idx,
                    "item": {
                        "id": item_id,
                        "type": "function_call",
                        "status": "completed",
                        "call_id": call_id,
                        "name": name,
                        "arguments": arguments
                    }
                }),
            ));
        }

        let (status, incomplete_details) = status_from_finish_reason(self.finish_reason.as_deref());
        let mut items: Vec<(usize, Value)> = Vec::new();
        if let Some(idx) = self.reasoning_index {
            items.push((
                idx,
                json!({
                    "id": self.reasoning_item_id,
                    "type": "reasoning",
                    "status": status,
                    "summary": [],
                    "content": [{"type": "reasoning_text", "text": self.reasoning_text}]
                }),
            ));
        }
        if let Some(idx) = self.message_index {
            items.push((
                idx,
                json!({
                    "id": self.message_item_id,
                    "type": "message",
                    "status": status,
                    "role": "assistant",
                    "content": [{"type": "output_text", "text": self.message_text, "annotations": []}]
                }),
            ));
        }
        for (idx, item_id, call_id, name, arguments) in tool_dones {
            items.push((
                idx,
                json!({
                    "id": item_id,
                    "type": "function_call",
                    "status": status,
                    "call_id": call_id,
                    "name": name,
                    "arguments": arguments
                }),
            ));
        }
        items.sort_by_key(|(idx, _)| *idx);
        let output_items: Vec<Value> = items.into_iter().map(|(_, item)| item).collect();
        let terminal_event = if status == "incomplete" {
            "response.incomplete"
        } else {
            "response.completed"
        };
        let final_response = response_envelope(
            &self.response_id,
            self.created_at,
            &self.model,
            status,
            &incomplete_details,
            &output_items,
            &responses_usage(self.usage),
        );
        out.extend(self.emit(terminal_event, json!({"response": final_response})));
        self.done = true;
        Ok(out)
    }

    fn failed_event(&mut self, code: &str) -> Vec<u8> {
        let id = if self.response_id.is_empty() {
            format!("resp_{}", Uuid::new_v4().simple())
        } else {
            self.response_id.clone()
        };
        let mut failed = response_envelope(
            &id,
            if self.created_at == 0 {
                unix_now()
            } else {
                self.created_at
            },
            &self.model,
            "failed",
            &Value::Null,
            &[],
            &Value::Null,
        );
        let message = match code {
            "rate_limited" => "The service is busy. Wait, then retry the request.",
            "invalid_api_key" => "The API key is no longer active.",
            _ => "The response failed before it was complete.",
        };
        failed["error"] = json!({"code": code, "message": message});
        self.emit("response.failed", json!({"response": failed}))
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use crate::model_response::ModelResponse;

    fn frame(value: &Value) -> Vec<u8> {
        format!("data: {value}\r\n\r\n").into_bytes()
    }

    #[test]
    fn request_translates_reasoning_tools_and_text_format() {
        let body = json!({
            "model": "public",
            "instructions": "Be brief.",
            "reasoning": {"effort": "xhigh", "summary": "concise"},
            "max_output_tokens": 256,
            "text": {"format": {"type": "json_schema", "name": "ans", "schema": {"type": "object"}}},
            "tools": [{"type": "function", "name": "calc", "description": "Calculate",
                "parameters": {"type": "object", "required": ["x"]}, "strict": false}],
            "tool_choice": {"type": "function", "name": "calc"},
            "input": [
                {"type": "message", "role": "user", "content": [
                    {"type": "input_text", "text": "describe"}
                ]},
                {"type": "reasoning", "content": [{"type": "reasoning_text", "text": "step 1"}]},
                {"type": "function_call", "call_id": "call_1", "name": "calc", "arguments": "{}"},
                {"type": "function_call_output", "call_id": "call_1", "output": "42"}
            ]
        });
        let chat = request(body, false).unwrap();

        assert_eq!(
            chat["messages"][0],
            json!({"role": "system", "content": "Be brief."})
        );
        assert_eq!(
            chat["messages"][1]["content"][0],
            json!({"type": "text", "text": "describe"})
        );
        assert_eq!(chat["messages"][2]["role"], "assistant");
        assert_eq!(chat["messages"][2]["reasoning_content"], "step 1");
        assert_eq!(chat["messages"][2]["tool_calls"][0]["id"], "call_1");
        assert_eq!(chat["messages"][3]["role"], "tool");
        assert_eq!(chat["messages"][3]["tool_call_id"], "call_1");
        assert_eq!(chat["reasoning_effort"], "xhigh");
        assert_eq!(
            chat["chat_template_kwargs"],
            json!({"thinking": true, "enable_thinking": true})
        );
        assert_eq!(chat["max_tokens"], 256);
        assert_eq!(chat["response_format"]["type"], "json_schema");
        assert_eq!(
            chat["tools"][0]["function"],
            json!({"name":"calc","description":"Calculate","strict":false,
                "parameters":{"type":"object","required":["x"]}})
        );
        assert_eq!(chat["tool_choice"]["function"]["name"], "calc");
    }

    #[test]
    fn request_handles_all_reasoning_tiers_and_refuses_stateful_fields() {
        for (tier, expected_thinking) in [
            ("none", false),
            ("minimal", true),
            ("low", true),
            ("medium", true),
            ("high", true),
            ("xhigh", true),
            ("max", true),
        ] {
            let chat = request(
                json!({
                    "model": "public",
                    "input": "hi",
                    "reasoning": {"effort": tier}
                }),
                false,
            )
            .unwrap();
            assert_eq!(chat["reasoning_effort"], tier);
            assert_eq!(chat["chat_template_kwargs"]["thinking"], expected_thinking);
        }
        // Null reasoning is ignored without setting reasoning_effort.
        let chat = request(
            json!({"model": "public", "input": "hi", "reasoning": null}),
            false,
        )
        .unwrap();

        assert!(chat.get("reasoning_effort").is_none());
        assert!(chat.get("chat_template_kwargs").is_none());

        // Empty reasoning object defaults effort to medium.
        let chat = request(
            json!({"model": "public", "input": "hi", "reasoning": {}}),
            false,
        )
        .unwrap();

        assert_eq!(chat["reasoning_effort"], "medium");
        assert_eq!(chat["chat_template_kwargs"]["thinking"], true);

        // Stateful fields are refused.
        for bad in [
            json!({"model": "public", "input": "hi", "store": true}),
            json!({"model": "public", "input": "hi", "background": true}),
            json!({"model": "public", "input": "hi", "previous_response_id": "resp_1"}),
            json!({"model": "public", "input": "hi", "conversation": "conv_1"}),
        ] {
            assert!(matches!(
                request(bad, false),
                Err(ResponsesError::Stateful(_))
            ));
        }
    }

    #[test]
    fn streamed_deltas_keep_sequence_numbers_and_escape_text() {
        let mut sequence = 7;
        let mut out = Vec::new();
        let text = "日\n\n\"\\";
        let mut stream = ResponsesStream {
            sequence,
            ..ResponsesStream::default()
        };
        let mut expected = Vec::new();
        for (kind, content_index) in [
            ("response.output_text.delta", Some(0)),
            ("response.reasoning_text.delta", Some(0)),
            ("response.function_call_arguments.delta", None),
        ] {
            write_delta(
                &mut out,
                &mut sequence,
                kind,
                "item",
                2,
                content_index,
                text,
            )
            .unwrap();
            let mut fields = json!({"item_id":"item","output_index":2,"delta":text});
            if let Some(index) = content_index {
                fields["content_index"] = json!(index);
            }
            expected.extend(stream.emit(kind, fields));
        }
        assert_eq!(out, expected);
        assert_eq!(sequence, stream.sequence);
    }

    #[test]
    fn response_and_stream_emit_reasoning_text_and_function_call_items() {
        let upstream = json!({
            "model": "public",
            "choices": [{
                "message": {
                    "reasoning_content": "thought",
                    "content": "answer",
                    "tool_calls": [{"id": "call_1", "type": "function", "function": {"name": "calc", "arguments": "{\"x\":1}"}}]
                },
                "finish_reason": "tool_calls"
            }],
            "usage": {"prompt_tokens": 10, "completion_tokens": 6, "prompt_tokens_details": {"cached_tokens": 4}, "completion_tokens_details": {"reasoning_tokens": 2}}
        });
        let resp = response_from_chat(
            &upstream,
            Observation {
                input: Some(10),
                output: Some(6),
                cached: Some(4),
                reasoning: Some(2),
                final_usage: true,
                model_mismatch: false,
            },
        )
        .unwrap();
        assert_eq!(resp["object"], "response");
        assert_eq!(resp["status"], "completed");
        assert_eq!(resp["output"][0]["type"], "reasoning");
        assert_eq!(resp["output"][0]["content"][0]["text"], "thought");
        assert_eq!(resp["output"][1]["type"], "message");
        assert_eq!(resp["output"][1]["content"][0]["text"], "answer");
        assert_eq!(resp["output"][2]["type"], "function_call");
        assert_eq!(resp["output"][2]["call_id"], "call_1");
        assert_eq!(
            resp["usage"]["output_tokens_details"]["reasoning_tokens"],
            2
        );

        // Stream translation.
        let frames = [
            json!({"model": "public", "choices": [{"delta": {"reasoning_content": "step 1"}}]}),
            json!({"model": "public", "choices": [{"delta": {"content": "hello"}}]}),
            json!({"model": "public", "choices": [{"delta": {"tool_calls": [{"index": 0, "id": "call_1", "function": {"name": "calc", "arguments": "{}"}}]}, "finish_reason": "tool_calls"}]}),
            json!({"model": "public", "choices": [], "usage": {"prompt_tokens": 10, "completion_tokens": 6, "completion_tokens_details": {"reasoning_tokens": 2}}}),
        ];
        let mut input = frames.iter().flat_map(frame).collect::<Vec<_>>();
        input.extend(b"data: [DONE]\r\n\r\n");
        let mut decoder =
            ModelResponse::new("public".into(), true).with_output(ResponsesOutput::new(true));
        let mut out = Vec::new();
        for b in input {
            out.extend(decoder.push(&[b]).unwrap());
        }
        assert!(decoder.stream_done());
        let text = String::from_utf8(out).unwrap();
        assert!(text.contains("event: response.created"));
        assert!(text.contains("event: response.reasoning_text.delta"));
        assert!(text.contains("event: response.reasoning_text.done"));
        assert!(text.contains("event: response.output_text.delta"));
        assert!(text.contains("event: response.output_text.done"));
        assert!(text.contains("event: response.function_call_arguments.delta"));
        assert!(text.contains("event: response.function_call_arguments.done"));
        assert!(text.contains("event: response.completed"));
    }

    #[test]
    fn a_late_upstream_429_is_a_retryable_response_failed_event() {
        let mut response =
            ModelResponse::new("public".into(), true).with_output(ResponsesOutput::new(true));
        let text = String::from_utf8(
            response
                .failure(io::Error::other(
                    crate::model_response::UpstreamErrorEvent {
                        client_error: false,
                        rate_limited: true,
                    },
                ))
                .unwrap(),
        )
        .unwrap();
        assert!(text.contains("event: response.failed"), "{text}");
        assert!(text.contains("\"code\":\"rate_limited\""), "{text}");
        assert!(!text.contains("server_error"), "{text}");
    }

    fn call(id: &str) -> Value {
        json!({"type": "function_call", "call_id": id, "name": "calc", "arguments": "{}"})
    }

    fn tool(id: &str) -> Value {
        json!({"id": id, "type": "function", "function": {"name": "calc", "arguments": "{}"}})
    }

    fn reasoning(text: &str) -> Value {
        json!({"type": "reasoning", "content": [{"type": "reasoning_text", "text": text}]})
    }

    #[test]
    fn reasoning_between_calls_joins_onto_one_assistant_message() {
        let input = json!([
            {"type": "message", "role": "user", "content": "go"},
            reasoning("a"),
            call("c1"),
            reasoning(""),
            call("c2"),
            reasoning("b"),
            reasoning("c"),
            call("c3"),
            call("c4"),
            reasoning("d"),
            call("c5"),
            {"type": "message", "role": "assistant", "content": "hi"},
            reasoning("e"),
            call("c6"),
            reasoning("f"),
            call("c7")
        ]);
        let messages = convert_input(&input, None, false).unwrap();
        assert_eq!(
            serde_json::to_string(&messages).unwrap(),
            serde_json::to_string(&json!([
                {"role": "user", "content": "go"},
                {
                    "role": "assistant",
                    "content": "",
                    "reasoning_content": "a\nb\nc\nd",
                    "tool_calls": [tool("c1"), tool("c2"), tool("c3"), tool("c4"), tool("c5")]
                },
                {
                    "role": "assistant",
                    "content": "hi",
                    "reasoning_content": "e\nf",
                    "tool_calls": [tool("c6"), tool("c7")]
                }
            ]))
            .unwrap()
        );
    }

    #[test]
    fn reasoning_between_calls_accumulates_in_linear_time() {
        // Rebuilding the joined string on every call copies about 128 GiB here;
        // appending copies 32 MiB.
        const PAIRS: usize = 8 * 1024;
        let text = "r".repeat(4 * 1024);
        let mut items = vec![json!({"type": "message", "role": "user", "content": "go"})];
        for index in 0..PAIRS {
            items.push(reasoning(&text));
            items.push(call(&format!("c{index}")));
        }
        let input = Value::Array(items);
        let started = std::time::Instant::now();
        let messages = convert_input(&input, None, false).unwrap();
        let elapsed = started.elapsed();
        let joined = messages[1]["reasoning_content"].as_str().unwrap();
        assert_eq!(joined.len(), PAIRS * (text.len() + 1) - 1);
        assert_eq!(messages[1]["tool_calls"].as_array().unwrap().len(), PAIRS);
        assert!(
            elapsed < std::time::Duration::from_secs(10),
            "convert_input took {elapsed:?}"
        );
    }
}
