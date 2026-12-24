//! API selection and request policy. Transport and admission stay shared.
use crate::{
    messages,
    model_response::{IntermediateUsage, OpenAiOutput, Output},
    responses::{self, ResponsesError},
    settings::{DEFAULT_SUPPORTED_PARAMETER_NAMES, SupportedParameter},
};
use axum::{
    Json,
    body::Body,
    http::{Response, StatusCode},
    response::IntoResponse,
};
use serde_json::{Value, json};
use std::io;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Api {
    Completions,
    ChatCompletions,
    Responses,
    Messages,
}

/// A fixed code for a later API-specific error renderer. Never upstream text.
#[derive(Clone, Copy)]
pub(crate) struct ErrorCode(pub(crate) &'static str);

pub(crate) fn tag_error(mut response: Response<Body>, code: &'static str) -> Response<Body> {
    response.extensions_mut().insert(ErrorCode(code));
    response
}

#[derive(Debug)]
pub(crate) struct PreparedRequest {
    pub(crate) exclude_reasoning: bool,
}

pub(crate) enum RequestError {
    Messages(&'static str),
    Responses(ResponsesError),
    Chat(&'static str),
}

impl RequestError {
    pub(crate) fn code(&self) -> &'static str {
        match self {
            Self::Responses(err) => err.code(),
            Self::Messages(code) | Self::Chat(code) => code,
        }
    }
    pub(crate) fn response(self) -> Response<Body> {
        match self {
            Self::Responses(err) => err.response(),
            Self::Messages(code) | Self::Chat(code) => {
                crate::client_error(StatusCode::BAD_REQUEST, code)
            }
        }
    }
}

impl Api {
    pub(crate) fn route(self) -> &'static str {
        match self {
            Self::Completions => "/v1/completions",
            Self::ChatCompletions => "/v1/chat/completions",
            Self::Responses => "/v1/responses",
            Self::Messages => "/v1/messages",
        }
    }
    pub(crate) fn upstream_route(self) -> &'static str {
        match self {
            Self::Messages | Self::Responses => Self::ChatCompletions.route(),
            _ => self.route(),
        }
    }

    /// A fixed, bounded metric label. Never caller data.
    pub(crate) fn metric_label(self) -> &'static str {
        match self {
            Self::Completions => "completions",
            Self::ChatCompletions => "chat_completions",
            Self::Responses => "responses",
            Self::Messages => "messages",
        }
    }

    pub(crate) fn output(self, streaming: bool, exclude_reasoning: bool) -> ClientOutput {
        match self {
            Self::Messages => {
                ClientOutput::Messages(Box::new(messages::MessagesOutput::new(streaming)))
            }
            Self::Responses => {
                ClientOutput::Responses(Box::new(responses::ResponsesOutput::new(streaming)))
            }
            _ => ClientOutput::OpenAi(OpenAiOutput::new(exclude_reasoning, streaming)),
        }
    }

    /// Apply gateway request policies.
    pub(crate) fn prepare(
        self,
        payload: &mut Value,
        allow_images: bool,
    ) -> Result<PreparedRequest, RequestError> {
        let prepared = match self {
            Self::Messages => {
                *payload = messages::request(payload.take(), allow_images)
                    .map_err(RequestError::Messages)?;
                PreparedRequest {
                    exclude_reasoning: false,
                }
            }
            Self::Responses => {
                *payload = responses::request(payload.take(), allow_images)
                    .map_err(RequestError::Responses)?;
                PreparedRequest {
                    exclude_reasoning: false,
                }
            }
            Self::ChatCompletions => {
                prepare_chat_completions(payload, allow_images).map_err(RequestError::Chat)?
            }
            Self::Completions => {
                return Ok(PreparedRequest {
                    exclude_reasoning: false,
                });
            }
        };
        merge_leading_system_messages(payload);
        Ok(prepared)
    }

    pub(crate) fn stream_usage(self, payload: &Value, recording: bool) -> bool {
        (recording || matches!(self, Self::Messages | Self::Responses)) && payload["stream"] == true
    }

    pub(crate) fn hide_usage(self, payload: &Value, added: bool) -> bool {
        !matches!(self, Self::Messages | Self::Responses)
            && added
            && payload["stream_options"]["include_usage"] != true
    }

    /// What the client gets of the per-chunk usage the gateway asks for
    /// (`added`). Read before the gateway sets `continuous_usage_stats`.
    pub(crate) fn intermediate_usage(self, payload: &Value, added: bool) -> IntermediateUsage {
        if !added || payload["stream_options"]["continuous_usage_stats"] == true {
            return IntermediateUsage::Pass;
        }
        match self {
            Self::Completions => IntermediateUsage::Null,
            Self::ChatCompletions => IntermediateUsage::Remove,
            // Their converted events never carry an upstream `usage` object.
            Self::Messages | Self::Responses => IntermediateUsage::Pass,
        }
    }
}

enum ParsedEffort {
    Tier(&'static str),
    Numeric(Value),
}

impl ParsedEffort {
    fn is_none(&self) -> bool {
        matches!(self, Self::Tier("none"))
    }

    fn as_string(&self) -> String {
        match self {
            Self::Tier(tier) => (*tier).to_owned(),
            Self::Numeric(num) => num.to_string(),
        }
    }
}

fn parse_chat_effort(value: &Value, error: &'static str) -> Result<ParsedEffort, &'static str> {
    if value.is_boolean() {
        return Err(error);
    }
    if let Some(s) = value.as_str() {
        return match s.trim() {
            "none" => Ok(ParsedEffort::Tier("none")),
            "minimal" => Ok(ParsedEffort::Tier("minimal")),
            "low" => Ok(ParsedEffort::Tier("low")),
            "medium" => Ok(ParsedEffort::Tier("medium")),
            "high" => Ok(ParsedEffort::Tier("high")),
            "xhigh" => Ok(ParsedEffort::Tier("xhigh")),
            "max" => Ok(ParsedEffort::Tier("max")),
            other => {
                if let Ok(n) = other.parse::<u64>()
                    && (1..=100).contains(&n)
                {
                    Ok(ParsedEffort::Numeric(json!(n)))
                } else if let Ok(f) = other.parse::<f64>()
                    && f.is_finite()
                    && (0.0..=0.99).contains(&f)
                {
                    Ok(ParsedEffort::Numeric(json!(f)))
                } else {
                    Err(error)
                }
            }
        };
    }
    if let Some(n) = value.as_u64() {
        if (1..=100).contains(&n) {
            return Ok(ParsedEffort::Numeric(json!(n)));
        }
        return Err(error);
    }
    if let Some(f) = value.as_f64()
        && f.is_finite()
        && (0.0..=0.99).contains(&f)
    {
        return Ok(ParsedEffort::Numeric(json!(f)));
    }
    Err(error)
}

/// Reject non-text content parts and non-text output modalities on Chat
/// Completions so multimodal payloads never reach the inference worker.
/// Normalizes valid `OpenAI` assistant `refusal` text parts into `text` parts
/// (matching `/v1/responses`), because `sgl-model-gateway` only accepts `text`.
/// Allowed inline image MIME types, matching the engine's `harden_media.py`
/// (`IMAGE_FORMATS = ("JPEG", "PNG", "WEBP", "GIF")`).
pub(crate) fn is_allowed_image_media_type(media_type: &str) -> bool {
    matches!(
        media_type.to_ascii_lowercase().as_str(),
        "image/jpeg" | "image/png" | "image/webp" | "image/gif"
    )
}

/// Check that `data` is a non-empty base64 payload (ASCII base64 alphabet +
/// optional whitespace).
pub(crate) fn is_valid_base64_payload(data: &str) -> bool {
    let mut non_ws = 0usize;
    for byte in data.bytes() {
        if byte.is_ascii_whitespace() {
            continue;
        }
        if !(byte.is_ascii_alphanumeric() || matches!(byte, b'+' | b'/' | b'=')) {
            return false;
        }
        non_ws += 1;
    }
    non_ws > 0
}

/// Validate an inline base64 image `data:` URL (`data:image/<fmt>;base64,<data>`).
/// Rejects remote `http(s)://` URLs, local paths, non-image MIME types, and
/// empty or malformed base64 payloads.
pub(crate) fn is_valid_inline_image_data_url(url: &str) -> bool {
    let Some(rest) = url
        .strip_prefix("data:")
        .or_else(|| url.strip_prefix("DATA:"))
    else {
        return false;
    };
    let Some((header, data)) = rest.split_once(',') else {
        return false;
    };
    let Some((media_type, encoding)) = header.split_once(';') else {
        return false;
    };
    encoding.eq_ignore_ascii_case("base64")
        && is_allowed_image_media_type(media_type.trim())
        && is_valid_base64_payload(data)
}

fn reject_non_text_chat_content(
    object: &mut serde_json::Map<String, Value>,
    allow_images: bool,
) -> Result<(), &'static str> {
    if let Some(messages) = object.get_mut("messages").and_then(Value::as_array_mut) {
        for message in messages {
            let is_assistant = message
                .get("role")
                .and_then(Value::as_str)
                .is_some_and(|r| r.eq_ignore_ascii_case("assistant"));
            match message.get_mut("content") {
                None | Some(Value::Null | Value::String(_)) => {}
                Some(Value::Array(parts)) => {
                    for part in parts {
                        match part.get("type").and_then(Value::as_str) {
                            Some("text") => {}
                            Some("refusal") if is_assistant => {
                                let Some(text) = part
                                    .get("refusal")
                                    .and_then(Value::as_str)
                                    .map(str::to_owned)
                                else {
                                    return Err("invalid_chat_content");
                                };
                                *part = json!({"type": "text", "text": text});
                            }
                            Some("image_url") if allow_images => {
                                let Some(url) = part
                                    .get("image_url")
                                    .and_then(|v| v.get("url"))
                                    .and_then(Value::as_str)
                                else {
                                    return Err("invalid_chat_content");
                                };
                                if !is_valid_inline_image_data_url(url) {
                                    return Err("unsupported_modality");
                                }
                            }
                            Some(_) => return Err("unsupported_modality"),
                            None => return Err("invalid_chat_content"),
                        }
                    }
                }
                Some(_) => return Err("invalid_chat_content"),
            }
        }
    }
    if let Some(modalities) = object.get("modalities").filter(|v| !v.is_null()) {
        let Some(items) = modalities.as_array() else {
            return Err("unsupported_modality");
        };
        if items.is_empty() || items.iter().any(|m| m.as_str() != Some("text")) {
            return Err("unsupported_modality");
        }
    }
    if object.get("audio").is_some_and(|v| !v.is_null()) {
        return Err("unsupported_modality");
    }
    Ok(())
}

/// Normalize Chat Completions reasoning parameters into the canonical upstream
/// fields (`reasoning_effort` string + `chat_template_kwargs`) so
/// `sgl-model-gateway` forwards them cleanly without custom schema extensions.
///
/// Accepts:
/// - `reasoning_effort` as a tier string or finite numeric budget (stringified
///   at top level for `sgl-model-gateway` and preserved numerically in
///   `chat_template_kwargs.reasoning_effort`)
/// - `OpenRouter` `reasoning: { enabled?, enable?, effort?, reasoning_effort?, max_tokens?, exclude? }`
/// - Anthropic/DeepSeek `thinking: { type: "enabled"|"adaptive"|"disabled", effort?, budget_tokens? }`
/// - `OpenRouter` legacy `include_reasoning: bool`
///
/// A body that is not a JSON object passes unchanged; the upstream rejects it.
#[allow(clippy::too_many_lines)]
fn prepare_chat_completions(
    payload: &mut Value,
    allow_images: bool,
) -> Result<PreparedRequest, &'static str> {
    let Some(object) = payload.as_object_mut() else {
        return Ok(PreparedRequest {
            exclude_reasoning: false,
        });
    };

    reject_non_text_chat_content(object, allow_images)?;

    let has_reasoning_effort = object.get("reasoning_effort").is_some_and(|v| !v.is_null());
    let has_reasoning = object.get("reasoning").is_some_and(|v| !v.is_null());
    let has_thinking = object.get("thinking").is_some_and(|v| !v.is_null());
    let has_include_reasoning = object
        .get("include_reasoning")
        .is_some_and(|v| !v.is_null());
    let has_any_key = object.contains_key("reasoning_effort")
        || object.contains_key("reasoning")
        || object.contains_key("thinking")
        || object.contains_key("include_reasoning");

    if !has_any_key {
        return Ok(PreparedRequest {
            exclude_reasoning: false,
        });
    }

    if has_reasoning && (has_reasoning_effort || has_thinking) {
        return Err("conflicting_reasoning_parameters");
    }

    let mut exclude_reasoning = false;
    let mut effort: Option<ParsedEffort> = None;
    let mut explicit_thinking: Option<bool> = None;

    if let Some(raw_effort) = object.get("reasoning_effort").filter(|v| !v.is_null()) {
        effort = Some(parse_chat_effort(
            raw_effort,
            "invalid_reasoning_parameter",
        )?);
    }

    if let Some(reasoning_value) = object.remove("reasoning").filter(|value| !value.is_null()) {
        let r_obj = reasoning_value
            .as_object()
            .ok_or("invalid_reasoning_parameter")?;
        let enabled = match r_obj.get("enabled").or_else(|| r_obj.get("enable")) {
            None | Some(Value::Null) => None,
            Some(Value::Bool(flag)) => Some(*flag),
            Some(_) => return Err("invalid_reasoning_parameter"),
        };
        let exclude = match r_obj.get("exclude") {
            None | Some(Value::Null) => false,
            Some(Value::Bool(flag)) => *flag,
            Some(_) => return Err("invalid_reasoning_parameter"),
        };
        exclude_reasoning |= exclude;

        let r_effort = match r_obj
            .get("effort")
            .or_else(|| r_obj.get("reasoning_effort"))
        {
            None | Some(Value::Null) => None,
            Some(value) => Some(parse_chat_effort(value, "invalid_reasoning_parameter")?),
        };
        let max_tokens = match r_obj.get("max_tokens") {
            None | Some(Value::Null) => None,
            Some(value) => Some(value.as_u64().ok_or("invalid_reasoning_parameter")?),
        };

        if let Some(parsed) = r_effort {
            if enabled == Some(false) && !parsed.is_none() {
                return Err("conflicting_reasoning_parameters");
            }
            effort = Some(parsed);
        } else if enabled == Some(false) || max_tokens == Some(0) {
            effort = Some(ParsedEffort::Tier("none"));
        }
        if let Some(flag) = enabled {
            explicit_thinking = Some(flag);
        } else if let Some(n) = max_tokens {
            explicit_thinking = Some(n > 0);
        }
    }

    if let Some(thinking_value) = object.remove("thinking").filter(|value| !value.is_null()) {
        let t_obj = thinking_value
            .as_object()
            .ok_or("invalid_thinking_parameter")?;
        let kind = t_obj
            .get("type")
            .and_then(Value::as_str)
            .ok_or("invalid_thinking_parameter")?;
        let t_effort = match t_obj.get("effort") {
            None | Some(Value::Null) => None,
            Some(value) => Some(parse_chat_effort(value, "invalid_thinking_parameter")?),
        };
        match kind {
            "disabled" => {
                if t_effort.as_ref().is_some_and(|e| !e.is_none())
                    || effort.as_ref().is_some_and(|e| !e.is_none())
                {
                    return Err("conflicting_reasoning_parameters");
                }
                effort = Some(ParsedEffort::Tier("none"));
                explicit_thinking = Some(false);
            }
            "enabled" | "adaptive" => {
                if let Some(budget) = t_obj.get("budget_tokens").filter(|v| !v.is_null())
                    && budget.as_u64().is_none_or(|n| n == 0)
                {
                    return Err("invalid_thinking_parameter");
                }
                if let Some(parsed) = t_effort {
                    effort = Some(parsed);
                }
                explicit_thinking = Some(true);
            }
            _ => return Err("invalid_thinking_parameter"),
        }
    }

    if let Some(include_value) = object
        .remove("include_reasoning")
        .filter(|value| !value.is_null())
    {
        let include = include_value
            .as_bool()
            .ok_or("invalid_reasoning_parameter")?;
        if !include {
            exclude_reasoning = true;
        } else if !has_reasoning_effort && !has_reasoning && !has_thinking && has_include_reasoning
        {
            let already_set = object
                .get("chat_template_kwargs")
                .and_then(Value::as_object)
                .and_then(|kwargs| {
                    kwargs
                        .get("thinking")
                        .or_else(|| kwargs.get("enable_thinking"))
                })
                .is_some_and(|v| !v.is_null());
            if !already_set {
                explicit_thinking = Some(true);
            }
        }
    }

    // Check explicit `chat_template_kwargs.thinking` / `enable_thinking`
    // before falling back to the effort-derived default, so an explicit
    // opt-out never produces a contradictory `{thinking: true, enable_thinking: false}`.
    let ctk_explicit = object
        .get("chat_template_kwargs")
        .and_then(Value::as_object)
        .and_then(|ctk| {
            ctk.get("thinking")
                .and_then(Value::as_bool)
                .or_else(|| ctk.get("enable_thinking").and_then(Value::as_bool))
        });

    let thinking = ctk_explicit
        .or(explicit_thinking)
        .or_else(|| effort.as_ref().map(|e| !e.is_none()));

    let mut numeric_effort: Option<Value> = None;
    if let Some(parsed) = effort {
        object.insert(
            "reasoning_effort".to_owned(),
            Value::String(parsed.as_string()),
        );
        if let ParsedEffort::Numeric(num) = parsed {
            numeric_effort = Some(num);
        }
    }

    if thinking.is_some() || numeric_effort.is_some() {
        let ctk = object
            .entry("chat_template_kwargs".to_owned())
            .or_insert_with(|| json!({}));
        let ctk_obj = ctk.as_object_mut().ok_or("invalid_chat_template_kwargs")?;
        if let Some(enabled) = thinking {
            ctk_obj.insert("thinking".to_owned(), Value::Bool(enabled));
            ctk_obj.insert("enable_thinking".to_owned(), Value::Bool(enabled));
        }
        if let Some(num) = numeric_effort {
            ctk_obj.entry("reasoning_effort").or_insert(num);
        }
    }

    Ok(PreparedRequest { exclude_reasoning })
}

/// Map the `developer` role to `system` and merge the leading system messages
/// into one, in order. Strict chat templates (Qwen3.5) refuse a system message
/// that is not the first message and do not know `developer`, and Responses
/// clients such as codex send their instructions as several `developer` items.
/// The merged message keeps the first message's other fields; its content is
/// the text of each message, joined by a blank line.
fn merge_leading_system_messages(payload: &mut Value) {
    let Some(messages) = payload.get_mut("messages").and_then(Value::as_array_mut) else {
        return;
    };
    for message in messages.iter_mut() {
        if message.get("role").and_then(Value::as_str) == Some("developer") {
            message["role"] = json!("system");
        }
    }
    let leading = messages
        .iter()
        .take_while(|m| m.get("role").and_then(Value::as_str) == Some("system"))
        .count();
    if leading < 2 {
        return;
    }
    let text = messages[..leading]
        .iter()
        .map(|m| match &m["content"] {
            Value::String(text) => text.clone(),
            Value::Array(parts) => parts
                .iter()
                .filter_map(|part| part.get("text").and_then(Value::as_str))
                .collect(),
            _ => String::new(),
        })
        .filter(|text| !text.is_empty())
        .collect::<Vec<_>>()
        .join("\n\n");
    messages[0]["content"] = json!(text);
    messages.drain(1..leading);
}

/// Keys permitted inside `chat_template_kwargs`. Anything else is refused so
/// callers cannot smuggle arbitrary template-engine arguments to the worker.
const ALLOWED_CHAT_TEMPLATE_KWARGS: &[&str] = &["thinking", "enable_thinking", "reasoning_effort"];

fn valid_chat_template_kwargs(value: &Value) -> bool {
    let Some(object) = value.as_object() else {
        return false;
    };
    object.iter().all(|(key, entry)| {
        ALLOWED_CHAT_TEMPLATE_KWARGS.contains(&key.as_str())
            && matches!(
                entry,
                Value::Null | Value::Bool(_) | Value::Number(_) | Value::String(_)
            )
    })
}

/// Engine-internal or template-injection parameters that are always rejected
/// with 400 `unsupported_parameter` rather than silently stripped.
const REJECTED_ENGINE_PARAMETERS: &[&str] = &[
    "bootstrap_host",
    "bootstrap_pair_key",
    "bootstrap_port",
    "bootstrap_room",
    // `proxy_inference` strips any client-supplied `cache_salt` before
    // `sanitize_parameters` runs and replaces it with the gateway-derived
    // salt; kept here as defense in depth for direct callers.
    "cache_salt",
    "chat_template",
    "custom_logit_processor",
    "custom_params",
    "data_parallel_rank",
    "extra_key",
    "lora_id",
    "lora_path",
    "priority",
    "return_hidden_states",
    "return_logprob",
    "return_routed_experts",
    "rid",
    "routed_dp_rank",
    "sampling_params",
    "session_params",
];

/// Validate and sanitize top-level upstream request parameters against the
/// `supportedParameters` allowlist:
/// - Rejects explicitly dangerous engine-internal parameters (`chat_template`,
///   `lora_path`, `custom_logit_processor`, etc.) when non-null with
///   `Some(name)`.
/// - Rejects allowlisted parameters whose non-null value is not in `allowed`,
///   or `chat_template_kwargs` with disallowed keys, with `Some(name)`.
/// - Strips any other unlisted top-level parameter (including `null`-valued
///   unlisted keys and `OpenAI` SDK / harness fields like `store`, `metadata`,
///   `prompt_cache_key`) before the body is forwarded upstream, so the
///   inference engine only ever receives allowlisted parameters while clients
///   are not broken by benign SDK fields.
///
/// A body that is not a JSON object passes; the upstream rejects it.
pub(crate) fn sanitize_parameters(
    payload: &mut Value,
    parameters: &[SupportedParameter],
) -> Option<String> {
    let object = payload.as_object_mut()?;
    let mut strip_keys = Vec::new();
    for (key, value) in object.iter() {
        if REJECTED_ENGINE_PARAMETERS.contains(&key.as_str()) {
            if value.is_null() {
                strip_keys.push(key.clone());
                continue;
            }
            return Some(key.clone());
        }
        if parameters.is_empty() {
            if !DEFAULT_SUPPORTED_PARAMETER_NAMES.contains(&key.as_str()) {
                strip_keys.push(key.clone());
                continue;
            }
            if value.is_null() {
                continue;
            }
        } else {
            let Some(entry) = parameters.iter().find(|p| p.name == *key) else {
                strip_keys.push(key.clone());
                continue;
            };
            if value.is_null() {
                continue;
            }
            if !entry.allowed.is_empty() {
                let allowed = entry
                    .allowed
                    .iter()
                    .any(|candidate| match (candidate, value) {
                        (Value::Number(a), Value::Number(b)) => a.as_f64() == b.as_f64(),
                        _ => candidate == value,
                    });
                if !allowed {
                    return Some(key.clone());
                }
            }
        }
        if key == "chat_template_kwargs" && !valid_chat_template_kwargs(value) {
            return Some(key.clone());
        }
    }
    for key in strip_keys {
        object.remove(&key);
    }
    None
}

/// 400 `unsupported_parameter`. Names the parameter only when it is a safe
/// lowercase identifier so arbitrary untrusted request keys are never echoed.
pub(crate) fn unsupported_parameter_response(name: &str) -> Response<Body> {
    let safe_name = !name.is_empty()
        && name.len() <= 64
        && name
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'_');
    let message = if safe_name {
        format!(
            "The model does not support the request parameter `{name}` with this value. Remove it."
        )
    } else {
        "The model does not support an unknown request parameter. Remove it.".to_owned()
    };
    tag_error(
        (
            StatusCode::BAD_REQUEST,
            Json(json!({"error":{
                "code":"unsupported_parameter",
                "message":message,
            }})),
        )
            .into_response(),
        "unsupported_parameter",
    )
}

/// The selected writer owns only the state needed by that client format.
pub(crate) enum ClientOutput {
    OpenAi(OpenAiOutput),
    Messages(Box<messages::MessagesOutput>),
    Responses(Box<responses::ResponsesOutput>),
}

impl Output for ClientOutput {
    fn value(
        &mut self,
        value: Value,
        usage: crate::usage::Observation,
        streaming: bool,
        ending: &[u8],
    ) -> io::Result<Vec<u8>> {
        match self {
            Self::OpenAi(output) => output.value(value, usage, streaming, ending),
            Self::Messages(output) => output.value(value, usage, streaming, ending),
            Self::Responses(output) => output.value(value, usage, streaming, ending),
        }
    }
    fn raw(&mut self, bytes: &[u8]) -> io::Result<Vec<u8>> {
        match self {
            Self::OpenAi(output) => output.raw(bytes),
            Self::Messages(output) => output.raw(bytes),
            Self::Responses(output) => output.raw(bytes),
        }
    }
    fn done(&mut self, bytes: &[u8]) -> io::Result<Vec<u8>> {
        match self {
            Self::OpenAi(output) => output.done(bytes),
            Self::Messages(output) => output.done(bytes),
            Self::Responses(output) => output.done(bytes),
        }
    }
    fn finish(&mut self) -> io::Result<Vec<u8>> {
        match self {
            Self::OpenAi(output) => output.finish(),
            Self::Messages(output) => output.finish(),
            Self::Responses(output) => output.finish(),
        }
    }
    fn failure(&mut self, error: io::Error) -> io::Result<Vec<u8>> {
        match self {
            Self::OpenAi(output) => output.failure(error),
            Self::Messages(output) => output.failure(error),
            Self::Responses(output) => output.failure(error),
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn chat_reasoning_inputs_normalize_to_router_safe_fields() {
        // Top-level thinking object -> chat_template_kwargs + removed from top level.
        let mut body = json!({
            "model": "public",
            "messages": [{"role": "user", "content": "hi"}],
            "thinking": {"type": "enabled", "effort": "high"}
        });
        prepare_chat_completions(&mut body, false).unwrap();
        assert!(body.get("thinking").is_none());
        assert_eq!(body["reasoning_effort"], "high");
        assert_eq!(
            body["chat_template_kwargs"],
            json!({"thinking": true, "enable_thinking": true})
        );

        // Top-level reasoning object -> chat_template_kwargs + reasoning_effort.
        let mut body = json!({
            "model": "public",
            "messages": [{"role": "user", "content": "hi"}],
            "reasoning": {"effort": "low"}
        });
        prepare_chat_completions(&mut body, false).unwrap();
        assert!(body.get("reasoning").is_none());
        assert_eq!(body["reasoning_effort"], "low");
        assert_eq!(body["chat_template_kwargs"]["thinking"], true);

        // Numeric reasoning_effort -> stringified at top level and preserved in chat_template_kwargs.
        let mut body = json!({
            "model": "public",
            "messages": [{"role": "user", "content": "hi"}],
            "reasoning_effort": 30
        });
        prepare_chat_completions(&mut body, false).unwrap();
        assert_eq!(body["reasoning_effort"], "30");
        assert_eq!(body["chat_template_kwargs"]["reasoning_effort"], 30);
        assert_eq!(body["chat_template_kwargs"]["thinking"], true);

        // Conflicting opt-out + non-none effort is rejected.
        let mut body = json!({
            "model": "public",
            "messages": [{"role": "user", "content": "hi"}],
            "reasoning": {"effort": "low", "enabled": false}
        });
        assert_eq!(
            prepare_chat_completions(&mut body, false).unwrap_err(),
            "conflicting_reasoning_parameters"
        );

        let mut body = json!({
            "model": "public",
            "messages": [{"role": "user", "content": "hi"}],
            "reasoning_effort": "high",
            "thinking": {"type": "disabled"}
        });
        assert_eq!(
            prepare_chat_completions(&mut body, false).unwrap_err(),
            "conflicting_reasoning_parameters"
        );

        // Null reasoning key does not conflict with reasoning_effort.
        let mut body = json!({
            "model": "public",
            "messages": [{"role": "user", "content": "hi"}],
            "reasoning": null,
            "reasoning_effort": "high"
        });
        prepare_chat_completions(&mut body, false).unwrap();
        assert_eq!(body["reasoning_effort"], "high");

        // Explicit chat_template_kwargs.enable_thinking=false wins over effort
        // without injecting a conflicting thinking=true.
        let mut body = json!({
            "model": "public",
            "messages": [{"role": "user", "content": "hi"}],
            "reasoning_effort": "high",
            "chat_template_kwargs": {"enable_thinking": false}
        });
        prepare_chat_completions(&mut body, false).unwrap();
        assert_eq!(body["chat_template_kwargs"]["thinking"], false);
        assert_eq!(body["chat_template_kwargs"]["enable_thinking"], false);

        // Empty or unknown thinking.type is rejected.
        for bad_thinking in [json!({}), json!({"type": "unknown"})] {
            let mut bad = json!({
                "model": "public",
                "messages": [{"role": "user", "content": "hi"}],
                "thinking": bad_thinking
            });
            assert_eq!(
                prepare_chat_completions(&mut bad, false).unwrap_err(),
                "invalid_thinking_parameter"
            );
        }

        // Boolean reasoning_effort is rejected.
        let mut bad = json!({
            "model": "public",
            "messages": [{"role": "user", "content": "hi"}],
            "reasoning_effort": true
        });
        assert_eq!(
            prepare_chat_completions(&mut bad, false).unwrap_err(),
            "invalid_reasoning_parameter"
        );
    }

    #[test]
    fn leading_system_and_developer_messages_merge_into_one_system_message() {
        // codex: instructions as two developer items, then user items.
        let mut body = json!({
            "model": "public",
            "instructions": "Be brief.",
            "input": [
                {"type": "message", "role": "developer", "content": [
                    {"type": "input_text", "text": "Sandbox: read-only."}
                ]},
                {"type": "message", "role": "developer", "content": "Use tools."},
                {"type": "message", "role": "user", "content": "hi"},
                {"type": "message", "role": "user", "content": "again"}
            ]
        });
        assert!(Api::Responses.prepare(&mut body, false).is_ok());
        assert_eq!(
            body["messages"],
            json!([
                {"role": "system", "content": "Be brief.\n\nSandbox: read-only.\n\nUse tools."},
                {"role": "user", "content": "hi"},
                {"role": "user", "content": "again"}
            ])
        );

        let mut body = json!({
            "model": "public",
            "messages": [
                {"role": "developer", "content": "a"},
                {"role": "system", "name": "x", "content": [{"type": "text", "text": "b"}]},
                {"role": "user", "content": "hi"},
                {"role": "developer", "content": "later"}
            ]
        });
        assert!(Api::ChatCompletions.prepare(&mut body, false).is_ok());
        assert_eq!(
            body["messages"],
            json!([
                {"role": "system", "content": "a\n\nb"},
                {"role": "user", "content": "hi"},
                {"role": "system", "content": "later"}
            ])
        );

        let mut body = json!({
            "model": "public",
            "max_tokens": 16,
            "system": "s",
            "messages": [
                {"role": "developer", "content": "d"},
                {"role": "user", "content": "hi"}
            ]
        });
        assert!(Api::Messages.prepare(&mut body, false).is_ok());
        assert_eq!(body["messages"][0]["role"], "system");
        assert_eq!(body["messages"][0]["content"], "s\n\nd");
        assert_eq!(body["messages"][1]["role"], "user");
        assert_eq!(body["messages"].as_array().unwrap().len(), 2);

        // One system message passes unchanged.
        let single = json!([
            {"role": "system", "content": [{"type": "text", "text": "s"}]},
            {"role": "user", "content": "hi"}
        ]);
        let mut body = json!({"model": "public", "messages": single.clone()});
        assert!(Api::ChatCompletions.prepare(&mut body, false).is_ok());
        assert_eq!(body["messages"], single);
    }

    #[test]
    fn inline_base64_images_allowed_when_enabled_and_remote_urls_rejected() {
        let png = "data:image/png;base64,iVBORw0KGgo=";

        // Chat Completions: rejected when allow_images=false, accepted when allow_images=true.
        let chat_payload = json!({
            "model": "vision",
            "messages": [{
                "role": "user",
                "content": [
                    {"type": "text", "text": "describe"},
                    {"type": "image_url", "image_url": {"url": png}}
                ]
            }]
        });
        assert!(
            Api::ChatCompletions
                .prepare(&mut chat_payload.clone(), false)
                .is_err()
        );
        assert!(
            Api::ChatCompletions
                .prepare(&mut chat_payload.clone(), true)
                .is_ok()
        );

        // Remote URLs and non-image MIME types are always rejected even when allow_images=true.
        for bad_url in [
            "https://example.com/a.png",
            "file:///etc/passwd",
            "data:image/svg+xml;base64,PHN2Zz4=",
            "data:image/png;base64,",
        ] {
            let mut bad = json!({
                "model": "vision",
                "messages": [{
                    "role": "user",
                    "content": [{"type": "image_url", "image_url": {"url": bad_url}}]
                }]
            });
            assert!(Api::ChatCompletions.prepare(&mut bad, true).is_err());
        }

        // Responses API: translates input_image -> image_url when enabled.
        let mut resp = json!({
            "model": "vision",
            "input": [{
                "type": "message",
                "role": "user",
                "content": [
                    {"type": "input_text", "text": "what is this"},
                    {"type": "input_image", "image_url": png, "detail": "high"}
                ]
            }]
        });
        assert!(Api::Responses.prepare(&mut resp.clone(), false).is_err());
        assert!(Api::Responses.prepare(&mut resp, true).is_ok());
        assert_eq!(
            resp["messages"][0]["content"][1],
            json!({"type": "image_url", "image_url": {"url": png, "detail": "high"}})
        );

        // Anthropic Messages API: translates base64 image -> image_url when enabled, rejects url source.
        let mut msg = json!({
            "model": "vision",
            "max_tokens": 32,
            "messages": [{
                "role": "user",
                "content": [
                    {"type": "text", "text": "what is this"},
                    {"type": "image", "source": {"type": "base64", "media_type": "image/png", "data": "iVBORw0KGgo="}}
                ]
            }]
        });
        assert!(Api::Messages.prepare(&mut msg.clone(), false).is_err());
        assert!(Api::Messages.prepare(&mut msg, true).is_ok());
        assert_eq!(
            msg["messages"][0]["content"][1],
            json!({"type": "image_url", "image_url": {"url": png}})
        );

        let mut msg_url = json!({
            "model": "vision",
            "max_tokens": 32,
            "messages": [{
                "role": "user",
                "content": [
                    {"type": "image", "source": {"type": "url", "url": "https://example.com/a.png"}}
                ]
            }]
        });
        assert!(Api::Messages.prepare(&mut msg_url, true).is_err());
    }
}
