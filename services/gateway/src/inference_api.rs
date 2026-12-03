//! API selection and request policy. Transport and admission stay shared.
use crate::{
    messages,
    model_response::{OpenAiOutput, Output},
    responses::{self, ResponsesError},
    settings::UnsupportedParameter,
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

    pub(crate) fn output(self, streaming: bool) -> ClientOutput {
        match self {
            Self::Messages => ClientOutput::Messages(messages::MessagesOutput::new(streaming)),
            Self::Responses => ClientOutput::Responses(responses::ResponsesOutput::new(streaming)),
            _ => ClientOutput::OpenAi(OpenAiOutput),
        }
    }

    /// Return whether a stated policy changed the body.
    pub(crate) fn prepare(self, payload: &mut Value) -> Result<bool, RequestError> {
        match self {
            Self::Messages => {
                *payload = messages::request(payload).map_err(RequestError::Messages)?;
                Ok(true)
            }
            Self::Responses => {
                *payload = responses::request(payload).map_err(RequestError::Responses)?;
                Ok(true)
            }
            Self::ChatCompletions => normalize_chat_request(payload).map_err(RequestError::Chat),
            Self::Completions => Ok(false),
        }
    }

    pub(crate) fn stream_usage(self, payload: &Value, recording: bool) -> bool {
        (recording || matches!(self, Self::Messages | Self::Responses)) && payload["stream"] == true
    }

    pub(crate) fn hide_usage(self, payload: &Value, added: bool) -> bool {
        !matches!(self, Self::Messages | Self::Responses)
            && added
            && payload["stream_options"]["include_usage"] != true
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
}

fn parse_chat_effort(value: &Value) -> Result<ParsedEffort, &'static str> {
    if value.is_boolean() {
        return Err("invalid_reasoning_parameter");
    }
    if let Some(s) = value.as_str() {
        return match s {
            "none" => Ok(ParsedEffort::Tier("none")),
            "minimal" => Ok(ParsedEffort::Tier("minimal")),
            "low" => Ok(ParsedEffort::Tier("low")),
            "medium" => Ok(ParsedEffort::Tier("medium")),
            "high" => Ok(ParsedEffort::Tier("high")),
            "xhigh" => Ok(ParsedEffort::Tier("xhigh")),
            "max" => Ok(ParsedEffort::Tier("max")),
            other => {
                if let Ok(n) = other.trim().parse::<u64>()
                    && (1..=100).contains(&n)
                {
                    Ok(ParsedEffort::Numeric(json!(n)))
                } else if let Ok(f) = other.trim().parse::<f64>()
                    && f.is_finite()
                    && (0.0..=0.99).contains(&f)
                {
                    Ok(ParsedEffort::Numeric(json!(f)))
                } else {
                    Err("invalid_reasoning_parameter")
                }
            }
        };
    }
    if let Some(n) = value.as_u64() {
        if (1..=100).contains(&n) {
            return Ok(ParsedEffort::Numeric(json!(n)));
        }
        return Err("invalid_reasoning_parameter");
    }
    if let Some(f) = value.as_f64()
        && f.is_finite()
        && (0.0..=0.99).contains(&f)
    {
        return Ok(ParsedEffort::Numeric(json!(f)));
    }
    Err("invalid_reasoning_parameter")
}

/// Standardize Chat Completions reasoning controls (`reasoning_effort`,
/// `reasoning`, `thinking`) into the canonical upstream fields (`reasoning_effort`
/// string + `chat_template_kwargs`) so the inference router forwards them
/// unchanged without needing custom schema extensions.
fn normalize_chat_request(payload: &mut Value) -> Result<bool, &'static str> {
    let Some(object) = payload.as_object_mut() else {
        return Ok(false);
    };
    let has_reasoning = object.get("reasoning").is_some_and(|v| !v.is_null());
    let has_thinking = object.get("thinking").is_some_and(|v| !v.is_null());
    let has_effort = object.get("reasoning_effort").is_some_and(|v| !v.is_null());
    if !has_reasoning && !has_thinking && !has_effort {
        return Ok(false);
    }

    let mut effort: Option<ParsedEffort> = None;
    let mut explicit_thinking: Option<bool> = None;

    if let Some(raw_effort) = object.get("reasoning_effort").filter(|v| !v.is_null()) {
        effort = Some(parse_chat_effort(raw_effort)?);
    }

    if has_reasoning && let Some(r) = object.remove("reasoning") {
        let r_obj = r.as_object().ok_or("invalid_reasoning_parameter")?;
        if let Some(raw_e) = r_obj
            .get("effort")
            .or_else(|| r_obj.get("reasoning_effort"))
            .filter(|v| !v.is_null())
        {
            effort = Some(parse_chat_effort(raw_e)?);
        }
        if let Some(enabled) = r_obj
            .get("enabled")
            .or_else(|| r_obj.get("enable"))
            .filter(|v| !v.is_null())
        {
            explicit_thinking = Some(enabled.as_bool().ok_or("invalid_reasoning_parameter")?);
        }
    }

    if has_thinking && let Some(t) = object.remove("thinking") {
        let t_obj = t.as_object().ok_or("invalid_reasoning_parameter")?;
        if let Some(raw_e) = t_obj.get("effort").filter(|v| !v.is_null()) {
            effort = Some(parse_chat_effort(raw_e)?);
        }
        let kind = t_obj
            .get("type")
            .and_then(Value::as_str)
            .ok_or("invalid_reasoning_parameter")?;
        explicit_thinking = Some(match kind {
            "enabled" | "adaptive" => true,
            "disabled" => false,
            _ => return Err("invalid_reasoning_parameter"),
        });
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

    // Explicit opt-in/opt-out (`chat_template_kwargs`, `thinking.type`, or
    // `reasoning.enabled`) wins over the effort-derived default.
    let thinking = ctk_explicit
        .or(explicit_thinking)
        .or_else(|| effort.as_ref().map(|e| !e.is_none()));

    // Write canonical `reasoning_effort` (string tier at top level; numeric
    // budget inside `chat_template_kwargs` so the router never rejects it).
    let mut numeric_effort: Option<Value> = None;
    match effort {
        Some(ParsedEffort::Tier(tier)) => {
            object.insert("reasoning_effort".to_owned(), json!(tier));
        }
        Some(ParsedEffort::Numeric(num)) => {
            object.remove("reasoning_effort");
            numeric_effort = Some(num);
        }
        None => {}
    }

    if thinking.is_some() || numeric_effort.is_some() {
        let ctk = object
            .entry("chat_template_kwargs".to_owned())
            .or_insert_with(|| json!({}));
        let ctk_obj = ctk.as_object_mut().ok_or("invalid_reasoning_parameter")?;
        if let Some(enabled) = thinking {
            ctk_obj.insert("thinking".to_owned(), Value::Bool(enabled));
            ctk_obj.insert("enable_thinking".to_owned(), Value::Bool(enabled));
        }
        if let Some(num) = numeric_effort {
            ctk_obj.entry("reasoning_effort").or_insert(num);
        }
    }

    Ok(true)
}

/// The first configured parameter that the upstream body sets to a refused
/// value: anything but absent, `null`, or one of its `allowed` values. A body
/// that is not a JSON object passes; the upstream rejects it.
pub(crate) fn unsupported_parameter<'a>(
    payload: &Value,
    parameters: &'a [UnsupportedParameter],
) -> Option<&'a str> {
    let object = payload.as_object()?;
    parameters.iter().find_map(|parameter| {
        let value = match object.get(&parameter.name) {
            None | Some(Value::Null) => return None,
            Some(value) => value,
        };
        let allowed = parameter
            .allowed
            .iter()
            .any(|candidate| match (candidate, value) {
                (Value::Number(a), Value::Number(b)) => a.as_f64() == b.as_f64(),
                _ => candidate == value,
            });
        (!allowed).then_some(parameter.name.as_str())
    })
}

/// 400 `unsupported_parameter`. It names the parameter from the gateway
/// settings and never quotes the request's value.
pub(crate) fn unsupported_parameter_response(name: &str) -> Response<Body> {
    tag_error(
        (
            StatusCode::BAD_REQUEST,
            Json(json!({"error":{
                "code":"unsupported_parameter",
                "message":format!("The model does not support the request parameter `{name}` with this value. Remove it."),
            }})),
        )
            .into_response(),
        "unsupported_parameter",
    )
}

/// The selected writer owns only the state needed by that client format.
pub(crate) enum ClientOutput {
    OpenAi(OpenAiOutput),
    Messages(messages::MessagesOutput),
    Responses(responses::ResponsesOutput),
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
        assert!(normalize_chat_request(&mut body).unwrap());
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
        assert!(normalize_chat_request(&mut body).unwrap());
        assert!(body.get("reasoning").is_none());
        assert_eq!(body["reasoning_effort"], "low");
        assert_eq!(body["chat_template_kwargs"]["thinking"], true);

        // Numeric reasoning_effort -> moved to chat_template_kwargs so router accepts it.
        let mut body = json!({
            "model": "public",
            "messages": [{"role": "user", "content": "hi"}],
            "reasoning_effort": 30
        });
        assert!(normalize_chat_request(&mut body).unwrap());
        assert!(body.get("reasoning_effort").is_none());
        assert_eq!(body["chat_template_kwargs"]["reasoning_effort"], 30);
        assert_eq!(body["chat_template_kwargs"]["thinking"], true);

        // Explicit opt-out wins over effort.
        let mut body = json!({
            "model": "public",
            "messages": [{"role": "user", "content": "hi"}],
            "reasoning": {"effort": "low", "enabled": false}
        });
        assert!(normalize_chat_request(&mut body).unwrap());
        assert_eq!(body["chat_template_kwargs"]["thinking"], false);
        assert_eq!(body["chat_template_kwargs"]["enable_thinking"], false);

        let mut body = json!({
            "model": "public",
            "messages": [{"role": "user", "content": "hi"}],
            "reasoning_effort": "high",
            "thinking": {"type": "disabled"}
        });
        assert!(normalize_chat_request(&mut body).unwrap());
        assert_eq!(body["chat_template_kwargs"]["thinking"], false);
        assert_eq!(body["chat_template_kwargs"]["enable_thinking"], false);

        // Null reasoning key is left untouched when normalizing reasoning_effort.
        let mut body = json!({
            "model": "public",
            "messages": [{"role": "user", "content": "hi"}],
            "reasoning": null,
            "reasoning_effort": "high"
        });
        assert!(normalize_chat_request(&mut body).unwrap());
        assert_eq!(body.get("reasoning"), Some(&Value::Null));
        assert_eq!(body["reasoning_effort"], "high");

        // Explicit chat_template_kwargs.enable_thinking=false wins over effort
        // without injecting a conflicting thinking=true.
        let mut body = json!({
            "model": "public",
            "messages": [{"role": "user", "content": "hi"}],
            "reasoning_effort": "high",
            "chat_template_kwargs": {"enable_thinking": false}
        });
        assert!(normalize_chat_request(&mut body).unwrap());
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
                normalize_chat_request(&mut bad).unwrap_err(),
                "invalid_reasoning_parameter"
            );
        }

        // Boolean reasoning_effort is rejected.
        let mut bad = json!({
            "model": "public",
            "messages": [{"role": "user", "content": "hi"}],
            "reasoning_effort": true
        });
        assert_eq!(
            normalize_chat_request(&mut bad).unwrap_err(),
            "invalid_reasoning_parameter"
        );
    }
}
