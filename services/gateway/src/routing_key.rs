//! The routing key the gateway sends the sglang-router with each inference
//! request.
//!
//! In prefill/decode mode the router's `manual` policy keeps every
//! `X-SMG-Routing-Key` value on one worker, so a conversation's next turn
//! reuses the prefix cache of the worker that served its last turn. A request
//! without the header goes to a random worker.
//!
//! The gateway never forwards a caller's header value. It sends an HMAC, under
//! a secret drawn at process start, of the caller's API key ID and one of:
//!
//! - for chat completions, the model and the messages up to and including
//!   the first user message, which every later turn repeats unchanged;
//! - for stateless Responses, the model, instructions and input up to and
//!   including the first user message. A string input is one user message.
//!
//! The router therefore never sees a client string or prompt text, and one API
//! key can neither share nor target another key's routing slot. A gateway
//! restart draws a new secret, so each conversation is assigned a worker
//! again; replicas would each assign their own.

use axum::http::{HeaderName, HeaderValue};
use hmac::{Hmac, Mac};
use serde::Serialize;
use serde_json::Value;
use sha2::Sha256;

/// The header the router's `manual` policy reads.
pub static HEADER: HeaderName = HeaderName::from_static("x-smg-routing-key");

const CONTEXT: &[u8] = b"confidential.ai/gateway-routing-key/v1";
/// The key is 16 bytes of the HMAC: 32 hex characters.
const KEY_BYTES: usize = 16;

/// Derives routing keys under one secret.
pub struct RoutingKeys {
    secret: [u8; 32],
}

impl RoutingKeys {
    /// Draw a new secret from the operating system.
    ///
    /// # Errors
    ///
    /// Returns an error when the operating system has no randomness.
    pub fn generate() -> Result<Self, getrandom::Error> {
        let mut secret = [0; 32];
        getrandom::fill(&mut secret)?;
        Ok(Self { secret })
    }

    #[cfg(test)]
    fn with_secret(secret: [u8; 32]) -> Self {
        Self { secret }
    }

    /// Derive the key from the conversation opening.
    #[must_use]
    pub fn derive(&self, key_id: &str, route: &str, payload: &Value) -> Option<HeaderValue> {
        match route {
            "/v1/chat/completions" => {
                self.sign_opening(key_id, b"chat", &conversation_opening(payload)?)
            }
            "/v1/responses" => {
                self.sign_opening(key_id, b"responses", &responses_opening(payload)?)
            }
            _ => None,
        }
    }

    /// Sign the JSON of an opening without a copy of it: the opening of a
    /// 1M-token request can be most of its body. The JSON is written twice,
    /// first to count its length, which the MAC takes before the bytes.
    fn sign_opening(
        &self,
        key_id: &str,
        kind: &[u8],
        opening: &impl Serialize,
    ) -> Option<HeaderValue> {
        let mut counter = Counter(0);
        serde_json::to_writer(&mut counter, opening).ok()?;
        let mut mac = self.mac(key_id, kind);
        mac.update(&counter.0.to_be_bytes());
        serde_json::to_writer(MacWriter(&mut mac), opening).ok()?;
        Some(Self::key(mac))
    }

    #[cfg(test)]
    fn sign(&self, key_id: &str, kind: &[u8], material: &[u8]) -> HeaderValue {
        let mut mac = self.mac(key_id, kind);
        mac.update(&(material.len() as u64).to_be_bytes());
        mac.update(material);
        Self::key(mac)
    }

    // Each field carries its length, so no two inputs share an encoding.
    fn mac(&self, key_id: &str, kind: &[u8]) -> Hmac<Sha256> {
        let mut mac = Hmac::<Sha256>::new_from_slice(&self.secret)
            .unwrap_or_else(|_| unreachable!("HMAC accepts a key of any length"));
        for field in [CONTEXT, key_id.as_bytes(), kind] {
            mac.update(&(field.len() as u64).to_be_bytes());
            mac.update(field);
        }
        mac
    }

    fn key(mac: Hmac<Sha256>) -> HeaderValue {
        let digest = mac.finalize().into_bytes();
        HeaderValue::from_str(&hex::encode(&digest[..KEY_BYTES]))
            .unwrap_or_else(|_| unreachable!("hex is a valid header value"))
    }
}

/// Counts the bytes written to it.
struct Counter(u64);

impl std::io::Write for Counter {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0 += bytes.len() as u64;
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// Feeds the bytes written to it into a MAC.
struct MacWriter<'a>(&'a mut Hmac<Sha256>);

impl std::io::Write for MacWriter<'_> {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0.update(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

static NULL: Value = Value::Null;

/// One message of an opening. The fields are in key order, so the JSON is
/// the JSON `serde_json` writes for a `Value` with these keys.
#[derive(Serialize)]
struct Turn<'a> {
    content: Content<'a>,
    role: &'a str,
}

#[derive(Serialize)]
#[serde(untagged)]
enum Content<'a> {
    Value(&'a Value),
    Text(&'a str),
}

#[derive(Serialize)]
struct ChatOpening<'a> {
    messages: Vec<Turn<'a>>,
    model: &'a str,
}

#[derive(Serialize)]
struct ResponsesOpening<'a> {
    input: Vec<Turn<'a>>,
    instructions: &'a Value,
    model: &'a str,
}

fn conversation_opening(payload: &Value) -> Option<ChatOpening<'_>> {
    let model = payload.get("model")?.as_str()?;
    let mut opening = Vec::new();
    for message in payload.get("messages")?.as_array()? {
        let role = message.get("role")?.as_str()?;
        let content = Content::Value(message.get("content").unwrap_or(&NULL));
        opening.push(Turn { content, role });
        if role == "user" {
            return Some(ChatOpening {
                messages: opening,
                model,
            });
        }
    }
    None
}

/// The model, the instructions, and each input item's role and content, up
/// to and including the first user message of a Responses API request.
fn responses_opening(payload: &Value) -> Option<ResponsesOpening<'_>> {
    let model = payload.get("model")?.as_str()?;
    let instructions = payload.get("instructions").unwrap_or(&NULL);
    let first_user = |input| {
        Some(ResponsesOpening {
            input,
            instructions,
            model,
        })
    };
    let input = payload.get("input")?;
    if let Some(text) = input.as_str() {
        return first_user(vec![Turn {
            content: Content::Text(text),
            role: "user",
        }]);
    }
    let mut opening = Vec::new();
    for item in input.as_array()? {
        let role = item.get("role")?.as_str()?;
        let content = Content::Value(item.get("content").unwrap_or(&NULL));
        opening.push(Turn { content, role });
        if role == "user" {
            return first_user(opening);
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    /// The borrowed openings sign the same JSON as a `Value` of the same
    /// keys, so the encoding still sorts the keys.
    #[test]
    fn the_borrowed_opening_signs_the_sorted_json() {
        let keys = keys();
        let sign = |kind: &[u8], value: &Value| {
            Some(keys.sign("key", kind, &serde_json::to_vec(value).unwrap_or_default()))
        };
        let chat = json!({"model": "m", "messages": [
            {"content": "s", "role": "system", "name": "x"},
            {"role": "user", "content": [{"type": "text", "text": "hello"}]},
            {"role": "assistant", "content": "later"},
        ]});
        let expected = json!({"model": "m", "messages": [
            {"role": "system", "content": "s"},
            {"role": "user", "content": [{"type": "text", "text": "hello"}]},
        ]});
        assert_eq!(keys.derive("key", CHAT, &chat), sign(b"chat", &expected));
        let responses = json!({"model": "m", "input": [{"role": "user"}]});
        let expected = json!({"model": "m", "instructions": null, "input": [
            {"role": "user", "content": null},
        ]});
        assert_eq!(
            keys.derive("key", "/v1/responses", &responses),
            sign(b"responses", &expected)
        );
        let text = json!({"model": "m", "instructions": "i", "input": "hi"});
        let expected = json!({"model": "m", "instructions": "i", "input": [
            {"role": "user", "content": "hi"},
        ]});
        assert_eq!(
            keys.derive("key", "/v1/responses", &text),
            sign(b"responses", &expected)
        );
    }

    const CHAT: &str = "/v1/chat/completions";

    fn keys() -> RoutingKeys {
        RoutingKeys::with_secret([7; 32])
    }

    fn turn(messages: &Value) -> Value {
        json!({"model": "deepseek", "messages": messages})
    }

    fn derive(route: &str, payload: &Value) -> Option<HeaderValue> {
        keys().derive("key_record_1", route, payload)
    }

    #[test]
    fn every_turn_of_a_conversation_gets_one_key() {
        let first = turn(&json!([
            {"role": "system", "content": "You are terse."},
            {"role": "user", "content": "Name a prime."}
        ]));
        let second = turn(&json!([
            {"role": "system", "content": "You are terse."},
            {"role": "user", "content": "Name a prime."},
            {"role": "assistant", "content": "7"},
            {"role": "user", "content": "Another."}
        ]));
        let key = derive(CHAT, &first);
        assert!(key.is_some());
        assert_eq!(key, derive(CHAT, &second));
        let other = turn(&json!([
            {"role": "system", "content": "You are terse."},
            {"role": "user", "content": "Name a colour."}
        ]));
        assert_ne!(key, derive(CHAT, &other));
    }

    #[test]
    fn the_key_is_32_hex_characters_without_the_material() {
        let payload = turn(&json!([{"role": "user", "content": "conversation-42"}]));
        let key = derive(CHAT, &payload).unwrap_or_else(|| unreachable!());
        let text = key.to_str().unwrap_or_else(|_| unreachable!());
        assert_eq!(text.len(), 32);
        assert!(text.bytes().all(|byte| byte.is_ascii_hexdigit()));
        assert!(!text.contains("conversation"));
    }

    #[test]
    fn api_keys_never_share_a_key() {
        let payload = turn(&json!([{"role": "user", "content": "hello"}]));
        let first = keys().derive("key_record_1", CHAT, &payload);
        let second = keys().derive("key_record_2", CHAT, &payload);
        assert!(first.is_some());
        assert_ne!(first, second);
    }

    #[test]
    fn secrets_never_share_a_key() {
        let payload = turn(&json!([{"role": "user", "content": "hello"}]));
        assert_ne!(
            keys().derive("key_record_1", CHAT, &payload),
            RoutingKeys::with_secret([8; 32]).derive("key_record_1", CHAT, &payload)
        );
    }

    #[test]
    fn no_key_when_nothing_identifies_the_conversation() {
        let prompt = json!({"model": "deepseek", "prompt": "x"});
        assert_eq!(derive("/v1/completions", &prompt), None);
        for payload in [
            json!({"model": "deepseek"}),
            json!({"model": "deepseek", "messages": []}),
            json!({"model": "deepseek", "messages": "hello"}),
            json!({"model": "deepseek", "messages": [{"role": "system", "content": "only"}]}),
            json!({"model": "deepseek", "messages": [{"content": "no role"}]}),
            json!({"messages": [{"role": "user", "content": "no model"}]}),
        ] {
            assert_eq!(derive(CHAT, &payload), None, "{payload}");
        }
    }

    #[test]
    fn the_key_ignores_the_order_of_the_callers_json_keys() {
        let first: Value = serde_json::from_str(
            r#"{"model":"deepseek","messages":[{"role":"user","content":[{"type":"text","text":"hi"}]}]}"#,
        )
        .unwrap_or_else(|_| unreachable!());
        let second: Value = serde_json::from_str(
            r#"{"messages":[{"content":[{"text":"hi","type":"text"}],"role":"user"}],"model":"deepseek"}"#,
        )
        .unwrap_or_else(|_| unreachable!());
        assert_eq!(derive(CHAT, &first), derive(CHAT, &second));
    }

    #[test]
    fn the_model_and_the_opening_change_the_key() {
        let base = turn(&json!([
            {"role": "system", "content": "a"},
            {"role": "user", "content": "b"}
        ]));
        let other_model = json!({"model": "other", "messages": base["messages"]});
        let other_system = turn(&json!([
            {"role": "system", "content": "A"},
            {"role": "user", "content": "b"}
        ]));
        let key = derive(CHAT, &base);
        assert_ne!(key, derive(CHAT, &other_model));
        assert_ne!(key, derive(CHAT, &other_system));
    }

    #[test]
    fn every_turn_of_a_responses_conversation_gets_one_key() {
        const RESPONSES: &str = "/v1/responses";
        let first =
            json!({"model": "deepseek", "instructions": "Be terse.", "input": "Name a prime."});
        let second = json!({"model": "deepseek", "instructions": "Be terse.", "input": [
            {"role": "user", "content": "Name a prime."},
            {"type": "message", "role": "assistant", "content": [{"type": "output_text", "text": "7"}]},
            {"role": "user", "content": "Another."}
        ]});
        let key = derive(RESPONSES, &first);
        assert!(key.is_some());
        assert_eq!(key, derive(RESPONSES, &second));
        let other =
            json!({"model": "deepseek", "instructions": "Be verbose.", "input": "Name a prime."});
        assert_ne!(key, derive(RESPONSES, &other));
        // The kind keeps a Responses key apart from a chat key.
        let chat = turn(&json!([{"role": "user", "content": "Name a prime."}]));
        assert_ne!(key, derive(CHAT, &chat));
        for payload in [
            json!({"model": "deepseek"}),
            json!({"model": "deepseek", "input": []}),
            json!({"model": "deepseek", "input": [{"type": "function_call_output", "output": "x"}]}),
            json!({"input": "no model"}),
        ] {
            assert_eq!(derive(RESPONSES, &payload), None, "{payload}");
        }
    }
}
