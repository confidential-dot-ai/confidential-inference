//! The routing key the gateway sends the sglang-router with each inference
//! request.
//!
//! In prefill/decode mode the router's `manual` policy keeps every
//! `X-SMG-Routing-Key` value on one worker, so a conversation's next turn
//! reuses the prefix cache of the worker that served its last turn. A request
//! without the header goes to a random worker.
//!
//! The gateway never forwards a caller's header value. It sends an HMAC, under
//! the caller's routing secret, of the caller's API key ID, the model and the
//! messages up to and including the first user message, which every later
//! turn repeats unchanged. The gateway translates Responses and Messages
//! requests to chat completions before it derives the key.
//!
//! The router therefore never sees a client string or prompt text, and one API
//! key can neither share nor target another key's routing slot.
//!
//! The routing secret is an HMAC of the caller's bearer under the routing
//! pepper, which the key store derives from the API-key pepper. Every gateway
//! process with that pepper gives a conversation the same key.

use axum::http::{HeaderName, HeaderValue};
use hmac::{Hmac, Mac};
use serde::Serialize;
use serde_json::Value;
use sha2::Sha256;

/// The header the router's `manual` policy reads.
pub static HEADER: HeaderName = HeaderName::from_static("x-smg-routing-key");

const CONTEXT: &[u8] = b"confidential.ai/gateway-routing-key/v2";
/// INVARIANT: no bearer equals this (zero byte): the API-key pepper also MACs bearers.
const ROUTING_PEPPER_CONTEXT: &[u8] = b"\0confidential.ai/gateway-routing-pepper/v1";
/// The key is 16 bytes of the HMAC: 32 hex characters.
const KEY_BYTES: usize = 16;

/// Derives each bearer's routing secret.
pub struct RoutingPepper([u8; 32]);

impl RoutingPepper {
    #[must_use]
    pub fn new(api_key_pepper: &[u8]) -> Self {
        Self(hmac_sha256(api_key_pepper, ROUTING_PEPPER_CONTEXT))
    }

    /// The routing keys of one bearer, under its routing secret.
    #[must_use]
    pub fn routing_keys(&self, bearer: &str) -> RoutingKeys {
        RoutingKeys::from_secret(&hmac_sha256(&self.0, bearer.as_bytes()))
    }
}

pub(crate) fn hmac_sha256(key: &[u8], message: &[u8]) -> [u8; 32] {
    let mut mac = new_mac(key);
    mac.update(message);
    mac.finalize().into_bytes().into()
}

pub(crate) fn new_mac(key: &[u8]) -> Hmac<Sha256> {
    Hmac::<Sha256>::new_from_slice(key)
        .unwrap_or_else(|_| unreachable!("HMAC accepts a key of any length"))
}

/// Derives routing keys under one routing secret.
pub struct RoutingKeys {
    /// Keyed with the routing secret and fed the length-prefixed `CONTEXT`.
    base_mac: Hmac<Sha256>,
}

impl RoutingKeys {
    fn from_secret(secret: &[u8; 32]) -> Self {
        let mut base_mac = new_mac(secret);
        base_mac.update(&(CONTEXT.len() as u64).to_be_bytes());
        base_mac.update(CONTEXT);
        Self { base_mac }
    }

    #[cfg(test)]
    fn with_secret(secret: [u8; 32]) -> Self {
        Self::from_secret(&secret)
    }

    /// Derive the key from the conversation opening.
    #[must_use]
    pub fn derive(&self, key_id: &str, route: &str, payload: &Value) -> Option<HeaderValue> {
        match route {
            "/v1/chat/completions" => {
                self.sign_opening(key_id, b"chat", &conversation_opening(payload)?)
            }
            _ => None,
        }
    }

    /// The opening is the final field, so it extends to the end of the
    /// input. Stream it directly into the MAC without a length-counting pass.
    fn sign_opening(
        &self,
        key_id: &str,
        kind: &[u8],
        opening: &impl Serialize,
    ) -> Option<HeaderValue> {
        let mut mac = self.mac(key_id, kind);
        serde_json::to_writer(MacWriter(&mut mac), opening).ok()?;
        Some(Self::key(mac))
    }

    #[cfg(test)]
    fn sign(&self, key_id: &str, kind: &[u8], material: &[u8]) -> HeaderValue {
        let mut mac = self.mac(key_id, kind);
        mac.update(material);
        Self::key(mac)
    }

    // Each prefix field carries its length, so no two inputs share an encoding.
    fn mac(&self, key_id: &str, kind: &[u8]) -> Hmac<Sha256> {
        let mut mac = self.base_mac.clone();
        for field in [key_id.as_bytes(), kind] {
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
    content: &'a Value,
    role: &'a str,
}

#[derive(Serialize)]
struct ChatOpening<'a> {
    messages: Vec<Turn<'a>>,
    model: &'a str,
}

fn conversation_opening(payload: &Value) -> Option<ChatOpening<'_>> {
    let model = payload.get("model")?.as_str()?;
    let mut opening = Vec::new();
    for message in payload.get("messages")?.as_array()? {
        let role = message.get("role")?.as_str()?;
        let content = message.get("content").unwrap_or(&NULL);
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
}
