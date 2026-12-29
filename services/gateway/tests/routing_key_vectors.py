"""Expected values for the routing-key tests in fake_upstream.rs and log_privacy.rs.

Computed with the standard library alone from the derivation that
src/routing_key.rs and the cache-salt functions in src/lib.rs implement. The key
covers the request after the gateway translates it to chat form, so each vector
lists the translated messages.
Run: python3 routing_key_vectors.py
"""

import hashlib
import hmac
import json

FAKE_UPSTREAM_PEPPER = b"fake-upstream-api-key-pepper-001"
OTHER_PEPPER = b"fake-upstream-api-key-pepper-002"
LOG_PRIVACY_PEPPER = bytes([42] * 32)
SECOND_BEARER = "0123456789abcdef" * 16
CHAT_OPENING = (
    '{"model":"deepseek","messages":[{"role":"system","content":"R\u00e9ponds en une ligne.'
    '\\n\\"brief\\"\\u2028\\u0007"},{"role":"assistant"},{"role":"user","content":[{"type":"text",'
    '"text":"Gr\u00fc\u00dfe, \u4e16\u754c","cache_control":{"type":"ephemeral","ttl":1.0}},'
    '{"type":"text","text":"second part"}]},{"role":"assistant","content":"later"}]}'
)
CHAT = json.loads(CHAT_OPENING)["messages"]
RESPONSES = [{"role": "system", "content": "Sois bref."}, {"role": "user", "content": "Name a prime \u2265 7."}]
PARTS = [{"type": "text", "text": "Hi"}, {"type": "text", "text": " there"}]
MESSAGES = [{"role": "system", "content": "Be brief."}, {"role": "user", "content": PARTS}]
PRIVACY = [{"role": "user", "content": "CANARY_7f3a91_PRIVATE_PROMPT_TEXT"}]


def mac(key, message):
    return hmac.new(key, message, hashlib.sha256).digest()


def field(value):
    return len(value).to_bytes(8, "big") + value


def routing_pepper(pepper):
    return mac(pepper, b"\x00confidential.ai/gateway-routing-pepper/v1")


def routing_secret(pepper, bearer):
    return mac(routing_pepper(pepper), bearer.encode())


def opening(messages):
    turns = []
    for message in messages:
        turns.append({"content": message.get("content"), "role": message["role"]})
        if message["role"] == "user":
            break
    document = {"messages": turns, "model": "deepseek"}
    return json.dumps(document, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


def routing_key(pepper, bearer, key_id, messages):
    label = b"confidential.ai/gateway-routing-key/v2"
    message = field(label) + field(key_id.encode()) + field(b"chat") + opening(messages)
    return mac(routing_secret(pepper, bearer), message)[:16].hex()


def cache_salt(bearer, partition_key=None):
    salt = mac(bearer.encode(), b"confidential.ai/gateway-cache-salt/v1").hex()
    if partition_key is None:
        return salt
    label = b"confidential.ai/gateway-cache-partition/v1"
    return mac(salt.encode(), label + len(partition_key).to_bytes(4, "big") + partition_key).hex()


values = {
    "CHAT_KEY": routing_key(FAKE_UPSTREAM_PEPPER, "accepted", "key_record_1", CHAT),
    "RESPONSES_KEY": routing_key(FAKE_UPSTREAM_PEPPER, "accepted", "key_record_1", RESPONSES),
    "MESSAGES_KEY": routing_key(FAKE_UPSTREAM_PEPPER, "accepted", "key_record_1", MESSAGES),
    "SECOND_BEARER_KEY": routing_key(FAKE_UPSTREAM_PEPPER, SECOND_BEARER, "key_record_1", CHAT),
    "OTHER_PEPPER_KEY": routing_key(OTHER_PEPPER, "accepted", "key_record_1", CHAT),
    "ACCEPTED_SALT": cache_salt("accepted"),
    "SECOND_BEARER_SALT": cache_salt(SECOND_BEARER),
    "PARTITIONED_SALT": cache_salt("accepted", b"user-42"),
    "ROUTING_KEY": routing_key(LOG_PRIVACY_PEPPER, "accepted", "key_record_privacy_1", PRIVACY),
    "ROUTING_PEPPER": routing_pepper(LOG_PRIVACY_PEPPER).hex(),
    "ROUTING_SECRET": routing_secret(LOG_PRIVACY_PEPPER, "accepted").hex(),
}
for name, value in values.items():
    print(f'const {name}: &str = "{value}";')
