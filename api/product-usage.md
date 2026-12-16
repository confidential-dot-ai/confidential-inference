# Product usage events

The gateway reports one usage event per request. It keeps no usage on disk. The admin stores the events and computes all totals.

## Event

One event describes one completed, failed, cancelled, or interrupted request. The gateway records it when the request ends.

| Field | Type | Meaning |
| --- | --- | --- |
| `request_id` | string | A fresh lowercase UUIDv4 per event. It is never the caller's `x-request-id`, so a caller cannot make two requests collide. |
| `key_id` | string | The registry key ID that authenticated the request. |
| `requested_model` | string | The model the caller requested. It must be a model of the usage configuration. |
| `outcome` | string | `completed`, `failed`, `cancelled`, or `interrupted`. |
| `final_usage` | boolean | The upstream sent its final usage report. |
| `input_tokens` | integer or null | Null when not observed. |
| `output_tokens` | integer or null | Null when not observed. |
| `cached_input_tokens` | integer or null | Part of `input_tokens`, never added again. |
| `reasoning_tokens` | integer or null | Part of `output_tokens`, never added again. |
| `ended_at_ms` | integer | Request end, Unix milliseconds. |
| `producer_instance` | string | `gateway-<uuid>`, new for each gateway process. |

The event has exactly these fields. Null means not observed; zero is a measured zero. The served model, model revision, producer, environment, cluster, and key realm are not event fields. The admin takes them from the token's binding.

## Delivery

The gateway keeps events in an in-memory queue of at most 100,000 events. When the queue is full, the gateway drops the oldest event, keeps serving, and counts the drop in `gateway_usage_events_dropped_total`.

Every five seconds the gateway sends the queue in batches of at most 500 events, one batch at a time: `POST <endpoint>` with `Authorization: Bearer <token>` and the body `{"events":[...]}`. Any 2xx response delivers the batch. On any other result the events stay queued, and the delay doubles up to 60 seconds. Redirects are disabled. TLS verifies the receiver. On shutdown, after the HTTP drain, the gateway sends the remaining events for up to 20 seconds.

Delivery is at least once. A batch may arrive more than once after a timeout or a lost response. The admin stores each `request_id` once, so a repeated event is not counted again. Events still queued when a gateway process ends without a flush are lost.

## Receiver

The admin authenticates the token and maps it to one binding: producer, environment, cluster, key realm, and approved models. A batch has at most 500 events and 262,144 bytes.

The admin drops and counts an invalid event: a missing or extra field, a `request_id` that is not a UUIDv4, an unknown requested model, a negative or non-integer token count, `cached_input_tokens` above `input_tokens`, `reasoning_tokens` above `output_tokens`, or an `ended_at_ms` more than five minutes in the future. Other events of the batch are stored.

A well-formed batch answers `200` with `{"received":N,"inserted":N,"rejected":N}`. `inserted` excludes events already stored. A missing or unknown token answers `401`. An oversized batch answers `413`. A malformed envelope answers `400`. A storage failure answers `503`, and the gateway retries.

## Totals

The admin computes totals from the stored events by minute of `ended_at_ms`, producer, key, and model. The request count equals the sum of outcome counts and the sum of usage completeness counts. A request has complete usage when `final_usage` is true and both input and output tokens are known, partial usage when it is not complete but input or output tokens are known, and unavailable usage when neither input nor output tokens are known. Known-token counts distinguish missing observations from measured zeros. Usage completeness is independent of outcome.

## Configuration

The Trust Authority secret `/confidential-inference/gateway/product-usage` supplies `endpoint` (the HTTPS ingest URL), `token`, optional `tls_ca_pem` (when set, the only trusted CA), optional `connect_address`, and `models` (each requested model with its served model and model revision). The origin of `endpoint` also serves the key snapshot the gateway pulls (see `gateway-admin.openapi.json`). The secret is never a public ConfigMap or a Kubernetes Secret. No credential enters an event or an error log.

The gateway reports `gateway_usage_events_pending`, `gateway_usage_events_dropped_total`, and `gateway_usage_send_failed_total{reason}`.

## Accounting limits

Streaming usage is requested internally even when callers omit it. Injected final usage frames are removed when the caller did not request them. Collection handles split bytes and records final cumulative totals once. Disconnects, missing final usage, and router retries limit gateway-observed accounting. This interface does not claim complete accounting of all GPU work.

Prompts, response content, plaintext keys, arbitrary headers, caller metadata, and exception text are not permitted fields. Reports expose only approved usage fields and completeness, never registry verifier material.

## Confidential Cloud usage reports

With `gateway.keySource: cloud` and `gateway.usage.enabled`, the same events go to Confidential Cloud instead of the admin (`services/gateway/src/cloud_usage.rs`). The gateway posts to `/inference/usage` on `gateway.cloud.usageUrl`, a bare `https://` origin (the schema refuses a path), with the TLS client certificate of its reporter key, an Ed25519 key derived from the operator-written secret `/confidential-inference/gateway/usage-reporter`. `gateway.usage.models` must list every requested model, as with the admin (another is refused `usage_capacity`); Cloud reports carry only the requested model, so its `served_model` and `model_revision` are not sent. The body is `{"requests": [...]}`, at most `MAX_BATCH_EVENTS` (500, `services/gateway/src/usage.rs`) a batch, each request:

| Field | Meaning |
| --- | --- |
| `id` | The event's `request_id`. Cloud records a request once by its id, with no time window, so a batch may be sent again at any later time. |
| `key` | The Cloud key record ID (`ik-...`). |
| `model` | The requested model. |
| `location` | `gateway.cloud.location`. |
| `startedAt`, `finishedAt` | RFC 3339 times of the request. For a request cut off by a client disconnect or shutdown, `finishedAt` is when the gateway stopped observing it. |
| `inputTokens` | Input tokens without the cached ones. |
| `cachedInputTokens`, `outputTokens` | As observed; unobserved counts are 0. |

The gateway builds each report from these fields only, not from the admin event, so a field added to the admin event never reaches Cloud; Cloud's ingest should ignore fields it does not know, for forward compatibility. An event with no tokens is not sent, since Cloud refuses it: it takes a place in its batch (so a report can hold fewer requests than the batch, or none) and is acknowledged with the batch, uncounted, since it carries no usage. Until then it counts in `gateway_usage_events_pending`. Any `2xx` delivers the batch, as with the admin; its answer only lists refused requests, and an answer that is not Cloud's (no `refused` list, an empty `200`, over 256 KiB, not JSON; only a `204` may be empty) is logged ("the usage report answer was unreadable") and counted in `gateway_usage_send_failed_total{reason="unreadable_answer"}`, and the batch is still acknowledged: if a mis-served host answers `2xx` that way, usage is lost and that counter is the signal. A `401` (the key is not bound yet), any other status but `400`, `413` and `422`, or no answer is retried with the usual backoff, and the events stay queued; each failed attempt counts once in `gateway_usage_send_failed_total{reason}`. `400`, `413` and `422` halve the batch, and a single refused event is dropped and counted, as with the admin: the log line "the admin refused a usage event; dropped it" (its wording kept for the log policy, though Cloud refused it) and `gateway_usage_events_rejected_total` also count Cloud's refusals. Requests that Cloud refuses in a `2xx` answer are acknowledged and never sent again; each counts in `gateway_usage_events_rejected_total{status="200"}`, and one log line, "the usage reports had refused requests", gives the refused and sent counts.

While Cloud does not accept reports (the key not yet bound, a new key, an outage, or a usage host that is not served at `gateway.cloud.address`), requests are still served, but their usage is held only in the bounded in-memory queue (`gateway_usage_events_pending`); when it is full, the oldest events are dropped (`gateway_usage_events_dropped_total`), so a long gap loses usage. Usage is also lost, and never retried, for a single event Cloud refuses after halving (`400`, `413`, `422`) and for requests Cloud refuses in a `2xx` answer; both count in `gateway_usage_events_rejected_total`. The queue is in memory, per pod: a pod that stops with events queued loses them, with the log line "usage events were not delivered before shutdown" on a graceful stop and without it when killed; do not roll the gateway while reports fail. Send failures show in `gateway_usage_send_failed_total{reason}` (`unauthorized` for a key Cloud has not bound).

### The reporter key

`GET /usage-reporter-key` on the gateway's public listener needs no credential and answers the reporter's public key as a bare `text/plain` PEM `PUBLIC KEY` (Ed25519 SubjectPublicKeyInfo) body, with no JSON envelope; a different form would get a new path. Every replica serves the same key, since each derives it from the same secret. Cloud's seed binds that public key, not a certificate; Cloud accepts a report whose TLS client certificate carries the bound key and answers `401` for any other. The secret must be at least 32 bytes from a cryptographically secure random generator (for example `openssl rand -hex 32`): the public key is served without a credential, so a guessable secret could be found offline and used to forge reports. The key is HMAC-SHA256 of the label `confidential.ai/gateway-usage-reporter-key/v1` keyed by the secret's bytes as they are (a trailing newline changes the key); read the public key from the route rather than computing it. A new secret, or a new derivation label in the gateway, is a new key: until Cloud binds it, reports get `401`, are retried, and wait in the queue as above. To rotate: put the new secret where a new gateway will read it, read its key from the route of a gateway that runs with it, through an attested connection (TEErminator), or derive it once in a trusted place, bind it beside the old key, roll, confirm that reports succeed, then remove the old binding. After a `401` or other retried failure, delivery backs off up to 60 s, so a newly bound key is picked up within about a minute per replica: confirm with `gateway_usage_send_failed_total{reason="unauthorized"}` no longer rising and `gateway_usage_events_pending` falling. The gateway reads the reporter secret, `gateway.cloud.usageUrl` and `gateway.cloud.location` once at startup: changing them needs a roll (do it while reports succeed, so no queue is lost). Cloud-side fixes (binding a key, serving the usage host at `gateway.cloud.address`) need none; delivery picks them up on its next retry. To turn usage events off: set `gateway.usage.enabled` to `false`, re-render and approve the allowlist (it drops the reporter secret from the secret annotation and the usage host from `hostAliases`), roll (the route goes away), then remove the binding from Cloud's seed; the secret can stay in the Trust Authority input. Today a Cloud binding is a reporter name with one or more public keys, one binding per deployment's reporter (not per usage host), and it is not scoped to orgs: Cloud records an event for any org's key; while old and new keys are both listed under the binding during a rotation, both are accepted until the last replica runs the new secret. So the holder of the secret can report usage for any org: see [the threat model](../docs/threat-model.md); it must be scoped, or the secret generated by the Trust Authority, before this usage is billed.
