# Product usage events

The gateway reports usage events to the admin. It keeps no usage on disk. The admin stores the events and computes all totals.

The gateway records one event for each inference request that passes authentication, the request rate and capacity limits, and the body, model and parameter checks, when all of these hold:

- Recording is on: `GATEWAY_USAGE_ENABLED` (chart value `gateway.usage.enabled`). Without it, the gateway records no event.
- `GATEWAY_USAGE_MODELS` binds the requested model. With recording on, the gateway refuses a request for an unbound model with `429` `usage_capacity`, and records no event for it.

A request refused with `429` `inference_capacity` by the per-key concurrency limit gets no event. A request refused after these checks still gets a `failed` event, for example one refused with `429` `inference_capacity` by a full inference queue.

A recorded event can still miss the admin:

- When the queue is full, the gateway drops the oldest event (see Delivery).
- The gateway drops an event that the admin refuses with `400`, `413` or `422` (see Delivery).
- Events still queued when the gateway process ends, before or without a flush, are lost.

A stream that the client closes early ends as `cancelled`. Its event carries the token counts that the gateway observed until then, which can be none (null).

## Event

One event describes one completed, failed, cancelled, or interrupted request. The gateway records it when the request ends.

| Field | Type | Meaning |
| --- | --- | --- |
| `request_id` | string | A fresh lowercase UUIDv4 per event. It is never the caller's `x-request-id`, so a caller cannot make two requests collide. |
| `key_id` | string | The registry key ID that authenticated the request. |
| `requested_model` | string | The model the caller requested. It must be a model of the usage configuration. |
| `outcome` | string | `completed`, `failed`, `cancelled`, or `interrupted`. |
| `final_usage` | boolean | The event carries the upstream's final usage report. False when the upstream sent none, or when the gateway leaves out the counts of a model mismatch. |
| `input_tokens` | integer or null | Null when not observed. |
| `output_tokens` | integer or null | Null when not observed. |
| `cached_input_tokens` | integer or null | Part of `input_tokens`, never added again. |
| `reasoning_tokens` | integer or null | Part of `output_tokens`, never added again. |
| `ended_at_ms` | integer | Request end, Unix milliseconds. |
| `producer_instance` | string | `gateway-<uuid>`, new for each gateway process. |

The event has exactly these fields. Null means not observed; zero is a measured zero. The served model, model revision, producer, environment, cluster, and key realm are not event fields. The admin takes them from the token's binding.

When the upstream response names a model other than the served model of the binding, the event carries null token counts and `final_usage` false, because the admin would attribute the counts to the approved model. Its usage is unavailable in the totals. The gateway still charges the observed tokens to the key's token budget, but only in the memory of that replica: other replicas never count them, and the charge ends with the budget window, a restart of that process, or a snapshot that removes the key's budget or changes its window. The gateway counts the request in `gateway_usage_model_mismatch_total`.

## Delivery

The gateway keeps events in an in-memory queue of at most 100,000 events. When the queue is full, the gateway drops the oldest event, keeps serving, and counts the drop in `gateway_usage_events_dropped_total`.

Every five seconds the gateway sends the queue in batches of at most 500 events, one batch at a time: `POST <endpoint>` with `Authorization: Bearer <token>` and the body `{"events":[...]}`. Any 2xx response delivers the batch. When the admin answers `400`, `413` or `422`, the gateway halves the batch and retries; it drops a single event that the admin still refuses, and counts it in `gateway_usage_events_rejected_total`. On any other result the events stay queued, and the delay doubles up to 60 seconds. Redirects are disabled. TLS verifies the receiver. On shutdown, after the HTTP drain, the gateway sends the remaining events for up to 20 seconds.

Delivery is best effort: the gateway emits one event for each authenticated inference request that passes validation (model, parameter, and usage-config checks) and reserves a usage slot, whatever the outcome — including `inference_capacity` rejections by a full inference queue and upstream connection failures that never reach the router. A full queue or a restart before flush drops events. When delivered, a batch may arrive more than once after a timeout or a lost response; the admin stores each `request_id` once, so a repeated event is not counted again.

## Receiver

The admin authenticates the token and maps it to one binding: producer, environment, cluster, key realm, and approved models. A batch has at most 500 events and 262,144 bytes.

The admin drops and counts an invalid event: a missing or extra field, a `request_id` that is not a UUIDv4, an unknown requested model, a negative or non-integer token count, `cached_input_tokens` above `input_tokens`, `reasoning_tokens` above `output_tokens`, or an `ended_at_ms` more than five minutes in the future. Other events of the batch are stored.

A well-formed batch answers `200` with `{"received":N,"inserted":N,"rejected":N}`. `inserted` excludes events already stored. A missing or unknown token answers `401`. An oversized batch answers `413`. A malformed envelope answers `400`. A storage failure answers `503`, and the gateway retries.

## Totals

The admin computes totals from the stored events by minute of `ended_at_ms`, producer, key, and model. The request count equals the sum of outcome counts and the sum of usage completeness counts. A request has complete usage when `final_usage` is true and both input and output tokens are known, partial usage when it is not complete but input or output tokens are known, and unavailable usage when neither input nor output tokens are known. Known-token counts distinguish missing observations from measured zeros. Usage completeness is independent of outcome.

## Configuration

The gateway reads one field of the Trust Authority secret `/confidential-inference/gateway/product-usage`: `token`, the bearer token for the admin. It ignores every other field of the secret. The rest comes from pinned environment values, which the allowlist pins with the rest of the gateway's environment:

| Value | Chart value | Meaning |
| --- | --- | --- |
| `GATEWAY_ADMIN_ENDPOINT` | `gateway.admin.url` | The HTTPS ingest URL. Its origin also serves the key snapshot the gateway pulls (see `gateway-admin.openapi.json`). |
| `GATEWAY_USAGE_ENABLED` | `gateway.usage.enabled` | Recording on or off. |
| `GATEWAY_USAGE_MODELS` | `gateway.usage.models` | Each requested model with its served model and model revision. |

The gateway checks the admin's certificate for the host of the URL against the image's public roots, or only against the PEM bundle in `GATEWAY_ADMIN_CA_PEM` (`gateway.admin.caPem`) when it is set. The chart maps that host to `gateway.admin.address`, the gateway's allowlist exit. A fixed connect address exists only for tests (`services/gateway/src/admin_client.rs`).

The secret is never a public ConfigMap or a Kubernetes Secret. No credential enters an event or an error log.

The gateway reports `gateway_usage_events_pending`, `gateway_usage_events_dropped_total`, `gateway_usage_events_rejected_total`, `gateway_usage_send_failed_total{reason}`, and `gateway_usage_model_mismatch_total`.

## Accounting limits

Streaming usage is requested internally even when callers omit it. Injected final usage frames are removed when the caller did not request them. Collection handles split bytes and records final cumulative totals once. Disconnects, missing final usage, and router retries limit gateway-observed accounting. This interface does not claim complete accounting of all GPU work.

Prompts, response content, plaintext keys, arbitrary headers, caller metadata, and exception text are not permitted fields. Reports expose only approved usage fields and completeness, never registry verifier material.
