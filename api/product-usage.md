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

A stream that the client closes early ends as `cancelled` (see Cancelled streams), unless it had already ended `failed` or `interrupted`, for example with an error event: then it keeps that outcome.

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

### Cancelled streams

When a client closes a streamed response, the gateway usually ends the upstream request at once and records a `cancelled` event with the counts it observed until then. Null counts mean the upstream reported no usage yet, for example when the client closed the stream before the first chunk, or before any choice finished while the upstream sends usage only in the final usage frame. sgl-model-gateway releases that drop `stream_options.continuous_usage_stats` behave like that. The gateway never reads on before the first chunk: it cannot tell yet whether the upstream reports usage per chunk, and an upstream that does not would decode the whole response while the request holds its concurrency slots. An unapproved upstream model is the exception: its event has null counts, and the key's budget is still charged (above).

After the client closes the stream, the gateway reads it on and discards the rest only while the request's usage is incomplete and the rest is likely short. Usage is incomplete until the final usage frame arrives or every choice of the request (`n` for each prompt) has reported per-chunk usage. The rest is likely short when the upstream already reports usage per chunk, or a choice already sent its `finish_reason`. Once every choice has reported per-chunk usage, a close drops the upstream at once, also after a `finish_reason`: the event then carries the per-chunk counts with `final_usage` false. The read stops at the first of: the upstream reports the missing usage, the upstream stream ends or fails, the idle deadline passes, 10 seconds pass, the API key is revoked, or the gateway shuts down. The request keeps its concurrency slots until then, because the upstream still works for it. `final_usage` is true only when the read reached the final usage frame.

## Delivery

The gateway keeps events in an in-memory queue of at most 100,000 events. When the queue is full, the gateway drops the oldest event, keeps serving, and counts the drop in `gateway_usage_events_dropped_total`.

Every five seconds the gateway sends the queue in batches of at most 500 events, one batch at a time: `POST <endpoint>` with `Authorization: Bearer <token>` and the body `{"events":[...]}`. Any 2xx response delivers the batch. When the admin answers `400`, `413` or `422`, the gateway halves the batch and retries; it drops a single event that the admin still refuses, and counts it in `gateway_usage_events_rejected_total`. On any other result the events stay queued, and the delay doubles up to 60 seconds. Redirects are disabled. TLS verifies the receiver. On shutdown, after the HTTP drain and the end of every cancelled stream it still reads, the gateway sends the remaining events for up to 20 seconds.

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

The gateway reports `gateway_usage_events_pending`, `gateway_usage_events_dropped_total`, `gateway_usage_events_rejected_total`, `gateway_usage_send_failed_total{reason}`, and `gateway_usage_model_mismatch_total`. `gateway_streams_read_after_close` is the number of streams it reads on now after their client closed them.

## Accounting limits

Streaming usage is requested internally even when callers omit it, both as the final usage frame and as cumulative usage in each chunk (`stream_options.continuous_usage_stats`). Injected usage frames and per-chunk usage objects are removed when the caller did not request them; a text completion chunk, and a chat chunk whose delta has `"role": null`, keep `"usage": null`. Collection handles split bytes and records final cumulative totals once. When a stream ends before its final usage frame, for example because the client closed it, the event carries the last per-chunk counts with `final_usage: false`, or null counts when the upstream sent none: routers that drop `continuous_usage_stats` leave only the final usage frame. The gateway adds up the per-chunk usage of at most 4,096 choices; beyond that only the final usage frame counts them, so a close before it gives partial counts. With several choices, these counts add the completion tokens of every choice and count each prompt once. Missing usage reports, streams that end before the upstream reports usage (behind such a router, a client close before any choice finished is charged nothing), and router retries limit gateway-observed accounting. This interface does not claim complete accounting of all GPU work.

Prompts, response content, plaintext keys, arbitrary headers, caller metadata, and exception text are not permitted fields. Reports expose only approved usage fields and completeness, never registry verifier material.
