# Product usage events

With `gateway.usage.enabled`, the gateway reports usage events to the admin, or with `gateway.keySource: cloud` to Confidential Cloud as [usage reports](#confidential-cloud-usage-reports). It keeps no usage on disk. The receiver stores the events and computes all totals.

The gateway records one event for each inference request that passes authentication, the request rate and capacity limits, and the body, model and parameter checks, when all of these hold:

- Recording is on: `GATEWAY_USAGE_ENABLED` (chart value `gateway.usage.enabled`). Without it, the gateway records no event.
- `GATEWAY_USAGE_MODELS` binds the requested model. With recording on, the gateway refuses a request for an unbound model with `429` `usage_capacity`, and records no event for it.

A request refused with `429` `inference_capacity` by the per-key concurrency limit gets no event. A request refused after these checks still gets a `failed` event, for example one refused with `429` `inference_capacity` by a full inference queue.

A recorded event can still miss the receiver:

- When the queue is full, the gateway drops the oldest event (see Delivery).
- The gateway drops an event that the receiver refuses with `400`, `413` or `422` (see Delivery).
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
| `started_at_ms` | integer | Request start, Unix milliseconds: when the gateway began handling it. Not sent to the admin; only Confidential Cloud reports use it (`startedAt`). |
| `producer_instance` | string | `gateway-<uuid>`, new for each gateway process. |

The admin event has exactly these fields, `started_at_ms` excepted. Null means not observed; zero is a measured zero. The served model, model revision, producer, environment, cluster, and key realm are not event fields. The admin takes them from the token's binding.

When the upstream response names a model other than the served model of the binding, the event carries null token counts and `final_usage` false, because the admin would attribute the counts to the approved model. Its usage is unavailable in the totals. The gateway still charges the observed tokens to the key's token budget, but only in the memory of that replica: other replicas never count them, and the charge ends with the budget window, a restart of that process, or a snapshot that removes the key's budget or changes its window. The gateway counts the request in `gateway_usage_model_mismatch_total`.

### Cancelled streams

When a client closes a streamed response, the gateway usually ends the upstream request at once and records a `cancelled` event with the counts it observed until then. Null counts mean the upstream reported no usage yet, for example when the client closed the stream before the first chunk, or before any choice finished while the upstream sends usage only in the final usage frame. sgl-model-gateway releases that drop `stream_options.continuous_usage_stats` behave like that. The gateway never reads on before the first chunk: it cannot tell yet whether the upstream reports usage per chunk, and an upstream that does not would decode the whole response while the request holds its concurrency slots. An unapproved upstream model is the exception: its event has null counts, and the key's budget is still charged (above).

After the client closes the stream, the gateway reads it on and discards the rest only while the request's usage is incomplete and the rest is likely short. Usage is incomplete until the final usage frame arrives or every choice of the request (`n` for each prompt) has reported per-chunk usage. The rest is likely short when the upstream already reports usage per chunk, or a choice already sent its `finish_reason`. Once every choice has reported per-chunk usage, a close drops the upstream at once, also after a `finish_reason`: the event then carries the per-chunk counts with `final_usage` false. The read stops at the first of: the upstream reports the missing usage, the upstream stream ends or fails, the idle deadline passes, 10 seconds pass, the API key is revoked, or the gateway shuts down. The request keeps its concurrency slots until then, because the upstream still works for it. `final_usage` is true only when the read reached the final usage frame.

## Delivery

The queue below holds for both receivers. The request, its answers and the refusals described here are the admin's; [Confidential Cloud usage reports](#confidential-cloud-usage-reports) replaces them for Cloud.

The gateway keeps events in an in-memory queue of at most 100,000 events. When the queue is full, the gateway drops the oldest event, keeps serving, and counts the drop in `gateway_usage_events_dropped_total`.

Every five seconds the gateway sends the queue in batches of at most 500 events, one batch at a time: `POST <endpoint>` with `Authorization: Bearer <token>` and the body `{"events":[...]}`. Any 2xx response delivers the batch. When the admin answers `400`, `413` or `422`, the gateway halves the batch and retries; it drops a single event that the admin still refuses, and counts it in `gateway_usage_events_rejected_total`. On any other result the events stay queued, and the delay doubles up to 60 seconds. Redirects are disabled. TLS verifies the receiver. On shutdown, after the HTTP drain and the end of every cancelled stream it still reads, the gateway sends the remaining events for up to 20 seconds.

Delivery is best effort: the gateway emits one event for each authenticated inference request that passes validation (model, parameter, and usage-config checks) and reserves a usage slot, whatever the outcome — including `inference_capacity` rejections by a full inference queue and upstream connection failures that never reach the router. A full queue or a restart before flush drops events. When delivered, a batch may arrive more than once after a timeout or a lost response; the admin stores each `request_id` once, so a repeated event is not counted again.

## Receiver

This is the admin. The admin authenticates the token and maps it to one binding: producer, environment, cluster, key realm, and approved models. A batch has at most 500 events and 262,144 bytes.

The admin drops and counts an invalid event: a missing or extra field, a `request_id` that is not a UUIDv4, an unknown requested model, a negative or non-integer token count, `cached_input_tokens` above `input_tokens`, `reasoning_tokens` above `output_tokens`, or an `ended_at_ms` more than five minutes in the future. Other events of the batch are stored.

A well-formed batch answers `200` with `{"received":N,"inserted":N,"rejected":N}`. `inserted` excludes events already stored. A missing or unknown token answers `401`. An oversized batch answers `413`. A malformed envelope answers `400`. A storage failure answers `503`, and the gateway retries.

## Totals

The admin computes totals from the stored events by minute of `ended_at_ms`, producer, key, and model. The request count equals the sum of outcome counts and the sum of usage completeness counts. A request has complete usage when `final_usage` is true and both input and output tokens are known, partial usage when it is not complete but input or output tokens are known, and unavailable usage when neither input nor output tokens are known. Known-token counts distinguish missing observations from measured zeros. Usage completeness is independent of outcome.

## Configuration

This section is the admin key source; with Confidential Cloud the gateway reads the reporter secret instead and `gateway.cloud.usageUrl` and `gateway.cloud.location` from its pinned settings (see [Confidential Cloud usage reports](#confidential-cloud-usage-reports)). `GATEWAY_USAGE_ENABLED` and `GATEWAY_USAGE_MODELS` below hold for both.

With the admin, the gateway reads one field of the Trust Authority secret `/confidential-inference/gateway/product-usage`: `token`, the bearer token for the admin. It ignores every other field of the secret. The rest comes from pinned environment values, which the allowlist pins with the rest of the gateway's environment:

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

## Confidential Cloud usage reports

With `gateway.keySource: cloud` and `gateway.usage.enabled`, the same events go to Confidential Cloud instead of the admin (`services/gateway/src/cloud_usage.rs`). The gateway posts to `/inference/usage` on `gateway.cloud.usageUrl`, a bare `https://` origin (the schema refuses a path), with the TLS client certificate of its reporter key, an Ed25519 key derived from the operator-written secret `/confidential-inference/gateway/usage-reporter`. `gateway.usage.models` must list every requested model, as with the admin (another is refused `usage_capacity`), and each `served_model` must be the model the backend serves, as upstream names it (and the catalog's `backendModel` with an endpoint catalog), exactly as with the admin: an answer of another model counts no usage, and a catalog entry of another backend model is refused. Cloud reports carry only the requested model, so `served_model` and `model_revision` are not sent. `model_revision` is required, non-empty, in both key-source modes, and neither the admin event nor Cloud reports include it. Cloud decides which regions (`location`) and models it prices: a valid-looking wrong region or an unpriced model is refused for good in a `2xx` answer while requests are still served, a silent, permanent billing loss and not a startup error, so the switch's checks read `gateway_usage_events_rejected_total{status="200"}`. The body is `{"requests": [...]}`, at most `MAX_BATCH_EVENTS` (500, `services/gateway/src/usage.rs`) a batch, each request:

| Field | Meaning |
| --- | --- |
| `id` | The event's `request_id`. Cloud records a request once by its id, with no time window for that, so sending a batch again never bills a request twice. But Cloud accepts a request only until shortly after its hour ends (the hour plus Cloud's grace, 15 minutes today); after that it refuses it for good (`closed_hour`, in a `2xx` answer). |
| `key` | The Cloud key record ID (`ik-...`). |
| `model` | The requested model. |
| `location` | `gateway.cloud.location`. |
| `startedAt`, `finishedAt` | RFC 3339 times of the request: `startedAt` when the gateway began handling it, before the key check and the body read. For a request cut off by a client disconnect or shutdown, `finishedAt` is when the gateway stopped observing it. |
| `inputTokens` | Input tokens without the cached ones. |
| `cachedInputTokens`, `outputTokens` | As observed; unobserved counts are 0. |

The gateway builds each report from these fields of the recorded event, never by forwarding the admin event's JSON, so a field added to the admin event never reaches Cloud; Cloud's ingest should ignore fields it does not know, for forward compatibility. An event with no tokens is not sent, since Cloud refuses it: it takes a place in its batch (so a report can hold fewer requests than the batch, or none) and is acknowledged with the batch, uncounted, since it carries no usage. Until then it counts in `gateway_usage_events_pending`. Any `2xx` delivers the batch, as with the admin; its answer only lists refused requests, and an answer that is not Cloud's (no `refused` list, an empty `200`, over 256 KiB, not JSON; only a `204` may be empty) is logged ("the usage report answer was unreadable") and counted in `gateway_usage_send_failed_total{reason="unreadable_answer"}`, and the batch is still acknowledged: if a mis-served host answers `2xx` that way, usage is lost and that counter is the signal. A `401` (the key is not bound yet), any other status but `400`, `413` and `422`, or no answer is retried with the usual backoff, and the events stay queued; each failed attempt counts once in `gateway_usage_send_failed_total{reason}`. `400`, `413` and `422` halve the batch, and a single refused event is dropped and counted, as with the admin: the log line "the admin refused a usage event; dropped it" (its wording kept for the log policy, though Cloud refused it) and `gateway_usage_events_rejected_total` also count Cloud's refusals. Requests that Cloud refuses in a `2xx` answer are acknowledged and never sent again; each counts in `gateway_usage_events_rejected_total{status="200"}`, and the log line "the usage reports had refused requests" says that some were. Its refused and sent counts are only in the pod's own log, since the log policy ships the message alone, so count them with that metric.

While Cloud does not accept reports (the key not yet bound, a new key, an outage, or a usage host that is not served at `gateway.cloud.address`), requests are still served, but their usage is held only in the bounded in-memory queue (`gateway_usage_events_pending`); when it is full, the oldest events are dropped (`gateway_usage_events_dropped_total`), so a long gap loses usage. Retries recover only what Cloud still accepts: Cloud accepts a request only until shortly after its hour ends (the hour plus Cloud's grace, 15 minutes today); after that it refuses it for good (`closed_hour`, in a `2xx` answer), so a gap longer than that loses the usage of its requests even while they are queued. Bind the reporter key before usage starts or within that window, and watch `gateway_usage_events_rejected_total{status="200"}` with the "the usage reports had refused requests" log line. Usage is also lost, and never retried, for a single event Cloud refuses after halving (`400`, `413`, `422`) and for requests Cloud refuses in a `2xx` answer; both count in `gateway_usage_events_rejected_total`. The queue is in memory, per pod: a pod that stops with events queued loses them, with the log line "usage events were not delivered before shutdown" on a graceful stop and without it when killed; do not move gateway slots or replace pods while reports fail. Send failures show in `gateway_usage_send_failed_total{reason}` (`unauthorized` for a key Cloud has not bound).

### The reporter key

`GET /usage-reporter-key` on the gateway's public listener needs no credential and answers the reporter's public key as a bare `text/plain` PEM `PUBLIC KEY` (Ed25519 SubjectPublicKeyInfo) body, with no JSON envelope; a different form would get a new path. Every replica serves the same key, since each derives it from the same secret. Cloud's seed binds that public key, not a certificate; Cloud accepts a report whose TLS client certificate carries the bound key and answers `401` for any other. The secret must be at least 32 bytes from a cryptographically secure random generator (for example `openssl rand -hex 32`): the public key is served without a credential, so a guessable secret could be found offline and used to forge reports. The key is HMAC-SHA256 of the label `confidential.ai/gateway-usage-reporter-key/v1` keyed by the secret's bytes as they are (a trailing newline changes the key); derive it on a trusted host as in [the runbook](../docs/runbooks/cloud-key-source.md) (a gateway test pins that it matches the gateway's), and bind it before the new gateway slot that turns usage on starts. A new secret, or a new derivation label in the gateway, is a new key: until Cloud binds it, reports get `401`, are retried, and wait in the queue as above. To rotate: put the new secret where a new gateway will read it, derive its key on a trusted host, bind it beside the old key, replace the pods one at a time, confirm that reports succeed (and, through an attested connection (TEErminator), that the route serves the new key), then remove the old binding. After a `401` or other retried failure, delivery backs off up to 60 s, so a newly bound key is picked up within about a minute per replica: confirm with `gateway_usage_send_failed_total{reason="unauthorized"}` no longer rising and `gateway_usage_events_pending` falling. The gateway reads the reporter secret, `gateway.cloud.usageUrl` and `gateway.cloud.location` once at startup: a new secret at the same path needs new pods (replace them one at a time), and a changed `usageUrl` or `location` needs a new gateway slot, since it changes the pinned settings (do either while reports succeed, so no queue is lost). Cloud-side fixes (binding a key, serving the usage host at `gateway.cloud.address`) need none; delivery picks them up on its next retry, though requests Cloud no longer accepts by then are refused (`closed_hour`). So bind the key before those pods start. To turn usage events off on a deployment of listed orgs: set `gateway.usage.enabled` to `false`, re-render and approve the allowlist (it drops the reporter secret from the secret annotation and the usage host from `hostAliases`), move to a new gateway slot (the route goes away with the old slot's pods), then remove the binding from Cloud's seed; the secret can stay in the Trust Authority input. This also ends the check of credits, so do it only where something else pays for the endpoint ([the runbook](../docs/runbooks/cloud-key-source.md) says when the check ends); turning usage on again brings it back. A deployment with `gateway.cloud.allOrgs` cannot run without usage, by design (the chart and the gateway refuse it): every org's keys are served only where each org is billed. To stop its usage, either scale the gateway down, which stops serving, or turn it into a deployment of listed orgs (`allOrgs: false` and a non-empty `allowedOrgs`, which then serves only those orgs' keys) with usage off, in the same change; remove the Cloud binding last, once the old slot's pods have stopped with `gateway_usage_events_pending` at zero, so no queue is lost. Today a Cloud binding is a reporter name with one or more public keys, one binding per deployment's reporter (not per usage host), and it is not scoped to orgs: Cloud records an event for any org's key; while old and new keys are both listed under the binding during a rotation, both are accepted until the last replica runs the new secret. So the holder of the secret can report usage, which Cloud bills, for any org's key: see [the threat model](../docs/threat-model.md) for why the secret is operator-written.
