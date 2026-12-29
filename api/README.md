# Release and API contracts

Use [client verification](../docs/verification.md) for the current public
endpoint and [release documentation](../release/README.md) for publication.

## Current release and discovery

- `release-manifest-v2.schema.json`: signed framework release manifest. It
  records source, every image digest, the C8s pins, node measurements, the
  chart, and publication evidence. It holds no policy and no environment value.
- `release-manifest.schema.json`: the earlier signed release manifest
  (v0.14.0 to v0.16.x), which also bound an initial policy.
- `environment-spec.schema.json`: environment input format.

Each deployment renders its own policy from a framework release and its
environment. Clients
check its image digests against the signed release, review the rest, and pin
the exact active bytes.

## Gateway APIs

- `gateway-inference.openapi.json`: public inference, model catalog, health,
  and native C8s routes served by the C8s router.
- `gateway-admin.openapi.json`: the key registry snapshot. The gateway pulls
  it from the admin (`GET /api/gateway/key-snapshot`); the admin may also
  push it to the gateway's signed admin API.
- `product-usage.md`: per-request usage events the gateway sends to the admin.
- `maintenance-gateway.openapi.json`: public responses during an outage.

The gateway keeps no state on disk. With `gateway.keySource: admin` (the
default) the admin key registry is the only key store; with `cloud`,
Confidential Cloud keeps the keys, there is no snapshot, and every key gets
the chart's `gateway.cloud.keyDefaults` (`rateLimit`, `concurrency`, no
`tokenBudget`); see the [chart README](../helm/confidential-inference/README.md).
The rest of this section describes the admin mode.

In admin mode a snapshot carries key hashes, never a plaintext API key or the
pepper: each row is either an HMAC under the pepper, with the pepper's
fingerprint, or the SHA-256 of a key drawn at random.

`sha256` is only for keys of at least 256 random bits that the admin
generates. The gateway cannot check how a key was made; the admin must
enforce this.

### Per-key limits

The admin can set three optional limits on each key row of the snapshot. An
absent or `null` limit means "no limit" (for `concurrency`: the deployment's
value). A snapshot from an older admin is still valid, and all its keys have
no limits.

- `rateLimit` (`requestsPerMinute`, optional `burst`): a token bucket.
  **Each gateway replica keeps its own bucket in memory.** The chart has no
  shared gateway state, so N replicas admit up to N times the rate. A
  restart refills the bucket. A refused request gets `429
  rate_limit_exceeded` and `Retry-After`.
- `tokenBudget` (`tokens`, `window` = `day` or `month`): the largest sum of
  input and output tokens in one UTC calendar window. A refused request
  gets `429 insufficient_quota` and `Retry-After` until the window ends.
  We use 429, not 402, because the OpenAI API uses 429 with this code, and
  OpenAI clients know it.
  A request counts with the tokens the gateway observed: those of its usage
  event, and for an unapproved upstream model the tokens its event leaves
  out. For a stream that the client closes early, this includes the usage
  that arrives while the gateway reads the stream on after the close
  (`product-usage.md`, "Cancelled streams"), and can be none.
- `concurrency` (1 to 65536): the requests of the key in flight on each
  gateway replica. It replaces the chart's `perKeyConcurrency` for this key,
  so one high-volume key can run more requests at once than the others,
  still within `inferenceConcurrency`. A full key gets `429
  inference_capacity` and `Retry-After: 1` at once; nothing waits in a queue.

The gateway checks `rateLimit`, `tokenBudget` and `concurrency` after
authentication and before it reads the request body. The concurrency slot is
held until the response ends. Nothing goes upstream before all three admit the
request. The error body has only `code`
and `message`. It never names the key, a limit value, or the spend.

The gateway learns the spend from the admin. The envelope field
`tokenUsage` holds, per key with a budget, the tokens of all stored usage
events in the current window at time `asOf`. This count includes all
replicas and all earlier gateway processes, so it stays correct after a
restart. The gateway pulls a snapshot every 30 s and applies a newer
`asOf` also when the revision does not change. Between two pulls, each
replica adds the tokens of the requests it finished itself. A stream that
the client closes early adds the tokens observed until the gateway stops
reading it, including usage that arrives after the close. A response
from an unapproved upstream model has a usage event without token counts
(`product-usage.md`), so the admin never counts it. Only the replica that
served it counts its tokens, in memory, until the window ends, the process
restarts, or a snapshot removes the key's budget or changes its window. The
budget is therefore a
soft limit: the spend can go over the budget by the requests in flight, by
the tokens other replicas used since the last pull, and by the tokens of
unapproved-model responses that this replica does not count. The
spend needs usage events. Without them (`gateway.usage.enabled: false`),
the gateway cannot count the spend, so it refuses every request of a key
with a budget: `429 token_budget_unavailable`, without `Retry-After`. Keys
without a budget are served.

### Confidential Cloud whoami

The pinned `cloudKeys` settings hold `origin`, `allowedOrgs`, `monitoringKeyIds` (always present, `[]` when none) and the key defaults. Parsing is strict: an unknown field in `cloudKeys` makes the gateway refuse to start (the chart's schema catches value typos at render time). In cloud mode the gateway relies on Confidential Cloud's `GET <cloudKeys.origin>/inference/whoami`, with the presented key (only a string of the `ci_` and 43 base64url characters form) as the bearer token and no other credential:

- `200` with `{"keyId": "ik-...", "orgId": "org-...", "expiresAt": "<RFC 3339>" | null}`: a live key. `keyId` is Cloud's opaque record ID of the key, not derived from the key (1 to 128 of `[A-Za-z0-9_-]`; any other is no answer); the gateway uses it as the key ID for limits and log pseudonyms (cloud mode sends no usage events and sets no token budget). `orgId` must be in `allowedOrgs` (the chart checks the `org-[A-Za-z0-9_-]{1,64}` form), or `keyId` in `monitoringKeyIds` (then `orgId` may be absent); otherwise the key is refused. `expiresAt` bounds how long the answer is used (absent or `null`: no expiry bound, only the one-minute and ten-minute windows); one at or before the gateway's clock refuses the key (`401`), so clock skew shows as `401`, not `503`.
- `401`, and `402` (a prepaid org out of credits): refused, `401 invalid_api_key`.
- `5xx`, an answer over 4 KiB, a `200` that is not a whoami, whose `keyId` is empty or not of `[A-Za-z0-9_-]{1,128}`, or whose `expiresAt` is not RFC 3339, or no answer: no answer, `503 key_registry_not_ready`, not kept, unless a live answer is kept (up to ten minutes). Any other status (a `403`, a `404`, a redirect, which the gateway does not follow, or a `2xx` other than `200`) is no answer as well, so a wrong origin or path shows as `503 key_registry_not_ready`, not as a refusal. (An `orgId` outside `allowedOrgs` is a `401`, not a `503`.)
- `429` (Cloud limits the gateway's address): no answer, and no kept answer older than a minute is used, since a caller can cause it.

Fields of a `200` body other than these three are ignored: not stored, logged or sent on. Which Cloud environment a deployment trusts (`gateway.cloud.url` and `address`) is the deployment repository's choice.

### Request bounds

With either key source, the gateway refuses a request outside these bounds with
HTTP 400, before the router. `null` counts as absent, except for Messages
`stop_sequences`, which must be an array of strings.

| Field | Accepted | Error code |
| --- | --- | --- |
| Completions `prompt` | At most 16 prompts. One flat list of token IDs is one prompt. | `too_many_prompts` |
| Chat messages, after the translation of Responses and Messages requests | At most 8192 | `too_many_messages` |
| `n`, `best_of` | 1, unless the configured `supportedParameters` accept more | `unsupported_parameter` |
| Completions `logprobs` | At most 5, and not together with `echo: true` | `unsupported_parameter` |
| `top_logprobs` | At most 20 | `unsupported_parameter` |
| `stop`, Messages `stop_sequences` | At most 4 sequences of at most 256 bytes each | `unsupported_parameter` |
| Chat Completions `tool_choice` | `auto`, `none`, `required`, or one named function | `unsupported_parameter` |

A configured `supportedParameters` allowlist can narrow the bounds on
`logprobs`, `top_logprobs`, `stop` and `tool_choice`, but not widen them. On
`/v1/messages`, the error carries the code as its `message`.

## Maintenance

- `maintenance-dns-receipt.schema.json`: secret-free DNS change receipts.

The network port and observability references moved to
[docs/network-ports.yaml](../docs/network-ports.yaml) and
[docs/observability-metrics.yaml](../docs/observability-metrics.yaml). The C8s
source lock (pinned C8s commits and source hashes) moved to
[release/inputs/c8s-source-lock.json](../release/inputs/c8s-source-lock.json),
and the C8s attestation protocol captures to
[release/inputs/c8s-attestation-protocols](../release/inputs/c8s-attestation-protocols).
The signed release still records the lock path and digest; releases before
the move name `contracts/c8s-admission-source-lock.json`.
