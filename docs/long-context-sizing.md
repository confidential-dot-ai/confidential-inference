# Size a deployment for 1M-token requests

This document tells you how to set each component before the GPUs, so that
the GPUs set the only limit for long requests. Size from the GPU capacity
first, then set every other value from it.

Terms:

- 1M tokens: 1,048,576 tokens.
- MiB, GiB: 1,048,576 and 1,073,741,824 bytes.
- KV cache: the GPU memory that holds the keys and values of the tokens of
  each running request.
- Prefill: the step in which the worker reads the whole prompt before the
  first output token.
- Body: the JSON of one request. `docs/request-body-limit.md` gives the
  calculation of 32 MiB for a 1M-token request.

## 1. The limits in the request path

A request goes through these components in this order.

| Component | Body | Time | Concurrency and memory |
| --- | --- | --- | --- |
| Cloud load balancer (managed cluster, `c8s.frontDoorLoadBalancer.enabled`) | Forwards TCP | The provider's idle timeout on a silent connection; it must exceed `nonStreamTimeoutSeconds` (chart README, C8s front door load balancer) | The provider's |
| C8s front door nginx (C8s v0.124.3) | `router.maxRequestBodyBytes` of the worker launch file (`c8s worker new --router-max-request-body-bytes`), 1 MiB by default. It streams the body | 3600 s with no data from the routing listener (`proxy_read_timeout`), 3600 s to send (`proxy_send_timeout`), 60 s between two writes to the client (`send_timeout`) | No limit found |
| C8s routing listener (`ta-attest`, port 8802) | No limit. It streams the body | `--backend-timeout` 1 h with no data in either direction | No limit found |
| Gateway | `gateway.protection.maximumBodyBytes` (at most 64 MiB) | `bodyTimeoutSeconds` (60 at most) for the body; `firstTokenTimeoutSeconds`, `streamIdleTimeoutSeconds` and `upstreamTimeoutSeconds` for the response | `inferenceConcurrency`, `inferenceQueue`, `perKeyConcurrency`, `perAddressConcurrency`, `globalRequestConcurrency`, `bodyMemoryBytes`, `gateway.resources.memory` |
| SGLang router | 512 MiB (`--max-payload-size` default) | `router.requestTimeoutSeconds` (`--request-timeout-secs`), the whole request | `router.maxConcurrentRequests` (off by default), `router.resources.memory` |
| SGLang worker | No limit found | No limit found | `inference.maxRunningRequests`, the KV cache, `inference.contextLength` |

The C8s sealed tunnel (`/tunnel` on the front door) is a different path. It
accepts at most 8 MiB for each request record (`MaxTunnelRecordBytes`) and
streams responses frame by frame (up to 64 KiB ciphertext per frame, with no
total response size buffer; earlier releases up to C8s v0.137.4 buffered at
most 32 MiB of each response). A client that uses the tunnel
cannot send a 1M-token request. The open C8s issue
[confidential-dot-ai/confidential-kubernetes#1777](https://github.com/confidential-dot-ai/confidential-kubernetes/issues/1777)
covers the front-door body limit.

## 2. The GPU capacity

For each worker, find:

- `R`: the requests that the worker runs at the same time
  (`--max-running-requests`). For 1M-token requests, the KV cache sets it:
  `R` is at most the KV cache tokens of the worker divided by 1,048,576.
  SGLang writes `max_total_num_tokens` in its start log.
- `P`: the prefill time of one 1M-token prompt, in seconds, measured on the
  hardware with `--chunked-prefill-size` 4096 (256 chunks for 1M tokens).
- `D`: the decode time of the longest output, in seconds.

With `W` workers, the GPUs run `C = W x R` requests at the same time. The
other requests wait in the worker queue.

Set the worker values:

```yaml
inference:
  # The model's own value when the model configuration has 1M tokens or
  # more; else 1048576 (the model must support it).
  contextLength: 1048576
  maxRunningRequests: <R>
```

Do not also put `--context-length` or `--max-running-requests` in
`inference.workerExtraArgs`. The chart refuses the duplicate.

## 3. Gateway concurrency

The gateway holds one inference slot for each request until its response
ends. Choose `N`, the number of long requests that the deployment accepts
at the same time. `N` is at least `C`. When `N` is more than `C`, the worker
queue holds `N - C` requests.

```yaml
gateway:
  protection:
    inferenceConcurrency: <N>
    inferenceQueue: 0
    # One client or key can use all of N, for a load test or a large tenant.
    perKeyConcurrency: <min(N, 1024)>
    perAddressConcurrency: <N or more, at most 1024>
    globalRequestConcurrency: <N plus the expected short requests, at least>
```

`perKeyConcurrency` and `perAddressConcurrency` each accept 1 to 1024, and
both are bounded by `globalRequestConcurrency`: a per-key or per-address value
above it has no extra effect, because the global limit admits a request first.
Raise `globalRequestConcurrency` to match when you raise either one.
The defaults (24 of 48, and 128 of 256) leave half of the capacity to other
keys and addresses. One key at or above `inferenceConcurrency` can use all of
it.

`inferenceQueue` holds a request at the gateway for `queueTimeoutSeconds`
(30 s at most). A long request waits longer than that, so let the worker
queue hold it: increase `inferenceConcurrency`, not `inferenceQueue`.

The admin can also set a request rate and a token budget for each key
(`services/gateway/src/key_limits.rs`). One 1M-token request counts more
than 1,048,576 tokens against the budget.

## 4. Gateway memory

`docs/request-body-limit.md` gives the memory of one request. Choose `U`,
the number of large bodies that clients send at the same time (at most `N`):

```yaml
gateway:
  protection:
    maximumBodyBytes: 33554432
    bodyTimeoutSeconds: 60
    bodyMemoryBytes: <U x 4 x maximumBodyBytes>
  resources:
    memory: <256 MiB + bodyMemoryBytes, rounded up>
```

A request above the budget waits up to `queueTimeoutSeconds` for space, then
gets 429 `body_memory_capacity`. After the parse a request holds 1 x its
body until the router sends the response headers, so `N` requests in flight
hold at most `N x maximumBodyBytes`.

One API key holds at most half of `bodyMemoryBytes`
(`docs/request-body-limit.md`). When one key sends all `U` bodies at the same
time, as in a load test, set `bodyMemoryBytes` to twice the value above.

| `U` | `bodyMemoryBytes` at 32 MiB | `gateway.resources.memory` |
| --- | --- | --- |
| 16 | 2147483648 (2 GiB) | 3Gi |
| 32 | 4294967296 (4 GiB) | 5Gi |
| 64 | 8589934592 (8 GiB) | 9Gi |

`gateway.resources.memory` is a request, not a limit. The node must have
this memory for the gateway, the router and the other pods together.

## 5. Router

```yaml
router:
  # At least gateway.protection.upstreamTimeoutSeconds. The chart refuses
  # a lower value.
  requestTimeoutSeconds: 14460
  # 0: the router admits every request. A value above 0 must be at least
  # W x R; the chart refuses a lower value.
  maxConcurrentRequests: 0
  resources:
    memory: <1Gi + N x 3 x maximumBodyBytes, see below>
```

The router parses each request into a typed request, copies the prompt text
for the `cache_aware` policy, and writes the body again for the worker:
about 3 x the body for each request until the worker sends the response
headers (for a non-streaming request, until the end). The `cache_aware`
radix tree also holds the prompt text. It evicts to `--max-tree-size`
(67,108,864 characters) only every 60 s (`--eviction-interval-secs`), so
between two evictions it can hold the text of every request in that time.
Measure the router memory in the load test
(`docs/plans/long-context-load-test.md`).

## 6. Time

| Value | Set it to | Default |
| --- | --- | --- |
| `gateway.protection.firstTokenTimeoutSeconds` | The longest queue wait plus `P`: `ceil((N - C) / C) x (P + D) + P`, with a margin; see the ceiling below. The default suits a small, lightly queued deployment | 1800 |
| `gateway.protection.upstreamTimeoutSeconds` | `firstTokenTimeoutSeconds + D`, with a margin | 14400 |
| `gateway.protection.streamIdleTimeoutSeconds` | The longest gap between two output chunks under full load. The chunked prefill of other requests runs between the decode steps | 60 |
| `gateway.protection.nonStreamTimeoutSeconds` | The longest non-streaming request: at least `firstTokenTimeoutSeconds` and below `c8s.frontDoorIdleTimeoutSeconds` (the chart refuses other values) | 3500 |
| `gateway.protection.streamKeepAliveSeconds` | The longest silence on a stream before the gateway sends an SSE comment (1 to 60). Unset: the gateway default | 15 |
| `gateway.protection.streamHeaderWaitSeconds` | How long a stream waits for the router's response headers before the gateway answers 200 itself and sends keep-alives (0 to 60; 0 waits for the router). Unset: the gateway default | 5 |
| `router.requestTimeoutSeconds` | `upstreamTimeoutSeconds` + 60. The PD routers get the same value, after the plan's own, and the same check | 14460 |
| `gateway.shutdownGraceSeconds`, `gateway.terminationGracePeriodSeconds` | The gateway's wait for running requests when it stops. The chart uses at least `upstreamTimeoutSeconds`, and a termination grace of at least `endpointDrainSeconds` + that + 25 | 900, 960 |
| `router.endpointDrainSeconds`, `router.shutdownGraceSeconds` | The router's drain on a roll (cluster and PD routers): time in service after it leaves the Service, then the wait for running requests. The chart uses a grace of at least `upstreamTimeoutSeconds`, so a roll does not cut the longest request | 35, 900 |

One rule bounds the wait: the C8s front door ends a request that sends no
data for 3600 s, so a value above 3600 changes nothing unless the front door
is raised first. Keep `firstTokenTimeoutSeconds` below 3600
(`c8s.frontDoorIdleTimeoutSeconds`; the chart refuses a value at or above
it), so the gateway's own timeout comes before the front door's 504.
`c8s.frontDoorIdleTimeoutSeconds` must equal the deployed front door's limit
(router nginx `proxy_read_timeout`, ta-attest `--backend-timeout`): raising
the C8s value needs the chart value raised in the same release, and the
other way round.

The `firstTokenTimeoutSeconds` clock starts at the router's response
headers. For a stream, the worker sends its headers when it takes the
request, so the clock covers the worker's queue (`P + D` per turn waited)
and the request's own prefill `P`. The router's queue comes before the
headers and counts against `upstreamTimeoutSeconds`. The default fits a
deployment where `N <= C`, with no worker queue, and `P` well under 1800 s.
With `N > C`, apply the formula: for example `P = 600`, `N = 64` and
`C = 24` give `2 x (600 + D) + 600`, above 1800.

The router (sgl-model-gateway `pd_router.rs`) sends a non-streaming
response's headers only with its whole body, so `firstTokenTimeoutSeconds`
does not bound it, and no byte can reach the client before it is whole. The
gateway ends it after `nonStreamTimeoutSeconds` (3500, or
`upstreamTimeoutSeconds` if smaller) with 504 `upstream_timeout`, before the
C8s front door's own 504 at 3600 s. Use streaming for long requests: a
stream gets an SSE comment (`: keep-alive`) after each
`streamKeepAliveSeconds` of silence, so the front door and proxies keep it,
and it can run up to `upstreamTimeoutSeconds`. If the router's response headers do not come within
`streamHeaderWaitSeconds` (5 s), the gateway answers 200 itself and sends
keep-alives until they do, so the router's own queue is not silent either. A
refusal or failure after that early 200 comes as the API's error event, not
as an HTTP status, and the request is not billed; a refusal within the 5 s
keeps its status. With `streamHeaderWaitSeconds: 0` no byte reaches the client
before the router's headers, and the router's queue must stay below
`c8s.frontDoorIdleTimeoutSeconds`. These waits apply to a slow but live router; a
dead router pod is caught in about 10-20 s by the gateway's HTTP/2 keep-alive
ping, not at these timeouts. The ping detects only a dead or unresponsive
router pod; a hung or crashed worker behind a still-live router keeps answering
the ping, so that request runs to `firstTokenTimeoutSeconds` /
`upstreamTimeoutSeconds` — size those for the worker-fault case.
The gateway sends a keep-alive only between two events, never inside one:
an event is written as soon as its last line arrives, so this adds no wait.

A stream that misses `firstTokenTimeoutSeconds` or `streamIdleTimeoutSeconds`,
or whose upstream fails, ends after its headers (status 200) with an error
event and a clean end of the body, not a cut connection: Chat Completions and
Completions with `data: {"error": {"code": "upstream_timeout" | "upstream_error" | "rate_limited", ...}}`
and no `[DONE]`, Responses with `response.failed`, Messages with
`event: error`. A late 429 after the early 200 is a retryable rate-limit error:
Chat/Completions `rate_limited` (type `rate_limit_error`, wait then retry),
Responses `response.error.code` `rate_limited`, Messages `rate_limit_error`. An
error object the upstream sends inside the stream (such as a prompt over the
context length found after the stream began) ends it the same way, never with
the upstream text: code `invalid_request` (type `invalid_request_error`) for a
4xx-class upstream code other than 429, `rate_limited` for a 429, otherwise
`upstream_error`; Responses `response.error.code` `invalid_request`,
`rate_limited`, or `server_error`; Messages `invalid_request_error`,
`rate_limit_error`, or `api_error` (`services/gateway/src/lib.rs`, `model_response.rs`,
`responses.rs`, `messages.rs`).

The gateway waits for requests in flight when it stops, for
`gateway.shutdownGraceSeconds` but at least `upstreamTimeoutSeconds`, so a
rollout does not cut the longest request. The chart sets the pod's
termination grace to at least `endpointDrainSeconds` + that grace + 25 s: the
margin leaves room for the 20 s flush of usage records after the drain,
before the kubelet kills the pod. 10 s before the deadline, a stream still
open ends with the API's error event, so the client gets it before the
connection closes; a non-streaming request stays bounded by its own
`nonStreamTimeoutSeconds` (or `upstreamTimeoutSeconds` if smaller). The router drains the
same way on a roll (`router.endpointDrainSeconds`, then
`router.shutdownGraceSeconds`): the Deployment starts a ready replacement
first (`maxUnavailable: 0`), so new requests move while running ones finish.
A node drain or scale-down has no replacement first, and any drain still ends
a request longer than the two values together; a stream then gets its
error event.

### Prefill admission (deepseek-v41-flash-1m-4xb200)

The plan dsv41-1m-ced refuses a long prompt at the prefill instead of letting
it queue. On arrival, prefill estimates when the request's first token would
come: the uncached tokens of the requests ahead of it plus its own, over the
measured prefill rate scaled by `SGLANG_PREFILL_ADMIT_RATE_SCALE` (0.5). The
deadline is `SGLANG_PREFILL_ADMIT_CURVE_SLACK` (2) times
`SGLANG_PREFILL_ADMIT_TTFT_CURVE` at the prompt's size (uncached first-token
times measured on OpenRouter for this model, from 0.51 s at 1K tokens to
30.38 s at 1M), held between 2 s and `SGLANG_PREFILL_ADMIT_DEADLINE_S` (30 s).
A request alone at the prefill (nothing queued or chunking) is always taken.
A request past its deadline is refused at once. The release pins these values
in the plan (release/inputs/confidential-sglang/layouts/).

A refused request gets status 429, `Retry-After: 5`, error code
`prefill_busy` (measured at the pair's router, 2026-12-03). A taken request
that still waits `SGLANG_REQ_WAITING_TIMEOUT` (60 s) without starting is
dropped. For long prompts on this plan these two limits act long before
`firstTokenTimeoutSeconds` (1800), and clients should retry a 429.

## 7. Example

Two workers (`W = 2`), each with KV cache for 12 requests of 1M tokens
(`R = 12`), so `C = 24`. The deployment accepts `N = 64` and `U = 64`:

```yaml
inference:
  contextLength: 1048576
  maxRunningRequests: 12
gateway:
  resources:
    memory: 9Gi
  protection:
    maximumBodyBytes: 33554432
    bodyMemoryBytes: 8589934592
    bodyTimeoutSeconds: 60
    inferenceConcurrency: 64
    perKeyConcurrency: 64
    # Above the 1800 default: 40 requests queue behind 24 1M-token prefills.
    # Below the front door's 3600 s idle limit.
    firstTokenTimeoutSeconds: 3540
    upstreamTimeoutSeconds: 14400
    # Non-streaming requests: at least firstTokenTimeoutSeconds, and they
    # end before the front door's 3600 s.
    nonStreamTimeoutSeconds: 3550
    # A stream answers 200 and keep-alives after 5 s without router headers.
    streamHeaderWaitSeconds: 5
router:
  requestTimeoutSeconds: 14460
  resources:
    memory: 8Gi
```

Also write the worker launch file with
`c8s worker new --router-max-request-body-bytes 33554432`
(`docs/request-body-limit.md`, step 2).
