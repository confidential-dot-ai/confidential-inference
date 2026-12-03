# Load test plan for 1M-token requests

Status: Plan. No tool for this test exists yet.

This plan has two tests:

1. **Staging transport test.** It sends `N` concurrent requests of about
   32 MiB through the real path of a staging deployment. It shows that no
   component before the GPUs refuses or loses a request of the largest size.
2. **Candidate gate.** It sends real 1M-token requests to the candidate
   deployment. It shows that the GPUs serve them, and it measures the
   values of `docs/long-context-sizing.md`.

Terms: `N` is the number of concurrent requests (default 64). "The real
path" is client, TEErminator, the C8s front door, the routing listener, the
mesh, the gateway, the SGLang router and the worker. Do not send the test to
the router or a worker directly.

## Preconditions

Do these before each test. Each one has caused a refusal in an earlier
deployment (`docs/request-body-limit.md`).

- The worker launch file sets
  `c8s worker new --router-max-request-body-bytes 33554432`. Check the
  front door: a body of 33554432 bytes must not get 413 from nginx.
- The deployment values set the values of `docs/long-context-sizing.md` for
  `N`: `maximumBodyBytes`, `bodyMemoryBytes`, `bodyTimeoutSeconds`,
  `inferenceConcurrency`, `perKeyConcurrency`, the gateway and router
  memory, and `router.requestTimeoutSeconds`.
- The test API key has no `rateLimit` and no `tokenBudget`, or limits larger
  than the test uses.
- The client sends `Content-Length`, streams the body, and has no read
  timeout below `firstTokenTimeoutSeconds`.

## Test 1: staging transport test

### Requests

Each request is a streaming chat completion (`"stream": true`) of about
32 MiB, just below `maximumBodyBytes`. The prompt of a real 1M-token
request is larger than the staging model's context (Qwen3.5-0.8B: 262,144
tokens), so the worker would refuse it. Thus put the bulk of the body in a
field that the router drops:

```json
{"model": "Qwen/Qwen3.5-0.8B", "stream": true, "max_tokens": 64,
 "messages": [{"role": "user", "content": "<about 1 KiB of text>"}],
 "padding": "<about 32 MiB of text: ASCII, with JSON escapes>"}
```

The gateway, the front door and the routing listener read, count and send
all of the body. The router parses all of it and drops `padding`. The
worker gets only the messages. Use three body shapes: plain text, source
code (many `\n` and `\"` escapes) and JSON `\uXXXX` escapes. The gateway
reserves a different share of its budget for each shape.

Run a second pass with the bulk in the message content, at the model's
context length (about 1 MiB for 262,144 tokens of English text). This pass
sends the prompt text through the router's `cache_aware` tree and the
worker's prefill.

### Steps

1. Send one request of each shape. Expect 200 and a complete stream (the
   last event is `data: [DONE]`).
2. Send `N` requests at the same time, from one client address and one API
   key. Repeat three times.
3. Send `N + 8` requests at the same time. Expect 429
   `inference_capacity` or `body_memory_capacity` for the requests above
   the capacity, with `Retry-After`, and 200 for the others. No other
   status.
4. Send one body of `maximumBodyBytes + 1` bytes. Expect 413
   `request_too_large` from the gateway, not from nginx (the gateway error
   body is JSON with `"code": "request_too_large"`).

### Pass criteria

- Every request of steps 1 and 2 gets 200 and a complete stream.
- No request gets 413, 408, 429 or 5xx in steps 1 and 2, and no stream ends
  early (a stream that ends without `[DONE]` is a failure).
- No pod restarts, and no pod has an OOM kill
  (`kube_pod_container_status_last_terminated_reason`, the node log).
- The peak memory of the gateway is less than `256 MiB + bodyMemoryBytes`.
  Record the peak memory of the gateway and the router for each shape.
- The gateway counter `gateway_rejections` with `reason="body_memory_capacity"`
  or `reason="inference_capacity"` does not increase in steps 1 and 2.
- The router metric `smg_admission_rejected_total` does not increase.

Record: the time to the first chunk (p50, p95, maximum), the total time,
the upload time of the body, and the memory of the gateway and the router
over time.

### Staging check for decode during queued prefill

Use the real staging deployment with no other inference traffic. In
`confidential-inference-internal`, `environments/staging/environment.yaml`
selects the signed `qwen35-0.8b-1xb200` recipe and one replica. The
recipe supplies `inference.mode: model`, the aggregated `worker` layout
and `inference.contextLength: 262144`. This check covers the aggregated
layout. The DeepSeek-V4.1 pair layouts have separate prefill and decode
workers and need their own measurements.

Use the staging gateway protection settings in
`environments/staging/values.yaml`: `inferenceConcurrency: 64`,
`queueTimeoutSeconds: 30`, `firstTokenTimeoutSeconds: 1800` and
`upstreamTimeoutSeconds: 1800`. Verify the rendered idle limit is
`streamIdleTimeoutSeconds: 60`. Changes to these settings go through the
normal staging publish flow, which re-renders the deployment allowlist
with `scripts/render-allowlist.py` and publishes it with the deployment.

Record the effective deadlines, the worker's `max_total_num_tokens` from
its start log and its `--chunked-prefill-size=4096`. A full-context
prompt can take 64 prefill chunks. Measure prefill time, decode time and
worker capacity as in [the sizing guide](../long-context-sizing.md#6-time).
Choose a total in-flight target `Q` within the gateway, key and client
address limits. Start with `Q = 8` and use the measured capacity to
check worst-case queue wait plus prefill and decode against the upstream
deadline. Reduce the wave size if it will exceed the deadline. The goal
is a sustained prefill queue on the worker, not a particular request count.

Open two requests to `POST /v1/chat/completions` with `stream: true` and
`max_tokens` between 512 and 1024. Ask for a long answer. After both
streams emit their first output token, submit a wave of up to `Q - 2`
fresh streaming requests with `max_tokens: 64`. Confirm that prefill is
queued on the same worker while the original streams are active. If the
worker clears the queue too early, submit another bounded wave as slots
free up. Give each request a distinct prefix and
a prompt near the 262,144-token context limit, leaving room for its
`max_tokens`. Omit optional usage and logprobs. Keep each response under
8 MiB, well below the router's 512 MiB payload limit.

For each original stream, record the output chunk count, each gap
between output chunks and the maximum gap. Use a monotonic clock.
Record the status, elapsed time, response bytes and presence of
`data: [DONE]` for every request.

- **Pass.** Both original streams emit output while prefill is queued,
  every observed gap is under 60 seconds, and both end with
  `data: [DONE]`. Record the queued requests' results and deadlines
  separately from this decode check.
- **Fail.** During a valid overlap, an original stream reaches the idle
  limit or ends without `data: [DONE]` before the upstream deadline.
- **Repeat with corrected settings.** A 429, an exhausted response byte
  budget or an elapsed upstream deadline makes the run inconclusive.
  Correct the admission or response budget first. If the original
  streams finish before the new prompts reach the worker, ask for a
  longer answer within the stated token range and repeat.

Mixed chunking gives decode more chances to run while prefill is busy.
It can increase prefill time and p95 time to first token. Record that
tradeoff along with the inter-chunk gaps on the Qwen worker before
keeping the setting.

## Test 2: candidate gate for real 1M-token requests

Run this on the candidate deployment, with the production model and GPUs,
before the `production` alias moves.

### Requests

Streaming chat completions with a prompt of 1,000,000 to 1,048,576 tokens
less `max_tokens`. Count the tokens with the model's tokenizer before you
send. Use different prompts, so that the prefix cache does not hide the
prefill time. Use English text, source code and CJK text.

### Steps

1. Send one request. Record `P` (the time to the first token) and `D`.
   Check that the response `usage.prompt_tokens` is the counted number.
2. Send `C = W x R` requests at the same time (all run on the GPUs).
3. Send `N` requests at the same time (`N - C` wait in the worker queue).
4. Send one request of 1,048,577 tokens plus `max_tokens`. Expect 400 from
   the worker (`invalid_request`), not a refusal before the worker.

### Pass criteria

- Every request of steps 1 to 3 gets 200, a complete stream and the counted
  `usage.prompt_tokens`.
- The longest client-side time to the first token in step 3 (a stricter
  measure than the gateway's, which starts at the router's headers) is less
  than the deployment's configured `gateway.protection.firstTokenTimeoutSeconds`
  (sized for 1M tokens in `docs/long-context-sizing.md` section 6, above the
  chart's 1800 default) and less than 3600 s (the C8s front door).
- The longest total time is less than `upstreamTimeoutSeconds`.
- No worker leaves the router's set of healthy workers during the test
  (the router logs and the `/health` checks). A long prefill can delay the
  worker's `/health` answer; three failed checks of 5 s remove the worker.
- No pod restarts and no OOM kill. The memory of the gateway and the router
  stays in the values of `docs/long-context-sizing.md`.

Record `P`, `D`, `R` (`max_total_num_tokens` in the worker start log) and
the measured memory. Write them in the deployment values and in
`docs/long-context-sizing.md` when they change the sizing.

## Open items

- C8s: the 1 h idle limit of the front door and the routing listener is
  fixed in C8s v0.124.3. A first token after more than 1 h needs a C8s
  change.
- The sealed tunnel accepts at most 8 MiB for each request. A tunnel client
  cannot send a 1M-token request.
